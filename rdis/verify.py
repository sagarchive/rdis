"""Per-function translation validation: P-code ground truth vs. the IR lifter, checked with Z3.

    verify_function(prog, func)  ->  {status, reason, counterexample, solver_ms, coverage, ...}

Two symbolic encoders start from the *same* symbolic initial state (registers, stack pointer, heap):

  reference  the function's raw `pypcode` (SLEIGH) P-code, executed byte-exactly on a register file
             (so `eax`/`rax`, `w0`/`x0` alias correctly) with Z3 bit-vectors;
  candidate  what `rdis.ir.IRLifter` emitted for the same function: the post-simplification
             expression trees plus the ordered assignment/store events it turns into C statements,
             replayed with C variable semantics (pre-C-rendering).

The query is `Exists(inputs): ref_out != cand_out` over the return register and the final heap bytes:
UNSAT -> "proven", SAT -> "mismatch" with a concrete counterexample, UNKNOWN -> "timeout".
Anything outside the modeled subset is reported "unsupported" with the reason, never "proven".

Scope (V1): arm64 and x86-64, loop-free functions (one or many basic blocks), no calls, no indirect
jumps, no system calls, no floating point / vector intrinsics.

What "proven" means -- and does not:
  * It certifies the lifter's IR (`RDIS_IR=1` engine: `rdis/ir.py`), NOT the default pattern lifter for
    arm64/x86-64 (`rdis/lift.py`, which produces text only), the structurer, or the C printer.
  * Modeled: every register-space byte (flags included), the return register at full width, and heap
    memory as a byte array. Stack-frame contents are modeled on both sides but not compared (dead
    after return); callee-saved-register restoration is not checked.
  * Assumptions: the frame never aliases memory reached through other pointers; GOT slots hold
    their image value; division follows SMT-LIB (x/0 is total) while the machine traps; shift counts
    >= width follow P-code (0 / sign fill) rather than C's undefined behaviour; C literal typing,
    integer promotion of sub-int intermediates and the printer are not modeled.
"""
import re
import time

try:
    import z3
except ImportError:                    # optional extra: pip install 'rdis[verify]'
    z3 = None
try:
    import pypcode
except ImportError:                    # optional extra: pip install 'rdis[ir]'
    pypcode = None

from .arch import CALL, RET, JMP, CJMP, IJMP

ARCHES = ("arm64", "x86_64")
DEFAULT_TIMEOUT_MS = 2000


class Unsupported(Exception):
    """Raised anywhere in either encoder when the function leaves the modeled subset."""


def available():
    """(ok, why-not) for the optional dependencies."""
    if z3 is None:
        return False, "z3-solver is not installed (pip install 'rdis[verify]')"
    if pypcode is None:
        return False, "pypcode is not installed (pip install 'rdis[ir]')"
    return True, ""


# ---------------------------------------------------------------------------------------------
# bit-vector helpers
# ---------------------------------------------------------------------------------------------
def _bv(v, bits):
    return z3.BitVecVal(v & ((1 << bits) - 1), bits)


def _resize(x, bits, signed):
    """Truncate or extend bit-vector `x` to `bits` (extension follows `signed`)."""
    w = x.size()
    if w == bits:
        return x
    if w > bits:
        return z3.Extract(bits - 1, 0, x)
    return z3.SignExt(bits - w, x) if signed else z3.ZeroExt(bits - w, x)


def _bool(b):
    return z3.If(b, _bv(1, 8), _bv(0, 8))


def _shift(op, a, amt):
    """P-code shift semantics: the count is a full unsigned value; counts >= width give 0 / sign fill."""
    wide = max(a.size(), amt.size())
    signed = op == "sra"
    aw, cw = _resize(a, wide, signed), _resize(amt, wide, False)
    r = {"shl": aw << cw, "shr": z3.LShR(aw, cw), "sra": aw >> cw}[op]
    return _resize(r, a.size(), False)


def _popcount(a, bits):
    out = _bv(0, bits)
    for i in range(a.size()):
        out = out + z3.ZeroExt(bits - 1, z3.Extract(i, i, a))
    return out


def _lzcount(a, bits):
    out = _bv(a.size(), bits)
    for i in range(a.size()):
        out = z3.If(z3.Extract(i, i, a) == 1, _bv(a.size() - 1 - i, bits), out)
    return out


def _carry(a, b):
    return z3.ULT(a + b, a)


def _scarry(a, b):
    return z3.SignExt(1, a) + z3.SignExt(1, b) != z3.SignExt(1, a + b)


def _sborrow(a, b):
    return z3.SignExt(1, a) - z3.SignExt(1, b) != z3.SignExt(1, a - b)


# ---------------------------------------------------------------------------------------------
# shared symbolic memory (heap byte array; the frame is addressed relative to the entry stack pointer)
# ---------------------------------------------------------------------------------------------
class _Mem:
    """Initial symbolic state shared by both encoders so they start from identical inputs."""

    def __init__(self, ctx, arch):
        self.ctx, self.arch = ctx, arch
        self.regs = {n.lower(): v for n, v in ctx.registers.items()}
        sp = self.regs[arch.sp.lower()]
        self.sp_off, self.sp_size = sp.offset, sp.size
        self.sp0 = z3.BitVec("SP0", 8 * sp.size)
        self.heap0 = z3.Array("HEAP0", z3.BitVecSort(64), z3.BitVecSort(8))
        self.stack0 = z3.Array("STACK0", z3.BitVecSort(64), z3.BitVecSort(8))
        self._init = {}
        self._gpr = {}                  # byte offset -> (base_off, size, bv) for full-width GPRs
        self._gpr_by_span = {}          # (off, size) -> bv
        self._register_gprs()
        self.assumptions = []

    def _register_gprs(self):
        """Back each full-width 64-bit GPR with a single BitVec so sub-register reads produce
        clean `Extract` slices rather than bytewise `Concat` trees (100% isomorphic, much faster)."""
        self._gpr_by_span[(self.sp_off, self.sp_size)] = self.sp0
        for i in range(self.sp_size):
            self._gpr[self.sp_off + i] = (self.sp_off, self.sp_size, self.sp0)
        names = list(self.arch.args) + [self.arch.ret]
        if self.arch.name == "arm64":
            names += [f"x{n}" for n in range(31)]
        elif self.arch.name == "x86_64":
            names += ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp"] + [f"r{n}" for n in range(8, 16)]
        for n in dict.fromkeys(r.lower() for r in names):
            vn = self.regs.get(n)
            if vn is None or vn.size != 8:
                continue
            if any((vn.offset + i) in self._gpr for i in range(vn.size)):
                continue
            bv = z3.BitVec(f"reg_{n}", 8 * vn.size)
            self._gpr_by_span[(vn.offset, vn.size)] = bv
            for i in range(vn.size):
                self._gpr[vn.offset + i] = (vn.offset, vn.size, bv)

    def init_slice(self, space, off, size):
        """If `(space, off, size)` lies inside a single backing GPR, return its direct slice."""
        if space != 0:
            return None
        whole = self._gpr_by_span.get((off, size))
        if whole is not None:
            return whole
        entry = self._gpr.get(off)
        if entry is not None:
            base, gsize, bv = entry
            if base <= off and off + size <= base + gsize:
                lo = 8 * (off - base)
                return z3.Extract(lo + 8 * size - 1, lo, bv)
        return None

    def init_byte(self, space, off):
        """Symbolic initial value of one register/unique byte."""
        key = (space, off)
        if key not in self._init:
            if space == 0 and off in self._gpr:
                base, _, bv = self._gpr[off]
                i = off - base
                self._init[key] = z3.Extract(8 * i + 7, 8 * i, bv)
            else:
                self._init[key] = z3.BitVec(f"init_{'r' if space == 0 else 'u'}{off:x}", 8)
        return self._init[key]

    def init_reg(self, name):
        """Initial value of a named register (little-endian concat of its bytes)."""
        vn = self.regs.get(name.lower())
        if vn is None:
            raise Unsupported(f"unknown register {name}")
        sl = self.init_slice(0, vn.offset, vn.size)
        if sl is not None:
            return sl
        return z3.Concat(*[self.init_byte(0, vn.offset + i) for i in reversed(range(vn.size))])

    def frame_offset(self, addr):
        """Constant offset of `addr` from the entry stack pointer, or None."""
        d = z3.simplify(addr - self.sp0)
        return d if z3.is_bv_value(d) else None


def _read_bytes(arr, base, n):
    return z3.Concat(*[z3.Select(arr, base + i) for i in reversed(range(n))])


def _write_bytes(arr, base, val, n):
    for i in range(n):
        arr = z3.Store(arr, base + i, z3.Extract(8 * i + 7, 8 * i, val))
    return arr


# ---------------------------------------------------------------------------------------------
# reference side: raw P-code
# ---------------------------------------------------------------------------------------------
class _RState:
    __slots__ = ("regs", "whole", "heap", "stack")

    def __init__(self, regs, heap, stack, whole=None):
        self.regs = regs
        self.whole = {} if whole is None else whole
        self.heap, self.stack = heap, stack

    def copy(self):
        return _RState(dict(self.regs), self.heap, self.stack, dict(self.whole))


class RefEncoder:
    def __init__(self, prog, mem, ctx, lang):
        self.prog, self.mem, self.ctx, self.lang = prog, mem, ctx, lang
        self.ops = 0
        self.insns = 0

    # -- state access ---------------------------------------------------------------------
    @staticmethod
    def _space(vn):
        n = vn.space.name
        if n == "register":
            return 0
        if n == "unique":
            return 1
        return None

    def byte(self, st, space, off):
        v = st.regs.get((space, off))
        return v if v is not None else self.mem.init_byte(space, off)

    def read(self, st, vn):
        n = vn.space.name
        if n == "const":
            return _bv(vn.offset, 8 * vn.size)
        sp = self._space(vn)
        if sp is None:
            if n == "ram":
                return _bv(vn.offset, 8 * vn.size)
            raise Unsupported(f"read from address space {n}")
        cached = st.whole.get((sp, vn.offset, vn.size))
        if cached is not None:
            return cached
        if all((sp, vn.offset + i) not in st.regs for i in range(vn.size)):
            sl = self.mem.init_slice(sp, vn.offset, vn.size)
            if sl is not None:
                return sl
        # If the read is a slice of a single whole written register (e.g. w8 after writing x8), extract directly.
        for (ksp, koff, ksize), kval in st.whole.items():
            if ksp == sp and koff <= vn.offset and vn.offset + vn.size <= koff + ksize:
                lo = 8 * (vn.offset - koff)
                return z3.Extract(lo + 8 * vn.size - 1, lo, kval)
        parts = [self.byte(st, sp, vn.offset + i) for i in reversed(range(vn.size))]
        return parts[0] if len(parts) == 1 else z3.Concat(*parts)

    def write(self, st, vn, val):
        sp = self._space(vn)
        if sp is None:
            raise Unsupported(f"write to address space {vn.space.name}")
        lo, hi = vn.offset, vn.offset + vn.size
        for k in [k for k in st.whole if k[0] == sp and k[1] < hi and lo < k[1] + k[2]]:
            del st.whole[k]
        st.whole[(sp, vn.offset, vn.size)] = val
        for i in range(vn.size):
            st.regs[(sp, vn.offset + i)] = z3.Extract(8 * i + 7, 8 * i, val)

    def read_reg_name(self, st, name):
        vn = self.mem.regs.get(name.lower())
        if vn is None:
            raise Unsupported(f"unknown register {name}")
        cached = st.whole.get((0, vn.offset, vn.size))
        if cached is not None:
            return cached
        if all((0, vn.offset + i) not in st.regs for i in range(vn.size)):
            sl = self.mem.init_slice(0, vn.offset, vn.size)
            if sl is not None:
                return sl
        parts = [self.byte(st, 0, vn.offset + i) for i in reversed(range(vn.size))]
        return z3.Concat(*parts) if len(parts) > 1 else parts[0]

    # -- memory ---------------------------------------------------------------------------
    def _load(self, st, addr, n):
        off = self.mem.frame_offset(addr)
        if off is not None:
            return _read_bytes(st.stack, off, n)
        sa = z3.simplify(addr)
        if z3.is_bv_value(sa):                           # GOT slot: assumed to hold its image value
            got = self._got_value(sa.as_long(), n)
            if got is not None:
                self.mem.assumptions.append(_read_bytes(self.mem.heap0, sa, n) == _bv(got, 8 * n))
        return _read_bytes(st.heap, addr, n)

    def _got_value(self, a, n):
        from .ir import IRLifter
        if n != self.prog.arch.bits // 8:
            return None
        try:
            return IRLifter(self.prog)._got(a)
        except Exception:
            return None

    def _store(self, st, addr, val, n):
        off = self.mem.frame_offset(addr)
        if off is not None:
            st.stack = _write_bytes(st.stack, off, val, n)
        else:
            st.heap = _write_bytes(st.heap, addr, val, n)

    # -- merging --------------------------------------------------------------------------
    def merge(self, pairs):
        """Combine states reached under mutually exclusive path conditions into one (If-chain)."""
        if len(pairs) == 1:
            return pairs[0][1]
        last = pairs[-1][1]
        out = _RState({}, last.heap, last.stack)
        sp_key = (0, self.mem.sp_off, self.mem.sp_size)
        sp_vals = [s.whole.get(sp_key) for _, s in pairs]
        if all(v is not None for v in sp_vals):
            v = sp_vals[-1]
            for (c, _), sv in zip(reversed(pairs[:-1]), reversed(sp_vals[:-1])):
                if not sv.eq(v):
                    v = z3.If(c, sv, v)
            out.whole[sp_key] = v
        for k in set().union(*(set(s.regs) for _, s in pairs)):
            v = self.byte(last, *k)
            for c, s in reversed(pairs[:-1]):
                sv = self.byte(s, *k)
                if not sv.eq(v):
                    v = z3.If(c, sv, v)
            out.regs[k] = v
        for attr in ("heap", "stack"):
            v = getattr(last, attr)
            for c, s in reversed(pairs[:-1]):
                sv = getattr(s, attr)
                if not sv.eq(v):
                    v = z3.If(c, sv, v)
            setattr(out, attr, v)
        return out

    # -- one P-code operation -------------------------------------------------------------
    def _alu(self, name, st, op):
        ins, out = op.inputs, op.output
        r = lambda i: self.read(st, ins[i])
        ow = 8 * out.size if out is not None else 0
        if name == "COPY":
            return r(0)
        if name == "INT_ADD":
            return r(0) + r(1)
        if name == "INT_SUB":
            return r(0) - r(1)
        if name == "INT_MULT":
            return r(0) * r(1)
        if name == "INT_AND":
            return r(0) & r(1)
        if name == "INT_OR":
            return r(0) | r(1)
        if name == "INT_XOR":
            return r(0) ^ r(1)
        if name == "INT_DIV":
            return z3.UDiv(r(0), r(1))
        if name == "INT_REM":
            return z3.URem(r(0), r(1))
        if name == "INT_SDIV":
            return r(0) / r(1)
        if name == "INT_SREM":
            return z3.SRem(r(0), r(1))
        if name == "INT_LEFT":
            return _shift("shl", r(0), r(1))
        if name == "INT_RIGHT":
            return _shift("shr", r(0), r(1))
        if name == "INT_SRIGHT":
            return _shift("sra", r(0), r(1))
        if name == "INT_NEGATE":
            return ~r(0)
        if name == "INT_2COMP":
            return -r(0)
        if name == "INT_ZEXT":
            return z3.ZeroExt(ow - 8 * ins[0].size, r(0))
        if name == "INT_SEXT":
            return z3.SignExt(ow - 8 * ins[0].size, r(0))
        if name == "INT_EQUAL":
            return _bool(r(0) == r(1))
        if name == "INT_NOTEQUAL":
            return _bool(r(0) != r(1))
        if name == "INT_LESS":
            return _bool(z3.ULT(r(0), r(1)))
        if name == "INT_LESSEQUAL":
            return _bool(z3.ULE(r(0), r(1)))
        if name == "INT_SLESS":
            return _bool(r(0) < r(1))
        if name == "INT_SLESSEQUAL":
            return _bool(r(0) <= r(1))
        if name == "INT_CARRY":
            return _bool(_carry(r(0), r(1)))
        if name == "INT_SCARRY":
            return _bool(_scarry(r(0), r(1)))
        if name == "INT_SBORROW":
            return _bool(_sborrow(r(0), r(1)))
        if name in ("BOOL_AND", "BOOL_OR", "BOOL_XOR"):
            return {"BOOL_AND": r(0) & r(1), "BOOL_OR": r(0) | r(1), "BOOL_XOR": r(0) ^ r(1)}[name]
        if name == "BOOL_NEGATE":
            return r(0) ^ _bv(1, 8)
        if name == "PIECE":
            return z3.Concat(r(0), r(1))
        if name == "SUBPIECE":
            k = ins[1].offset
            a = r(0)
            if 8 * (k + out.size) > a.size():
                raise Unsupported("SUBPIECE beyond its source")
            return z3.Extract(8 * (k + out.size) - 1, 8 * k, a)
        if name == "POPCOUNT":
            return _popcount(r(0), ow)
        if name == "LZCOUNT":
            return _lzcount(r(0), ow)
        raise Unsupported(f"P-code op {name}")

    def exec_insn(self, st, ops, addr, nxt):
        """Execute one instruction's P-code. Returns [(cond, kind, target, state)], kind in
        fall / branch / ret. In-instruction forks (cmov, csel) are merged at their join point."""
        ops = [op for op in ops if op.opcode.name != "IMARK"]
        pending = {0: [(z3.BoolVal(True), st)]}
        exits = []
        for idx in range(len(ops) + 1):
            arrivals = pending.pop(idx, None)
            if not arrivals:
                continue
            cond = arrivals[0][0] if len(arrivals) == 1 else z3.Or(*[c for c, _ in arrivals])
            st = self.merge(arrivals)
            if idx == len(ops):
                exits.append((cond, "fall", nxt, st))
                continue
            op = ops[idx]
            name = op.opcode.name
            self.ops += 1
            if name in ("BRANCH", "CBRANCH"):
                tv = op.inputs[0]
                if name == "CBRANCH":
                    c = self.read(st, op.inputs[1]) != _bv(0, 8 * op.inputs[1].size)
                    taken = (z3.And(cond, c), st.copy())
                    cont = (z3.And(cond, z3.Not(c)), st)
                else:
                    taken, cont = (cond, st), None
                if tv.space.name == "const":
                    rel = tv.offset - (1 << (8 * tv.size)) if tv.offset >> (8 * tv.size - 1) else tv.offset
                    if rel <= 0:
                        raise Unsupported("backward branch inside one instruction")
                    pending.setdefault(idx + rel, []).append(taken)
                elif tv.space.name == "ram" and tv.offset == nxt:
                    # SLEIGH x86 cmov* skips the rest of the instruction via CBRANCH ram[inst_next]
                    pending.setdefault(len(ops), []).append(taken)
                else:
                    exits.append((taken[0], "branch", tv.offset, taken[1]))
                if cont is not None:
                    pending.setdefault(idx + 1, []).append(cont)
                continue
            if name == "RETURN":
                exits.append((cond, "ret", None, st))
                continue
            if name in ("CALL", "CALLIND"):
                raise Unsupported("call")
            if name == "BRANCHIND":
                raise Unsupported("indirect jump")
            if name == "CALLOTHER":
                raise Unsupported("intrinsic (CALLOTHER)")
            if name == "LOAD":
                addr_v = self.read(st, op.inputs[1])
                self.write(st, op.output, self._load(st, _resize(addr_v, 64, False), op.output.size))
            elif name == "STORE":
                addr_v = self.read(st, op.inputs[1])
                v = self.read(st, op.inputs[2])
                self._store(st, _resize(addr_v, 64, False), v, op.inputs[2].size)
            else:
                self.write(st, op.output, self._alu(name, st, op))
            pending.setdefault(idx + 1, []).append((cond, st))
        return exits

    # -- whole function -------------------------------------------------------------------
    def run(self, func, order):
        st0 = _RState({}, self.mem.heap0, self.mem.stack0)
        arrivals = {a: [] for a in order}
        arrivals[func.addr].append((z3.BoolVal(True), st0))
        rets = []
        for a in order:
            blk = func.blocks[a]
            if not arrivals[a]:
                continue
            cond = (arrivals[a][0][0] if len(arrivals[a]) == 1 else z3.Or(*[c for c, _ in arrivals[a]]))
            st = self.merge(arrivals[a])
            last = len(blk.insns) - 1
            for n, insn in enumerate(blk.insns):
                code = self.prog.image.read(insn.address, 16)
                try:
                    from . import sleigh
                    tr = sleigh.safe_translate(self.ctx, self.lang, code, insn.address, max_instructions=1)
                except Exception as e:
                    raise Unsupported(f"P-code translation failed at {insn.address:#x}: {e}")
                if not tr.ops:
                    raise Unsupported(f"no P-code for {insn.address:#x}")
                self.insns += 1
                exits = self.exec_insn(st, tr.ops, insn.address, insn.address + insn.size)
                if n < last:
                    if any(k != "fall" for _, k, _, _ in exits):
                        raise Unsupported(f"control transfer inside a basic block at {insn.address:#x}")
                    st = self.merge([(c, s) for c, _, _, s in exits])
                    continue
                for c, kind, target, s in exits:
                    if kind == "ret":
                        rets.append((z3.And(cond, c), s))
                    elif target in arrivals and order.index(target) > order.index(a):
                        arrivals[target].append((z3.And(cond, c), s))
                    elif target in func.blocks:
                        raise Unsupported("back edge")
                    else:
                        raise Unsupported(f"control leaves the function at {insn.address:#x} (tail jump or fallthrough)")
        if not rets:
            raise Unsupported("no reachable return")
        return self.merge(rets)


# ---------------------------------------------------------------------------------------------
# candidate side: the IR lifter's expression trees and statements
# ---------------------------------------------------------------------------------------------
_CTYPE = re.compile(r"(u?)int(\d+)_t$")


class _CState:
    __slots__ = ("vars", "heap")

    def __init__(self, vars_, heap):
        self.vars, self.heap = vars_, heap

    def copy(self):
        return _CState(dict(self.vars), self.heap)


class CandidateEncoder:
    """Evaluates IRLifter expression tuples with the typing the emitted C implies: variables are the
    declared integer types, casts carry their signedness, `>>`/`/`/`%`/compares follow the operands'
    signedness (unsigned wins), narrow results truncate to their IR size."""

    def __init__(self, prog, lifter, mem, ref, transform=None):
        self.prog, self.L, self.mem, self.ref = prog, lifter, mem, ref
        self.transform = transform
        self.pbits = 8 * lifter.w
        self.fresh = {}

    # -- variables ------------------------------------------------------------------------
    def vartype(self, name):
        L = self.L
        t = L._ptrvars.get(name)
        if t is None and name in L._locals:
            t = {1: "int8_t", 2: "int16_t", 4: "int32_t", 8: "int64_t", 16: "__int128"}.get(L._locals[name])
        if t is None:
            return self.pbits, True
        if t.endswith("*"):
            return self.pbits, False
        m = _CTYPE.match(t)
        if m:
            return int(m.group(2)), not m.group(1)
        if t == "__int128":
            return 128, True
        return self.pbits, True

    def _local_offset(self, name):
        m = re.fullmatch(r"(var|arg)_([0-9a-f]+)", name)
        if not m:
            return None
        v = int(m.group(2), 16)
        return -v if m.group(1) == "var" else v

    def initial(self, name):
        bits, signed = self.vartype(name)
        if name in self.L.params:
            return _resize(self.mem.init_reg(name), bits, False), signed
        off = self._local_offset(name)
        if off is not None and off < 0:           # uninitialised own-frame slot == the frame byte
            return _read_bytes(self.mem.stack0, _bv(off, 64), bits // 8), signed
        if name not in self.fresh:                # anything else is an unconstrained (garbage) value
            self.fresh[name] = z3.BitVec(f"uninit_{name}", bits)
        return self.fresh[name], signed

    def var(self, st, name):
        if name in st.vars:
            return st.vars[name]
        return self.initial(name)

    # -- expressions ----------------------------------------------------------------------
    def ev(self, e, st):
        if self.transform is not None:
            e = self.transform(e)
        t = e[0]
        if t == "c":
            return _bv(e[1], 8 * e[2]), len(e) <= 3
        if t == "v":
            return self.var(st, e[1])
        if t == "sp":
            return self.mem.sp0 + _bv(e[1], 8 * self.mem.sp_size), False
        if t == "ld":
            return self.load(st, e)
        if t == "cast":
            a, sa = self.ev(e[2], st)
            m = _CTYPE.match(e[1])
            if m:
                signed = not m.group(1)
            elif e[1] == "__int128":
                signed = True
            elif e[1] == "unsigned __int128":
                signed = False
            else:
                raise Unsupported(f"cast to {e[1]}")
            return _resize(a, 8 * e[3], sa), signed
        if t == "u":
            return self.unary(e, st)
        if t == "op":
            return self.binary(e, st)
        if t == "tern":
            c, _ = self.ev(e[1], st)
            a, sa = self.ev(e[2], st)
            b, sb = self.ev(e[3], st)
            bits = 8 * e[4]
            return z3.If(c != _bv(0, c.size()), _resize(a, bits, sa), _resize(b, bits, sb)), sa and sb
        if t == "call":
            return self.intrinsic(e, st)
        raise Unsupported(f"IR node {t}")

    def intrinsic(self, e, st):
        info = self.L._intr.get(e)
        if info is None:
            raise Unsupported(f"opaque expression {e[1][:40]}")
        op, args = info
        if op not in ("INT_CARRY", "INT_SCARRY", "INT_SBORROW", "POPCOUNT", "LZCOUNT"):
            raise Unsupported(f"intrinsic {op}")
        vals = [self.ev(a, st) for a in args]
        bits = 8 * e[2]
        if op == "POPCOUNT":
            return _popcount(vals[0][0], bits), True
        if op == "LZCOUNT":
            return _lzcount(vals[0][0], bits), True
        w = max(v.size() for v, _ in vals)
        a, b = (_resize(v, w, s) for v, s in vals)
        f = {"INT_CARRY": _carry, "INT_SCARRY": _scarry, "INT_SBORROW": _sborrow}[op]
        return _resize(_bool(f(a, b)), bits, False), True

    def unary(self, e, st):
        op, bits = e[1], 8 * e[3]
        a, sa = self.ev(e[2], st)
        if op == "!":
            return _resize(_bool(a == _bv(0, a.size())), bits, False), True
        a = _resize(a, bits, sa)
        if op == "~":
            return ~a, sa
        if op == "-":
            return -a, sa
        raise Unsupported(f"unary {op}")

    def binary(self, e, st):
        op, bits = e[1], 8 * e[4]
        a, sa = self.ev(e[2], st)
        b, sb = self.ev(e[3], st)
        if op in ("&&", "||"):
            ta, tb = a != _bv(0, a.size()), b != _bv(0, b.size())
            return _resize(_bool(z3.And(ta, tb) if op == "&&" else z3.Or(ta, tb)), bits, False), True
        if op in ("==", "!=", "<", "<=", ">", ">="):
            w = max(a.size(), b.size())
            signed = sa and sb
            x, y = _resize(a, w, sa), _resize(b, w, sb)
            r = {"==": x == y, "!=": x != y,
                 "<": (x < y) if signed else z3.ULT(x, y), "<=": (x <= y) if signed else z3.ULE(x, y),
                 ">": (x > y) if signed else z3.UGT(x, y), ">=": (x >= y) if signed else z3.UGE(x, y)}[op]
            return _resize(_bool(r), bits, False), True
        if op in ("<<", ">>"):
            x = _resize(a, bits, sa)
            y = _resize(b, max(bits, b.size()), sb)
            kind = "shl" if op == "<<" else ("sra" if sa else "shr")
            return _shift(kind, x, y), sa
        x, y = _resize(a, bits, sa), _resize(b, bits, sb)
        signed = sa and sb
        if op == "+":
            return x + y, signed
        if op == "-":
            return x - y, signed
        if op == "*":
            return x * y, signed
        if op == "&":
            return x & y, signed
        if op == "|":
            return x | y, signed
        if op == "^":
            return x ^ y, signed
        if op == "/":
            return (x / y if signed else z3.UDiv(x, y)), signed
        if op == "%":
            return (z3.SRem(x, y) if signed else z3.URem(x, y)), signed
        raise Unsupported(f"operator {op}")

    # -- memory ---------------------------------------------------------------------------
    def address(self, e, st):
        if e[0] == "sp":
            raise Unsupported("frame address used as a memory operand")
        a, sa = self.ev(e, st)
        a = _resize(a, 64, sa)
        if self.mem.frame_offset(a) is not None:
            raise Unsupported("frame slot reached through a pointer")
        return a

    def load(self, st, e):
        n = e[2]
        a = self.address(e[1], st)
        sa = z3.simplify(a)
        if z3.is_bv_value(sa):
            got = self.ref._got_value(sa.as_long(), n)
            if got is not None:                    # the lifter folds GOT slots to their image value
                return _bv(got, 8 * n), True
        return _read_bytes(st.heap, a, n), n != 1

    def store(self, st, lv, addr, val, size):
        v, sv = self.ev(val, st)
        if addr[0] == "sp":                        # a named frame slot: a C local
            bits, signed = self.vartype(lv)
            st.vars[lv] = (_resize(v, bits, sv), signed)
            return
        a = self.address(addr, st)
        st.heap = _write_bytes(st.heap, a, _resize(v, 8 * size, sv), size)

    # -- merging --------------------------------------------------------------------------
    def merge(self, pairs):
        if len(pairs) == 1:
            return pairs[0][1]
        last = pairs[-1][1]
        out = _CState({}, last.heap)
        names = set().union(*(set(s.vars) for _, s in pairs))
        for k in names:
            v, sg = last.vars[k] if k in last.vars else self.initial(k)
            for c, s in reversed(pairs[:-1]):
                sv, sgs = s.vars[k] if k in s.vars else self.initial(k)
                if not sv.eq(v):
                    v = z3.If(c, sv, v)
            out.vars[k] = (v, sg)
        h = last.heap
        for c, s in reversed(pairs[:-1]):
            if not s.heap.eq(h):
                h = z3.If(c, s.heap, h)
        out.heap = h
        return out

    # -- whole function -------------------------------------------------------------------
    def run(self, func, order):
        L, arch = self.L, self.prog.arch
        st0 = _CState({}, self.mem.heap0)
        arrivals = {a: [] for a in order}
        arrivals[func.addr].append((z3.BoolVal(True), st0))
        rets = []
        for a in order:
            blk = func.blocks[a]
            if not arrivals[a]:
                continue
            cond = (arrivals[a][0][0] if len(arrivals[a]) == 1 else z3.Or(*[c for c, _ in arrivals[a]]))
            st = self.merge(arrivals[a]).copy()
            L._ev = []
            try:
                L.block(blk)
            except Exception as e:
                raise Unsupported(f"IR lifter raised {type(e).__name__}: {e}")
            finally:
                events, L._ev = L._ev, None
            for ev in events:
                if ev[0] == "unsupported":
                    raise Unsupported(ev[1])
                if ev[0] == "assign":
                    v, sv = self.ev(ev[2], st)
                    bits, signed = self.vartype(ev[1])
                    st.vars[ev[1]] = (_resize(v, bits, sv), signed)
                elif ev[0] == "store":
                    self.store(st, *ev[1:])
            kind = arch.kind(blk.insns[-1])
            bstate = L._bstate.get(a, {})
            if kind == RET:
                expr = L.ret_expr(blk)
                if expr is None:
                    rets.append((cond, st, None))
                else:
                    v, sv = self.ev(expr, st)
                    rets.append((cond, st, _resize(v, self.pbits, sv)))
                continue
            if kind == IJMP or kind == CALL:
                raise Unsupported("call" if kind == CALL else "indirect jump")
            if kind == CJMP:
                c = bstate.get("cond")
                if c is None:
                    raise Unsupported("conditional branch without a lifted condition")
                cv, _ = self.ev(c, st)
                taken = z3.And(cond, cv != _bv(0, cv.size()))
                edges = [(taken, arch.target(blk.insns[-1])), (z3.And(cond, z3.Not(cv != _bv(0, cv.size()))), blk.end)]
            elif kind == JMP:
                edges = [(cond, arch.target(blk.insns[-1]))]
            else:
                edges = [(cond, blk.end)]
            for c, target in edges:
                if target in arrivals and order.index(target) > order.index(a):
                    arrivals[target].append((c, st))
                else:
                    raise Unsupported("control leaves the function or loops back")
        if not rets:
            raise Unsupported("no reachable return")
        final = self.merge([(c, s) for c, s, _ in rets])
        vals = [(c, r) for c, _, r in rets]
        if any(r is None for _, r in vals):
            ret = None                              # lifter decided the function is void
        else:
            ret = vals[-1][1]
            for c, r in reversed(vals[:-1]):
                ret = z3.If(c, r, ret)
        return final, ret


# ---------------------------------------------------------------------------------------------
# driver
# ---------------------------------------------------------------------------------------------
_COVERAGE_MODELED = [
    "all register-space bytes (flags and sub-registers alias exactly in the reference)",
    "return register at full width (candidate must match the reference bit-for-bit)",
    "heap/global memory as a byte array, compared at function exit",
    "branch conditions and loop-free control flow",
]
_COVERAGE_UNMODELED = [
    "loops and recursion", "calls (direct, indirect, syscalls) and their side effects",
    "stack-frame contents and callee-saved-register restoration (not compared)",
    "heap aliasing with the frame (frame assumed disjoint from other memory)",
    "floating point, SIMD and other intrinsics",
    "the structurer, the legacy pattern lifter (lift.py) and the C printer",
]


def _topological(func):
    """Reachable blocks in topological order, or ('loop'|None) when the CFG has a cycle."""
    succ = {a: [s for s in dict.fromkeys(b.succs) if s in func.blocks] for a, b in func.blocks.items()}
    seen, state, post = set(), {}, []
    stack = [(func.addr, iter(succ[func.addr]))]
    state[func.addr] = 1
    while stack:
        a, it = stack[-1]
        for s in it:
            if state.get(s) == 1:
                return None
            if s not in state:
                state[s] = 1
                stack.append((s, iter(succ[s])))
                break
        else:
            state[a] = 2
            post.append(a)
            stack.pop()
    return list(reversed(post))


def _result(status, reason, name, arch, ms=0, cex=None, coverage=None, **extra):
    from .decompile import Decompiler
    r = {"status": status, "reason": reason, "engine": "ir",
         "covers_default_output": arch not in Decompiler.LEGACY,
         "counterexample": cex, "solver_ms": ms,
         "coverage": coverage, "function": name, "arch": arch}
    r.update(extra)
    return r


def _fmt(v):
    return f"{v.as_long():#x}" if z3.is_bv_value(v) else str(v)


def verify_function(prog, func, timeout_ms=DEFAULT_TIMEOUT_MS, candidate_transform=None):
    """Prove (or refute) that the IR lifter's output for `func` equals its P-code semantics.

    `candidate_transform(expr) -> expr` is a fault-injection hook (tests use it to show the verifier
    notices a wrong shift or width); it is applied to every IR expression before encoding."""
    name = prog.display(func.addr) or f"sub_{func.addr:x}"
    arch = prog.arch.name
    cov = {"modeled": _COVERAGE_MODELED, "unmodeled": _COVERAGE_UNMODELED, "blocks": len(func.blocks)}
    ok, why = available()
    if not ok:
        return _result("unsupported", why, name, arch, coverage=cov)
    if arch not in ARCHES:
        return _result("unsupported", f"architecture {arch} is outside V1 scope ({', '.join(ARCHES)})", name, arch, coverage=cov)
    from . import ir, ir_front
    from .decompile import webs
    if func.addr not in func.blocks:
        return _result("unsupported", "no decodable instructions at the entry", name, arch, coverage=cov)
    order = _topological(func)
    if order is None:
        return _result("unsupported", "function contains a loop (V1 is loop-free only)", name, arch, coverage=cov)
    for a in order:
        for i in func.blocks[a].insns:
            k = prog.arch.kind(i)
            if k == CALL:
                return _result("unsupported", f"call at {i.address:#x}", name, arch, coverage=cov)
            if k == IJMP:
                return _result("unsupported", f"indirect jump at {i.address:#x}", name, arch, coverage=cov)
    cov["blocks"] = len(order)
    lang = ir_front._lang(prog.arch, False)
    try:
        ctx = pypcode.Context(lang)
        mem = _Mem(ctx, prog.arch)
        ref = RefEncoder(prog, mem, ctx, lang)
        ref_state = ref.run(func, order)
        ref_ret = ref.read_reg_name(ref_state, prog.arch.ret)
        # candidate: set the lifter up exactly the way Decompiler._c does
        L = ir.IRLifter(prog)
        sig = L.signature(func, "f")
        returns = set() if L._ret_void else {L._canon(L.arch.ret)}
        live_in, L.live_out, defs = L.liveness(func, returns)
        L.entry_names, L.def_names = webs(func, live_in, L.live_out, defs)
        cand = CandidateEncoder(prog, L, mem, ref, candidate_transform)
        cand_state, cand_ret = cand.run(func, order)
    except Unsupported as e:
        return _result("unsupported", str(e), name, arch, coverage=cov)
    except Exception as e:                                  # a verifier fault must never read as proof
        return _result("unsupported", f"verifier error: {type(e).__name__}: {e}", name, arch, coverage=cov)

    cov["instructions"], cov["pcode_ops"] = ref.insns, ref.ops
    cov["return_compared"] = cand_ret is not None
    cov["memory_compared"] = True
    cov["assumptions"] = ["frame disjoint from heap", "GOT slots hold their image value",
                          "SMT-LIB division; P-code shift counts"]
    if cand_ret is None:
        cov["unmodeled"] = cov["unmodeled"] + ["return value (the IR lifter treated this function as void)"]
        if not ref_ret.eq(mem.init_reg(prog.arch.ret)):
            return _result("unsupported",
                           "IR lifter treated function as void, but P-code modifies the return register",
                           name, arch, 0.0, None, cov)
    idx = z3.BitVec("witness_addr", 64)
    heap_same = ref_state.heap.eq(cand_state.heap)
    diffs = []
    if not heap_same:
        diffs.append(ref_state.heap[idx] != cand_state.heap[idx])
    if cand_ret is not None:
        diffs.append(z3.simplify(ref_ret != cand_ret))
    if not diffs:
        return _result("proven", "reference P-code and lifted IR agree on every input", name, arch, 0.0, None, cov)
    s = z3.Solver()
    s.set("timeout", int(timeout_ms))
    for a in mem.assumptions:
        s.add(a)
    s.add(diffs[0] if len(diffs) == 1 else z3.Or(*diffs))
    t0 = time.perf_counter()
    res = s.check()
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if res == z3.unsat:
        return _result("proven", "reference P-code and lifted IR agree on every input", name, arch, ms, None, cov)
    if res == z3.unknown:
        return _result("timeout", f"solver gave up after {timeout_ms} ms ({s.reason_unknown()})", name, arch, ms, None, cov)
    m = s.model()
    ev = lambda x: m.eval(x, model_completion=True)
    inputs = {}
    for r in prog.arch.args:
        try:
            inputs[r] = _fmt(ev(mem.init_reg(r)))
        except Unsupported:
            pass
    inputs["sp"] = _fmt(ev(mem.sp0))
    cex = {"inputs": inputs}
    where = []
    if cand_ret is not None and not z3.is_true(ev(ref_ret == cand_ret)):
        where.append("return")
        cex.update(ref_output=_fmt(ev(ref_ret)), candidate_output=_fmt(ev(cand_ret)))
        s2 = z3.Solver()
        s2.set("timeout", int(timeout_ms))
        for a in mem.assumptions:
            s2.add(a)
        lo = lambda x: z3.Extract(31, 0, x)
        lo_diffs = [z3.simplify(lo(ref_ret) != lo(cand_ret))]
        if not heap_same:
            lo_diffs.append(ref_state.heap[idx] != cand_state.heap[idx])
        s2.add(lo_diffs[0] if len(lo_diffs) == 1 else z3.Or(*lo_diffs))
        if s2.check() == z3.unsat:
            cex["differs_only_above_bit_31"] = True
    if not heap_same and not z3.is_true(ev(ref_state.heap[idx] == cand_state.heap[idx])):
        where.append("memory")
        cex.update(memory_address=_fmt(ev(idx)), ref_byte=_fmt(ev(ref_state.heap[idx])),
                   candidate_byte=_fmt(ev(cand_state.heap[idx])))
    garbage = {n: _fmt(ev(v)) for n, v in cand.fresh.items()}
    if garbage:
        cex["uninitialized_candidate_vars"] = garbage
    cex["differs_in"] = where
    if cex.get("differs_only_above_bit_31") and where == ["return"]:
        reason = ("reference and lifted IR differ only in the upper 32 bits of the return register "
                  "(does not matter for a 32-bit return type)")
    else:
        reason = "reference and lifted IR disagree on at least one input"
    return _result("mismatch", reason, name, arch, ms, cex, cov)
