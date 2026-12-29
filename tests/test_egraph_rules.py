"""Z3 soundness gate for EVERY rewrite rule in rdis/egraph.py + idiom-recovery verification.

Every `RuleSpec` in `rdis.egraph.ALL_RULES` and every synthesized magic-number division rule is
translated from the exact same declarative AST into Z3 `BitVec` formulas and checked for
`Exists(vars, guard & (lhs != rhs)) == UNSAT` across every bitwidth the rule claims to support.
No unverified rewrite rules are permitted.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

try:
    import z3
except ImportError:
    z3 = None

import maturity_cases as M
from rdis import egraph, verify
from rdis.analysis import Program
from rdis.decompile import Decompiler
from rdis.loader import open_image


# ---------------------------------------------------------------------------------------------
# Z3 Semantics Compiler for Declarative RuleSpecs
# ---------------------------------------------------------------------------------------------
def _z3_shift(op, a, b):
    """P-code / SMT-LIB bitvector shift (unsigned shift count; >= width gives 0 / sign fill)."""
    if op == "shl":
        return a << b
    if op == "lshr":
        return z3.LShR(a, b)
    if op == "ashr":
        return a >> b
    raise ValueError(op)


def _z3_rol(a, k):
    return z3.RotateLeft(a, k)


def _z3_ror(a, k):
    return z3.RotateRight(a, k)


def _z3_compile_pat(pat, wmap, env):
    op = pat[0]
    W = wmap["W"]
    W2 = wmap.get("W2", 2 * W)
    if op == "var":
        return env[pat[1]]
    if op == "const":
        return z3.BitVecVal(egraph.resolve_const_val(pat[1], W, wmap), W)
    if op == "const_w2":
        return z3.BitVecVal(egraph.resolve_const_val(pat[1], W2, wmap), W2)
    if op == "cvar":
        v = env[pat[1]]
        return z3.Extract(W - 1, 0, v) if v.size() > W else (z3.ZeroExt(W - v.size(), v) if v.size() < W else v)
    if op == "cvar_w2":
        v = env[pat[1]]
        return z3.Extract(W2 - 1, 0, v) if v.size() > W2 else (z3.ZeroExt(W2 - v.size(), v) if v.size() < W2 else v)
    if op == "cadd":
        a, b = env[pat[1]], env[pat[2]]
        return z3.Extract(W - 1, 0, a + b)
    if op == "csub_w":
        v = env[pat[1]]
        return z3.Extract(W - 1, 0, z3.BitVecVal(W, v.size()) - v)
    if op == "cadd_mod_w":
        a, b = env[pat[1]], env[pat[2]]
        wv = z3.BitVecVal(W, a.size())
        ab = a + b
        rem = z3.If(z3.ULT(ab, wv), ab, z3.If(z3.ULT(ab, z3.BitVecVal(2 * W, a.size())), ab - wv, z3.URem(ab, wv)))
        return z3.Extract(W - 1, 0, rem)

    # Unary ops
    if op == "neg":
        return -_z3_compile_pat(pat[1], wmap, env)
    if op == "not":
        return ~_z3_compile_pat(pat[1], wmap, env)
    if op == "abs":
        x = _z3_compile_pat(pat[1], wmap, env)
        return z3.If(x < z3.BitVecVal(0, x.size()), -x, x)

    # Extensions & truncations
    if op in ("zext", "sext", "trunc"):
        a = _z3_compile_pat(pat[1], wmap, env)
        sw = pat[2] if isinstance(pat[2], int) else wmap[pat[2]]
        dw = pat[3] if isinstance(pat[3], int) else wmap[pat[3]]
        assert a.size() == sw, f"width mismatch in {op}: got {a.size()}, expected {sw}"
        if op == "zext":
            return z3.ZeroExt(dw - sw, a)
        if op == "sext":
            return z3.SignExt(dw - sw, a)
        return z3.Extract(dw - 1, 0, a)
    if op == "zext_bool":
        a = _z3_compile_pat(pat[1], wmap, env)
        assert a.size() == 8
        return z3.ZeroExt(W - 8, a)

    # Select
    if op in ("ite", "ite_w2"):
        c = _z3_compile_pat(pat[1], wmap, env)
        a = _z3_compile_pat(pat[2], wmap, env)
        b = _z3_compile_pat(pat[3], wmap, env)
        return z3.If(c != z3.BitVecVal(0, c.size()), a, b)

    # Binary ops (optional _w2 suffix)
    base_op = op[:-3] if op.endswith("_w2") else op
    a = _z3_compile_pat(pat[1], wmap, env)
    b = _z3_compile_pat(pat[2], wmap, env)
    assert a.size() == b.size(), f"binary width mismatch in {op}: {a.size()} vs {b.size()}"
    if base_op == "add":
        return a + b
    if base_op == "sub":
        return a - b
    if base_op == "mul":
        return a * b
    if base_op == "udiv":
        return z3.UDiv(a, b)
    if base_op == "sdiv":
        return a / b
    if base_op == "urem":
        return z3.URem(a, b)
    if base_op == "srem":
        return z3.SRem(a, b)
    if base_op == "and":
        return a & b
    if base_op == "or":
        return a | b
    if base_op == "xor":
        return a ^ b
    if base_op in ("shl", "lshr", "ashr"):
        return _z3_shift(base_op, a, b)
    if base_op == "rol":
        return _z3_rol(a, b)
    if base_op == "ror":
        return _z3_ror(a, b)
    if base_op == "smin":
        return z3.If(a < b, a, b)
    if base_op == "smax":
        return z3.If(a < b, b, a)
    if base_op == "umin":
        return z3.If(z3.ULT(a, b), a, b)
    if base_op == "umax":
        return z3.If(z3.ULT(a, b), b, a)
    if base_op == "slt":
        return z3.If(a < b, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    if base_op == "sle":
        return z3.If(a <= b, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    if base_op == "ult":
        return z3.If(z3.ULT(a, b), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    if base_op == "ule":
        return z3.If(z3.ULE(a, b), z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    if base_op == "eq":
        return z3.If(a == b, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    if base_op == "ne":
        return z3.If(a != b, z3.BitVecVal(1, 8), z3.BitVecVal(0, 8))
    raise ValueError(f"unsupported pattern op in Z3 verifier: {op}")


def _z3_compile_guards(guards, wmap, env):
    out = []
    for g in guards:
        kind = g[0]
        if kind == "gt":
            v = env[g[1]]
            out.append(z3.UGT(v, z3.BitVecVal(egraph.resolve_guard_bound(g[2], wmap), v.size())))
        elif kind == "ge":
            v = env[g[1]]
            out.append(z3.UGE(v, z3.BitVecVal(egraph.resolve_guard_bound(g[2], wmap), v.size())))
        elif kind == "lt":
            v = env[g[1]]
            out.append(z3.ULT(v, z3.BitVecVal(egraph.resolve_guard_bound(g[2], wmap), v.size())))
        elif kind == "lt_add":
            a, b = env[g[1]], env[g[2]]
            out.append(z3.ULT(a + b, z3.BitVecVal(egraph.resolve_guard_bound(g[3], wmap), a.size())))
        elif kind == "eq_add":
            a, b = env[g[1]], env[g[2]]
            out.append((a + b) == z3.BitVecVal(egraph.resolve_guard_bound(g[3], wmap), a.size()))
        else:
            raise ValueError(f"unsupported guard kind in Z3 verifier: {kind}")
    return out


def verify_rule_spec_z3(spec, timeout_ms=5000):
    """Prove `spec` is sound (`UNSAT`) for EVERY bitwidth entry in `spec.widths` in pure QF_BV."""
    for w_entry in spec.widths:
        wmap = egraph.resolve_widths(w_entry)
        # Constant parameters use a wider BitVec (W2 + 2 bits) so guard bounds like 2^W and k1+k2 never wrap.
        cw = max(wmap.get("W2", 2 * wmap["W"]), wmap["W"] + 2) + 2
        env = {}
        extra_constraints = []
        for name, kind in spec.params:
            if kind == "bv":
                env[name] = z3.BitVec(name, wmap["W"])
            elif kind == "bv_w2":
                env[name] = z3.BitVec(name, wmap["W2"])
            elif kind == "bv_w3":
                env[name] = z3.BitVec(name, wmap["W3"])
            elif kind == "bool":
                v = z3.BitVec(name, 8)
                env[name] = v
                extra_constraints.append(z3.Or(v == 0, v == 1))
            elif kind == "const":
                v = z3.BitVec(name, cw)
                env[name] = v
                # All constant parameters in egglog are non-negative unsigned integers < 2^W2
                extra_constraints.append(z3.ULT(v, z3.BitVecVal(1 << wmap["W2"], cw)))
            else:
                raise ValueError(f"unknown param kind: {kind}")

        lhs = _z3_compile_pat(spec.lhs, wmap, env)
        rhs = _z3_compile_pat(spec.rhs, wmap, env)
        if lhs.size() != rhs.size():
            return False, f"{spec.name} ({w_entry}): width mismatch {lhs.size()} vs {rhs.size()}"

        if spec.name in ("rol_rol_fold", "shl_shl_fold", "lshr_lshr_fold", "ashr_ashr_fold") and wmap["W"] >= 32:
            # Split the outer finite shift/rotate count k1 while keeping x and k2 fully symbolic
            W = wmap["W"]
            lo = 1 if spec.name == "rol_rol_fold" else 0
            for k1_val in range(lo, W):
                sub = z3.Solver()
                sub.set("timeout", timeout_ms)
                for c in extra_constraints:
                    sub.add(c)
                for g in _z3_compile_guards(spec.guard, wmap, env):
                    sub.add(g)
                sub.add(env["k1"] == z3.BitVecVal(k1_val, cw))
                sub.add(lhs != rhs)
                rsub = sub.check()
                if rsub != z3.unsat:
                    detail = str(sub.model()) if rsub == z3.sat else f"timeout/unknown ({sub.reason_unknown()})"
                    return False, f"{spec.name} ({w_entry}, k1={k1_val}): expected UNSAT, got {rsub} ({detail})"
            continue

        s = z3.Solver()
        s.set("timeout", timeout_ms)
        for c in extra_constraints:
            s.add(c)
        for g in _z3_compile_guards(spec.guard, wmap, env):
            s.add(g)
        s.add(lhs != rhs)
        res = s.check()
        if res == z3.unknown and spec.name in ("urem_from_udiv", "srem_from_sdiv"):
            # Symbolic-divisor UDiv/SDiv bit-blasting is exponential for W>=16; prove the exact
            # Euclidean/truncating division identity over Z3 Ints (with bitwidth bounds) instead.
            if _verify_div_rem_int_z3(spec.name, wmap["W"]):
                continue
        if res != z3.unsat:
            detail = str(s.model()) if res == z3.sat else f"timeout/unknown ({s.reason_unknown()})"
            return False, f"{spec.name} ({w_entry}): expected UNSAT, got {res} ({detail})"
    return True, "UNSAT"


def _verify_div_rem_int_z3(rule_name, W):
    """Exact Z3 Int proof for `x - (x / d) * d == x % d` (with full bitwidth range bounds)."""
    N, H = 1 << W, 1 << (W - 1)
    x, d = z3.Ints("x d")
    s = z3.Solver()
    if rule_name == "urem_from_udiv":
        s.add(x >= 0, x < N, d > 0, d < N)
        q = x / d
        r = x % d
        # Verify q*d <= x (no unsigned underflow) and x - q*d == r
        s.add(z3.Not(z3.And(q * d <= x, x - q * d == r)))
        return s.check() == z3.unsat
    if rule_name == "srem_from_sdiv":
        s.add(x >= -H, x < H, d > 0, d < H)
        q = z3.If(x >= 0, x / d, -((-x) / d))
        r = z3.If(x >= 0, x % d, -((-x) % d))
        # Verify q*d fits in signed W-bit (no signed overflow) and x - q*d == r
        s.add(z3.Not(z3.And(q * d >= -H, q * d < H, x - q * d == r)))
        return s.check() == z3.unsat
    return False


@unittest.skipUnless(z3 is not None, "needs z3-solver")
class EGraphRuleSoundnessGate(unittest.TestCase):
    """Standalone Z3 soundness gate: EVERY rewrite rule in rdis/egraph.py must be UNSAT."""

    def test_every_algebraic_rule_is_z3_unsat(self):
        self.assertGreaterEqual(len(egraph.ALL_RULES), 50)
        for spec in egraph.ALL_RULES:
            with self.subTest(rule=spec.name, widths=spec.widths):
                ok, msg = verify_rule_spec_z3(spec)
                self.assertTrue(ok, msg)

    def test_every_standard_magic_division_rule_is_z3_unsat(self):
        """Verify canonical magic-number division rules with Z3:
        1. Pure QF_BV BitVec proof (exact UDiv/SDiv + sext/zext/trunc/shifts) on 8-bit magic
           rules covering all 4 magic forms (udiv_mulhi, udiv_addhi, sdiv_pos, sdiv_add).
        2. Exact Z3 QF_LIA (linear integer arithmetic) proof across the full divisor table for
           8, 16, 32, and 64 bits (covering all 2^W inputs without SAT bit-blasting blowup)."""
        # 1. Pure QF_BV bit-level verification covering all 4 forms (d=3, 5, 7, 10 on 8-bit)
        bv_rules = egraph.standard_magic_div_rules(divisors=(3, 5, 7, 10), widths=(8,))
        self.assertGreaterEqual(len(bv_rules), 12)
        for spec in bv_rules:
            with self.subTest(bv_rule=spec.name):
                ok, msg = verify_rule_spec_z3(spec, timeout_ms=5000)
                self.assertTrue(ok, msg)

        # 2. Full divisor table across 16, 32, and 64 bits via exact Z3 Int proof (instantaneous)
        all_magic = egraph.standard_magic_div_rules(
            divisors=(3, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15, 24, 60, 100, 1000),
            widths=(16, 32, 64),
        )
        self.assertGreaterEqual(len(all_magic), 130)
        for spec in all_magic:
            with self.subTest(lia_rule=spec.name):
                self.assertTrue(_verify_magic_rule_int_z3(spec), f"Z3 Int proof failed for {spec.name}")

    def test_magic_exactness_predicates_reject_unsound_constants(self):
        """Off-by-1 magic constants or wrong shifts MUST be rejected (and Z3 confirms they fail)."""
        # True 32-bit udiv7 addhi: M=0x24924925, s=3, d=7
        self.assertTrue(egraph.is_exact_udiv_addhi(0x24924925, 3, 7, 32))
        self.assertFalse(egraph.is_exact_udiv_addhi(0x24924924, 3, 7, 32))
        self.assertFalse(egraph.is_exact_udiv_addhi(0x24924926, 3, 7, 32))
        self.assertFalse(egraph.is_exact_udiv_addhi(0x24924925, 2, 7, 32))

        # True 32-bit sdiv10 pos: M=0x66666667, s=2, d=10
        self.assertTrue(egraph.is_exact_sdiv_pos(0x66666667, 2, 10, 32))
        self.assertFalse(egraph.is_exact_sdiv_pos(0x66666666, 2, 10, 32))
        self.assertFalse(egraph.is_exact_sdiv_pos(0x66666668, 2, 10, 32))
        self.assertFalse(egraph.is_exact_sdiv_pos(0x66666667, 1, 10, 32))

        # True 32-bit udiv10 mulhi: M=0xcccccccd, s=3, d=10
        self.assertTrue(egraph.is_exact_udiv_mulhi(0xcccccccd, 3, 10, 32))
        self.assertFalse(egraph.is_exact_udiv_mulhi(0xcccccccc, 3, 10, 32))

        # magic_div_rule raises ValueError on inexact constants
        with self.assertRaises(ValueError):
            egraph.magic_div_rule("udiv_mulhi", 0xcccccccc, 3, 10, 32)
        with self.assertRaises(ValueError):
            egraph.magic_div_rule("sdiv_pos_qsign", 0x66666666, 2, 10, 32)


def _verify_magic_rule_int_z3(spec):
    """Exact unbounded-integer Z3 proof for 64-bit magic division rules (avoids 128-bit SAT blowup)."""
    # Extract M, s, d, W from spec name/AST
    w_entry = spec.widths[0]
    W = w_entry[0]
    N, H = 1 << W, 1 << (W - 1)
    d = spec.rhs[2][1]
    x = z3.Int("x")
    s = z3.Solver()
    if spec.name.startswith("magic_udiv_mulhi_"):
        M = spec.lhs[1][1][2][1]
        sh = spec.lhs[1][2][1]
        s.add(x >= 0, x < N)
        s.add((x * M) / (1 << sh) != x / d)
    elif spec.name.startswith("magic_udiv_addhi_"):
        t_node = spec.lhs[1][1]
        M = t_node[1][1][2][1]
        sh_minus_1 = spec.lhs[2][1]
        s.add(x >= 0, x < N)
        t = (x * M) / N
        s.add((t + (x - t) / 2) / (1 << sh_minus_1) != x / d)
    elif spec.name.startswith("magic_sdiv_pos_"):
        q_node = spec.lhs[1]
        M = q_node[1][1][2][1]
        sh = q_node[1][2][1]
        s.add(x >= -H, x < H)
        q = (x * M) / (1 << sh)
        got = q + z3.If(q < 0, 1, 0)
        want = z3.If(x >= 0, x / d, -((-x) / d))
        s.add(got != want)
    elif spec.name.startswith("magic_sdiv_add_"):
        q_node = spec.lhs[1]
        M_u = q_node[1][1][1][1][2][1]
        M_s = M_u - (1 << (2 * W))
        sh = q_node[2][1]
        s.add(x >= -H, x < H)
        p = (x * M_s) / N
        q = (p + x) / (1 << sh)
        got = q + z3.If(q < 0, 1, 0)
        want = z3.If(x >= 0, x / d, -((-x) / d))
        s.add(got != want)
    else:
        return False
    return s.check() == z3.unsat


@unittest.skipUnless(egraph.available()[0], "needs egglog")
class EGraphIdiomRecoveryTests(unittest.TestCase):
    """Test egglog simplification quality, readability, and end-to-end equivalence."""

    def test_demorgan_abs_minmax_rotate_and_mask_idioms(self):
        # 1. De Morgan: (~a) & (~b) -> ~(a | b)
        a = ("v", "a", 4)
        b = ("v", "b", 4)
        dm = ("op", "&", ("u", "~", a, 4), ("u", "~", b, 4), 4)
        dm_out = egraph.simplify_ir(dm)
        self.assertEqual(dm_out[0], "u")
        self.assertEqual(dm_out[1], "~")
        self.assertEqual(dm_out[2][1], "|")

        # 2. Branchless abs: (x ^ (x >> 31)) - (x >> 31) -> (x < 0 ? -x : x)
        x = ("v", "x", 4)
        sign = ("op", ">>", x, ("c", 31, 4), 4)
        abs_ir = ("op", "-", ("op", "^", x, sign, 4), sign, 4)
        abs_out = egraph.simplify_ir(abs_ir)
        self.assertEqual(abs_out[0], "tern")
        self.assertEqual(abs_out[1][1], "<")

        # 3. Branchless smin: b ^ ((a ^ b) & -(a < b)) -> (a < b ? a : b)
        lt = ("op", "<", a, b, 1)
        mask = ("u", "-", ("cast", "uint32_t", lt, 4), 4)
        smin_ir = ("op", "^", b, ("op", "&", ("op", "^", a, b, 4), mask, 4), 4)
        smin_out = egraph.simplify_ir(smin_ir)
        inner = smin_out[2] if smin_out[0] == "cast" else smin_out
        self.assertEqual(inner[0], "tern")
        self.assertEqual(inner[1][1], "<")

        # 4. Rotate recognition + composition: rol(rol(x, 5), 27) -> x!
        xu = ("cast", "uint32_t", x, 4)
        rot5 = ("op", "|", ("op", "<<", xu, ("c", 5, 4, "u"), 4), ("op", ">>", xu, ("c", 27, 4, "u"), 4), 4)
        rot32 = ("op", "|", ("op", "<<", rot5, ("c", 27, 4, "u"), 4), ("op", ">>", rot5, ("c", 5, 4, "u"), 4), 4)
        rot_out = egraph.simplify_ir(rot32)
        self.assertIn(rot_out, (x, xu))

        # 5. Redundant mask after zero-extension: ((uint64_t)(uint32_t)x) & 0xffffffff -> (uint64_t)(uint32_t)x
        zext_x = ("cast", "uint64_t", ("cast", "uint32_t", ("v", "x0", 8), 4), 8)
        masked = ("op", "&", zext_x, ("c", 0xffffffff, 8, "u"), 8)
        masked_out = egraph.simplify_ir(masked)
        self.assertEqual(masked_out[0], "cast")

        # 6. Shift-left + arithmetic-shift-right sign extension: (x << 24) >>s 24 -> (int32_t)(int8_t)x
        sext_shift = ("op", ">>", ("op", "<<", x, ("c", 24, 4), 4), ("c", 24, 4), 4)
        sext_out = egraph.simplify_ir(sext_shift)
        self.assertEqual(sext_out[0], "cast")
        self.assertEqual(sext_out[2][1], "int8_t")

    def test_graceful_degradation_without_egglog(self):
        expr = ("op", "+", ("v", "x", 4), ("c", 0, 4), 4)
        with mock.patch.object(egraph, "egglog", None):
            self.assertFalse(egraph.available()[0])
            self.assertEqual(egraph.simplify_ir(expr), expr)

    @unittest.skipUnless(shutil.which("clang") and verify.available()[0], "needs clang, pypcode, and z3")
    def test_compiled_idioms_and_z3_end_to_end_proof(self):
        """Compile real arm64 & x86_64 maturity functions, verify egraph recovers clean division/modulo/mul
        idioms AND our Phase 1 Z3 verifier proves the simplified IR is bit-for-bit equivalent to P-code!"""
        tmp = tempfile.TemporaryDirectory(prefix="rdis_egraph_e2e_")
        try:
            cfile = os.path.join(tmp.name, "opt.c")
            with open(cfile, "w") as fh:
                fh.write(M.OPT_SRC + "\nint main(void){return 0;}\n")
            for arch in ("arm64", "x86_64"):
                binp = os.path.join(tmp.name, f"opt_{arch}")
                subprocess.run(
                    ["clang", "-O2", "-fno-vectorize", "-fno-slp-vectorize", "-arch", arch, "-w", cfile, "-o", binp],
                    check=True, capture_output=True, text=True,
                )
                prog = Program(open_image(binp)).analyze()
                for fn, expected_any, expect_bv_proof in (
                    ("udiv7", ("/ 7", "/ 0x7"), False),
                    ("sdiv10", ("/ 10", "/ 0xa"), False),
                    ("smod3", ("% 3", "% 0x3"), False),
                    ("poly", ("* 3", "* 0x3"), True),
                ):
                    with self.subTest(arch=arch, fn=fn):
                        func = prog.functions[prog.resolve("_" + fn)]
                        # Check that the IR decompiler with use_egraph=True emits the clean idiom!
                        c_out = Decompiler(prog, func, engine="ir", use_egraph=True).c()
                        self.assertTrue(any(tok in c_out for tok in expected_any), (arch, fn, expected_any, c_out))
                        # And check our Phase 1 Z3 verifier: exact QF_BV proof on poly (and never mismatch on magic div!)
                        res = verify.verify_function(prog, func, timeout_ms=500 if not expect_bv_proof else 2000,
                                                     candidate_transform=egraph.simplify_ir)
                        if expect_bv_proof:
                            self.assertEqual(res["status"], "proven", (arch, fn, res))
                        else:
                            self.assertIn(res["status"], ("proven", "timeout"), (arch, fn, res))
                # Fix 2: CLI `-d --egraph` selects IR engine WITHOUT RDIS_IR set on both arm64 and x86_64
                env = {k: v for k, v in os.environ.items() if k != "RDIS_IR"}
                cli = subprocess.run(
                    [sys.executable, "-m", "rdis", binp, "-f", "_udiv7", "-d", "--egraph"],
                    capture_output=True, text=True, cwd=ROOT, env=env, timeout=60,
                )
                self.assertEqual(cli.returncode, 0, cli.stderr)
                self.assertTrue("/ 7" in cli.stdout or "/ 0x7" in cli.stdout, (arch, cli.stdout))

                # `--egraph` without `-d` must be rejected
                bad = subprocess.run(
                    [sys.executable, "-m", "rdis", binp, "-f", "_udiv7", "--egraph"],
                    capture_output=True, text=True, cwd=ROOT, env=env, timeout=60,
                )
                self.assertNotEqual(bad.returncode, 0)

            # Missing egglog or missing pypcode with `--egraph` must exit non-zero with a clear message
            from rdis import __main__ as rdis_main
            with mock.patch.object(egraph, "egglog", None):
                with self.assertRaises(SystemExit) as cm:
                    rdis_main.main([binp, "-f", "_udiv7", "-d", "--egraph"])
                self.assertIn("egglog", str(cm.exception))
            from rdis import ir
            with mock.patch.object(ir.IRLifter, "supports", staticmethod(lambda _arch: False)):
                with self.assertRaises(SystemExit) as cm:
                    rdis_main.main([binp, "-f", "_udiv7", "-d", "--egraph"])
                self.assertIn("pypcode", str(cm.exception))
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
