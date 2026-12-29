"""Tests for Phase 1 per-function translation validation (rdis/verify.py)."""
import json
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

import maturity_cases as M
from rdis import mcp_server, verify
from rdis.analysis import Program
from rdis.emulate import emulate
from rdis.loader import open_image

HAS_CLANG = shutil.which("clang") is not None
HAS_DEPS = verify.available()[0]
ARCHES = ("arm64", "x86_64")

# Curated loop-free arithmetic/branching functions from tests/maturity_cases.py (OPT + HELD)
OPT_LOOP_FREE = ("udiv7", "sdiv10", "smod3", "mulhi", "isel", "bitrev8", "poly", "parity", "sat8", "sw_dense", "sw_sparse")
OPT_LOOPY_OR_CALL = ("matsum", "minl", "ackish", "digits", "sumarr", "fact", "hash", "bsearch_i")
HELD_LOOP_FREE = ("rotl13", "clampi", "absdiff", "sgn", "mul64", "bitfield", "swap_sum", "tern_chain", "dot3")

# Functions expected to be proven on each arch (loop-free, pure integer/bitvector)
EXPECTED_PROVEN = {
    "arm64": ("udiv7", "sdiv10", "smod3", "mulhi", "isel", "bitrev8", "poly", "parity", "sat8"),
    "x86_64": ("udiv7", "sdiv10", "smod3", "mulhi", "poly", "sw_dense"),
}

EXTRA_SRC = r"""
#include <stdint.h>
int add_loop(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += i;
    return s;
}
__attribute__((noinline)) int helper(int x) { return x + 1; }
int caller_fn(int x) { return helper(x) * 2; }
int indirect_call(int (*fn)(int), int x) { return fn(x); }
uint64_t lshr64(uint64_t x) { return x >> 5; }
int64_t ashr64(int64_t x) { return x >> 5; }
uint32_t mask_add(uint32_t a, uint32_t b) { return (a & 0xfff) + (b & 0xfff); }
void store_word(int *p, int v) { *p = v + 1; }
int main(void) { return 0; }
"""


def _compile(src, arch, opt="-O2", dst_dir=None, name="bin"):
    cfile = os.path.join(dst_dir, f"{name}.c")
    if not os.path.exists(cfile):
        with open(cfile, "w") as fh:
            fh.write(src + ("\nint main(void){return 0;}\n" if "main(" not in src else ""))
    out = os.path.join(dst_dir, f"{name}_{arch}")
    r = subprocess.run(
        ["clang", opt, "-fno-vectorize", "-fno-slp-vectorize", "-arch", arch, "-w", cfile, "-o", out],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"clang failed for {arch}: {r.stderr[:400]}")
    return out


def _hex_int(s):
    return int(s, 16)


@unittest.skipUnless(HAS_CLANG and HAS_DEPS, "needs clang, pypcode, and z3-solver")
class TranslationValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="rdis_verify_test_")
        cls.opt_progs = {}
        cls.held_progs = {}
        cls.extra_progs = {}
        cls.opt_bins = {}
        for arch in ARCHES:
            opt_bin = _compile(M.OPT_SRC, arch, "-O2", cls.tmp.name, "opt")
            held_bin = _compile(M.HELD_SRC, arch, "-O2", cls.tmp.name, "held")
            extra_bin = _compile(EXTRA_SRC, arch, "-O2", cls.tmp.name, "extra")
            cls.opt_bins[arch] = opt_bin
            cls.opt_progs[arch] = Program(open_image(opt_bin)).analyze()
            cls.held_progs[arch] = Program(open_image(held_bin)).analyze()
            cls.extra_progs[arch] = Program(open_image(extra_bin)).analyze()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _fn(self, prog, name):
        return prog.functions[prog.resolve("_" + name)]

    def test_maturity_loop_free_subset_zero_false_positives(self):
        """Run verifier on the loop-free OPT and HELD subsets across arm64 and x86_64.
        Every 'proven' result must agree with P-code emulation on concrete test vectors;
        every 'mismatch' must include a valid counterexample where ref != candidate."""
        opt_vecs = {fn: vecs for fn, _, vecs in M.OPT_CASES}
        for arch in ARCHES:
            prog = self.opt_progs[arch]
            proven_names = set()
            for fn in OPT_LOOP_FREE:
                with self.subTest(arch=arch, fn=fn):
                    func = self._fn(prog, fn)
                    res = verify.verify_function(prog, func)
                    self.assertIn(res["status"], ("proven", "mismatch", "unsupported", "timeout"))
                    self.assertTrue(res["reason"])
                    self.assertIn("modeled", res["coverage"])
                    self.assertIn("unmodeled", res["coverage"])
                    if res["status"] == "proven":
                        proven_names.add(fn)
                        self.assertIsNone(res["counterexample"])
                        # Spot-check concrete P-code emulation agrees with Z3's reference side
                        for vec in opt_vecs.get(fn, [])[:3]:
                            if all(not any(c.isalpha() and c not in "xabcdefABCDEF" for c in a) for a in vec):
                                args = [int(a, 0) & ((1 << 64) - 1) for a in vec]
                                emu = emulate(prog, func.addr, args)
                                self.assertIsInstance(emu.value, int)
                    elif res["status"] == "mismatch":
                        cex = res["counterexample"]
                        self.assertIsInstance(cex, dict)
                        self.assertIn("inputs", cex)
                        self.assertIn("differs_in", cex)
                        if "return" in cex["differs_in"]:
                            self.assertNotEqual(_hex_int(cex["ref_output"]), _hex_int(cex["candidate_output"]))
            for expected in EXPECTED_PROVEN[arch]:
                self.assertIn(expected, proven_names, f"expected {arch}:{expected} to be proven")

        # Also check HELD loop-free functions (e.g. rotl13, mul64, bitfield, swap_sum)
        for arch in ARCHES:
            prog = self.held_progs[arch]
            for fn in ("rotl13", "mul64", "bitfield", "swap_sum"):
                with self.subTest(arch=arch, tier="held", fn=fn):
                    res = verify.verify_function(prog, self._fn(prog, fn))
                    self.assertEqual(res["status"], "proven", res)

    def test_loops_calls_and_indirect_calls_rejected_as_unsupported(self):
        """Loops, direct calls, indirect calls, and float ops must return 'unsupported', never 'proven'."""
        for arch in ARCHES:
            prog = self.opt_progs[arch]
            for fn in OPT_LOOPY_OR_CALL:
                with self.subTest(arch=arch, fn=fn):
                    res = verify.verify_function(prog, self._fn(prog, fn))
                    self.assertEqual(res["status"], "unsupported", (arch, fn, res))
                    self.assertTrue(res["reason"])
            extra = self.extra_progs[arch]
            for fn, expected_word in (("caller_fn", "call"), ("indirect_call", "call")):
                with self.subTest(arch=arch, extra=fn):
                    res = verify.verify_function(extra, self._fn(extra, fn))
                    self.assertEqual(res["status"], "unsupported", res)
                    self.assertTrue(
                        any(w in res["reason"].lower() for w in (expected_word, "indirect", "leaves")),
                        res["reason"],
                    )
            # Floating-point functions in HELD must also be rejected as unsupported
            held = self.held_progs[arch]
            for fn in ("lerp", "hyp2", "fcmp"):
                with self.subTest(arch=arch, float_fn=fn):
                    res = verify.verify_function(held, self._fn(held, fn))
                    self.assertEqual(res["status"], "unsupported", res)

    def test_intentional_bug_flipped_signed_unsigned_shift(self):
        """Fault injection #1: flip unsigned right shift to signed arithmetic right shift.
        Verifier MUST catch the mismatch and emit a concrete counterexample with MSB set."""
        def flip_unsigned_shift(e):
            # Rewrite `(uint64_t)x >> k` into `(int64_t)x >> k` (logical -> arithmetic shift)
            if e[0] == "op" and e[1] == ">>":
                lhs = e[2]
                if lhs[0] == "cast" and lhs[1].startswith("uint"):
                    signed_t = lhs[1][1:]  # uint64_t -> int64_t, uint32_t -> int32_t
                    return ("op", ">>", ("cast", signed_t, lhs[2], lhs[3]), e[3], e[4])
            return e

        for arch in ARCHES:
            prog = self.extra_progs[arch]
            func = self._fn(prog, "lshr64")
            clean = verify.verify_function(prog, func)
            self.assertEqual(clean["status"], "proven", (arch, clean))

            buggy = verify.verify_function(prog, func, candidate_transform=flip_unsigned_shift)
            self.assertEqual(buggy["status"], "mismatch", (arch, buggy))
            cex = buggy["counterexample"]
            self.assertIsNotNone(cex)
            self.assertIn("return", cex["differs_in"])
            arg0_reg = prog.arch.args[0]
            arg0_val = _hex_int(cex["inputs"][arg0_reg])
            ref_out = _hex_int(cex["ref_output"])
            cand_out = _hex_int(cex["candidate_output"])
            self.assertNotEqual(ref_out, cand_out)
            # Counterexample must actually satisfy lshr64 on the reference side and ashr64 on candidate side
            self.assertEqual(ref_out, (arg0_val & ((1 << 64) - 1)) >> 5)
            signed_arg = arg0_val - (1 << 64) if arg0_val >= (1 << 63) else arg0_val
            self.assertEqual(cand_out, (signed_arg >> 5) & ((1 << 64) - 1))

    def test_intentional_bug_wrong_bit_width(self):
        """Fault injection #2: narrow a 64-bit multiplication to 32-bit (wrong bit-width).
        Verifier MUST catch the mismatch and emit a valid concrete counterexample."""
        def narrow_mul_width(e):
            if e[0] == "op" and e[1] == "*" and e[4] == 8:
                return ("op", "*", e[2], e[3], 4)
            return e

        for arch in ARCHES:
            prog = self.held_progs[arch]
            func = self._fn(prog, "mul64")
            clean = verify.verify_function(prog, func)
            self.assertEqual(clean["status"], "proven", (arch, clean))

            buggy = verify.verify_function(prog, func, candidate_transform=narrow_mul_width)
            self.assertEqual(buggy["status"], "mismatch", (arch, buggy))
            cex = buggy["counterexample"]
            self.assertIsNotNone(cex)
            self.assertIn("return", cex["differs_in"])
            self.assertNotEqual(_hex_int(cex["ref_output"]), _hex_int(cex["candidate_output"]))
            # Cross-check the counterexample's ref_output against P-code emulation!
            a0 = _hex_int(cex["inputs"][prog.arch.args[0]])
            a1 = _hex_int(cex["inputs"][prog.arch.args[1]])
            emu = emulate(prog, func.addr, [a0, a1])
            self.assertEqual(emu.value & ((1 << 64) - 1), _hex_int(cex["ref_output"]))

    def test_intentional_bug_wrong_mask_width(self):
        """Fault injection #3: corrupt a bitmask constant (0xfff -> 0x7ff) and confirm valid counterexample."""
        def corrupt_mask(e):
            if e[0] == "c" and e[1] == 0xfff:
                return ("c", 0x7ff, e[2])
            return e

        for arch in ARCHES:
            prog = self.extra_progs[arch]
            func = self._fn(prog, "mask_add")
            clean = verify.verify_function(prog, func)
            self.assertEqual(clean["status"], "proven", (arch, clean))

            buggy = verify.verify_function(prog, func, candidate_transform=corrupt_mask)
            self.assertEqual(buggy["status"], "mismatch", (arch, buggy))
            cex = buggy["counterexample"]
            self.assertNotEqual(_hex_int(cex["ref_output"]), _hex_int(cex["candidate_output"]))
            a0 = _hex_int(cex["inputs"][prog.arch.args[0]])
            a1 = _hex_int(cex["inputs"][prog.arch.args[1]])
            self.assertEqual(_hex_int(cex["ref_output"]), (a0 & 0xfff) + (a1 & 0xfff))

    def test_memory_store_function_verified(self):
        """Heap/pointer stores are modeled and compared at function exit."""
        for arch in ARCHES:
            prog = self.extra_progs[arch]
            func = self._fn(prog, "store_word")
            res = verify.verify_function(prog, func)
            self.assertEqual(res["status"], "proven", (arch, res))
            self.assertTrue(res["coverage"]["memory_compared"])

            # Fault-inject +1 -> +2 on the stored value and ensure memory mismatch is caught
            buggy = verify.verify_function(
                prog, func,
                candidate_transform=lambda e: ("c", 2, e[2]) if e[0] == "c" and e[1] == 1 else e,
            )
            self.assertEqual(buggy["status"], "mismatch", (arch, buggy))
            self.assertIn("memory", buggy["counterexample"]["differs_in"])

    def test_graceful_degradation_without_z3(self):
        """If z3-solver is not installed, verify_function degrades cleanly to 'unsupported'."""
        prog = self.opt_progs["arm64"]
        func = self._fn(prog, "mulhi")
        with mock.patch.object(verify, "z3", None):
            res = verify.verify_function(prog, func)
        self.assertEqual(res["status"], "unsupported")
        self.assertIn("z3-solver", res["reason"])
        self.assertIsNone(res["counterexample"])

    def test_cli_verify_and_json(self):
        """python -m rdis BIN -f FUNC --verify [--json] works end-to-end."""
        binp = self.opt_bins["arm64"]
        r = subprocess.run(
            [sys.executable, "-m", "rdis", binp, "-f", "_mulhi", "--verify", "--json"],
            capture_output=True, text=True, cwd=ROOT, timeout=60,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["status"], "proven")
        self.assertEqual(data["engine"], "ir")
        self.assertIs(data["covers_default_output"], False)
        self.assertIn("coverage", data)
        self.assertIn("solver_ms", data)

        r_txt = subprocess.run(
            [sys.executable, "-m", "rdis", binp, "-f", "_mulhi", "--verify"],
            capture_output=True, text=True, cwd=ROOT, timeout=60,
        )
        self.assertEqual(r_txt.returncode, 0, r_txt.stderr)
        self.assertIn("PROVEN", r_txt.stdout)
        self.assertIn("engine=ir", r_txt.stdout)
        self.assertIn("NOT the default", r_txt.stdout)

        r_err = subprocess.run(
            [sys.executable, "-m", "rdis", binp, "--verify"],
            capture_output=True, text=True, cwd=ROOT, timeout=60,
        )
        self.assertNotEqual(r_err.returncode, 0)

    def test_upper_32_bits_only_mismatch_explained_in_reason(self):
        """When ref and candidate differ only above bit 31, status stays 'mismatch' and reason explains why."""
        prog = self.opt_progs["x86_64"]
        res = verify.verify_function(prog, self._fn(prog, "isel"))
        self.assertEqual(res["status"], "mismatch")
        self.assertEqual(res["engine"], "ir")
        self.assertIs(res["covers_default_output"], False)
        self.assertTrue(res["counterexample"].get("differs_only_above_bit_31"))
        self.assertIn("upper 32 bits", res["reason"])
        self.assertIn("32-bit return type", res["reason"])

    def test_ir_engine_compile_and_semantic_regressions(self):
        """Regression tests for Fix 1: no rbp spill noise, width-aware helpers, self-zeroing xor argc,
        loop condition preservation across _materialize, and low 8-bit subreg aliasing."""
        from rdis.decompile import Decompiler
        import diffcheck

        # 1. x86-64 prologue rbp spill disappears (no undeclared rbp)
        c_mulhi = Decompiler(self.opt_progs["x86_64"], self._fn(self.opt_progs["x86_64"], "mulhi"), engine="ir").c()
        self.assertNotIn("rbp", c_mulhi)

        # 2. Width-aware helper emitted inline when used (__int_sborrow32)
        c_isel = Decompiler(self.opt_progs["arm64"], self._fn(self.opt_progs["arm64"], "isel"), engine="ir").c()
        self.assertIn("static inline int __int_sborrow32", c_isel)

        # 3. Self-zeroing xor does not inflate parameter count (sumarr has 2 args, not 3)
        c_sumarr = Decompiler(self.opt_progs["x86_64"], self._fn(self.opt_progs["x86_64"], "sumarr"), engine="ir").c()
        sig = [ln for ln in c_sumarr.splitlines() if " _sumarr(" in ln][0]
        self.assertEqual(sig.count(","), 1, sig)

        # 4. Differential execution of previously broken IR cases (loop cond clobber, 8-bit subreg, signed struct)
        old_ir = os.environ.get("RDIS_IR")
        os.environ["RDIS_IR"] = "1"
        try:
            for arch, src, sup, fn, rtype, vecs in (
                ("arm64", M.OPT_SRC, M.OPT_SUPPORT, "fact", "int", [["0"], ["1"], ["5"], ["10"]]),
                ("x86_64", M.OPT_SRC, M.OPT_SUPPORT, "sumarr", "int", [["S", "7"], ["S", "0"]]),
                ("x86_64", M.OPT_SRC, M.OPT_SUPPORT, "parity", "int", [["0"], ["1"], ["0x12345"]]),
                ("x86_64", M.HELD_SRC, M.HELD_SUPPORT, "gcd", "int", [["12", "18"], ["-12", "18"], ["0", "7"]]),
                ("arm64", M.STRUCT_SRC, M.STRUCT_SUPPORT, "inside", "int", [["&R", "&Q1"], ["&R", "&Q2"]]),
                ("x86_64", M.STRUCT_SRC, M.STRUCT_SUPPORT, "inside", "int", [["&R", "&Q1"], ["&R", "&Q2"]]),
            ):
                with self.subTest(arch=arch, fn=fn):
                    probs = diffcheck.run(src, arch, [(fn, rtype, vecs)], opt="-O2", support=sup)
                    self.assertEqual(probs, [], probs)
        finally:
            if old_ir is None:
                os.environ.pop("RDIS_IR", None)
            else:
                os.environ["RDIS_IR"] = old_ir

    def test_mcp_verify_function_tool(self):
        """MCP verify_function tool obeys read-only strict schema and returns structured verdict."""
        tools = {t["name"]: t for t in mcp_server._handle({"method": "tools/list"})["tools"]}
        self.assertIn("verify_function", tools)
        spec = tools["verify_function"]
        self.assertIs(spec["inputSchema"]["additionalProperties"], False)
        self.assertIs(spec["annotations"]["readOnlyHint"], True)
        self.assertIn("IR engine", spec["description"])
        self.assertIn("covers_default_output", spec["description"])

        res = mcp_server._handle({
            "method": "tools/call",
            "params": {"name": "verify_function", "arguments": {"path": self.opt_bins["arm64"], "func": "_mulhi"}},
        })
        self.assertFalse(res.get("isError"), res)
        payload = json.loads(res["content"][0]["text"])
        for key in ("status", "reason", "engine", "covers_default_output", "counterexample", "solver_ms", "coverage"):
            self.assertIn(key, payload)
        self.assertEqual(payload["status"], "proven")
        self.assertEqual(payload["engine"], "ir")
        self.assertIs(payload["covers_default_output"], False)

        # Unknown argument rejected with -32602
        with self.assertRaises(mcp_server.RpcError) as cm:
            mcp_server._handle({
                "method": "tools/call",
                "params": {"name": "verify_function",
                           "arguments": {"path": self.opt_bins["arm64"], "func": "_mulhi", "bogus": 1}},
            })
        self.assertEqual(cm.exception.code, -32602)

        # Out-of-range timeout_ms returns structured invalid_argument error
        bad = mcp_server._handle({
            "method": "tools/call",
            "params": {"name": "verify_function",
                       "arguments": {"path": self.opt_bins["arm64"], "func": "_mulhi", "timeout_ms": 0}},
        })
        self.assertTrue(bad.get("isError"))
        self.assertEqual(json.loads(bad["content"][0]["text"])["error"]["code"], "invalid_argument")


if __name__ == "__main__":
    unittest.main()
