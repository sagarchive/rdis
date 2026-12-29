"""Regressions: verifier path conditions, frame pointers, argument spills and stack-slot ordering in the IR engine."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

import diffcheck
from rdis import ir, verify
from rdis.analysis import Program
from rdis.loader import open_image

HAS_DEPS = shutil.which("clang") is not None and verify.available()[0]

BRANCHY = """
__attribute__((noinline)) long two(long a, long b, long *p) { if (a == b) { *p = 1; return a + 5; } *p = b; return b * 9; }
int main(void) { return 0; }
"""
RBP_AS_DATA = r"""
__asm__(".text\n.globl _f\n.p2align 4\n_f:\n"
" pushq %rbp\n movl %edi, %ebp\n addl $5, %ebp\n testl %esi, %esi\n je 1f\n"
" movq %rbp, -24(%rsp)\n xorl %ebp, %ebp\n cmpl $3, %esi\n je 2f\n"
" movl -24(%rsp), %eax\n popq %rbp\n retq\n"
"2: movl -24(%rsp), %eax\n addl $1, %eax\n popq %rbp\n retq\n"
"1: movl $7, %eax\n popq %rbp\n retq\n");
extern int f(int, int);
"""
FRAME = """
int g(int *p, int n, int a, int b, int c, int d) {
    int s = 0, t = 1, u = 2, v = 3, w = 4, x = 5, y = 6, z = 7;
    for (int i = 0; i < n; i++) {
        int e = p[i]; s += e*a + z; t ^= s + b; u += t*c; v ^= u + d; w += v*e; x ^= w + a; y += x*b; z ^= y + c;
        if (e & 1) { s ^= z; t += y; } else { u ^= x; v += w; }
    }
    return s ^ t ^ u ^ v ^ w ^ x ^ y ^ z;
}
"""
SIX_ARGS = "long six(long a, long b, long c, long d, long e, long f) { if (a > b) return e * 3 + c; return f * 5 - d; }"
POST_INC = "int cnt(int n) { int i = 0, s = 0; while (i++ != n) s += i; return s; }"


@unittest.skipUnless(HAS_DEPS, "needs clang, pypcode and z3-solver")
class IRRegressionTests(unittest.TestCase):
    def _same(self, src, arch, case, opt, support=""):
        with mock.patch.dict(os.environ, {"RDIS_IR": "1"}):
            self.assertEqual(diffcheck.run(src, arch, [case], opt=opt, support=support), [], (arch, opt))

    def test_verifier_uses_path_conditions(self):
        real = ir.IRLifter.block

        def forced(value):
            def block(lifter, blk):
                out, state = real(lifter, blk), lifter._bstate.get(blk.addr, {})
                if state.get("cond") is not None:
                    state["cond"] = ("c", value, 4)
                    hits.append(blk.addr)
                return out
            return block

        for arch in ("arm64", "x86_64"):
            with tempfile.TemporaryDirectory() as d:
                src, out = os.path.join(d, "a.c"), os.path.join(d, "a")
                with open(src, "w") as fh:
                    fh.write(BRANCHY)
                subprocess.run(["clang", "-O1", "-arch", arch, "-w", src, "-o", out], check=True)
                prog = Program(open_image(out)).analyze()
            func = prog.functions[prog.resolve("_two")]
            with self.subTest(arch=arch, cond="real"):
                self.assertEqual(verify.verify_function(prog, func)["status"], "proven")
            for value in (0, 1):
                hits = []
                with self.subTest(arch=arch, cond=value), mock.patch.object(ir.IRLifter, "block", forced(value)):
                    self.assertEqual(verify.verify_function(prog, func)["status"], "mismatch")
                    self.assertTrue(hits)

    def test_rbp_as_ordinary_register(self):
        self._same(RBP_AS_DATA, "x86_64", ("f", "int", [["10", "1"], ["10", "3"], ["10", "0"], ["-4", "2"]]), "-O1")

    def test_frame_pointer_locals_outside_entry_block(self):
        sup = "static int S[8]={3,-1,4,1,-5,9,2,6};\n"
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                self._same(FRAME, arch, ("g", "int", [["S", "8", "3", "-7", "11", "5"], ["S", "3", "1", "2", "3", "4"]]),
                           "-O1", sup)

    def test_fifth_and_sixth_argument_spills_are_kept(self):
        self._same(SIX_ARGS, "x86_64", ("six", "long", [["1", "2", "3", "4", "5", "6"], ["9", "2", "3", "4", "5", "6"]]), "-O0")

    def test_stack_slot_read_before_overwrite(self):
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                self._same(POST_INC, arch, ("cnt", "int", [["0"], ["1"], ["5"]]), "-O0")


if __name__ == "__main__":
    unittest.main()
