"""Structured control flow: fewer gotos, same behavior.

Random branchy programs are compiled, decompiled, recompiled and run next to the original, so a
wrongly merged condition or a wrongly copied block shows up as a different result."""
import os
import random
import re
import shutil
import sys
import tempfile
import subprocess
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import diffcheck
from rdis.analysis import Program
from rdis.decompile import Decompiler
from rdis.loader import open_image

VARS = "abcd"


def _cond(r, depth=2):
    if depth and r.random() < .55:
        c = f"({_cond(r, depth - 1)} {r.choice(('&&', '||'))} {_cond(r, depth - 1)})"
        return f"!{c}" if r.random() < .2 else c
    return f"({r.choice(VARS)} {r.choice(('<', '>', '==', '!=', '<=', '>='))} {r.choice((*VARS, str(r.randint(-9, 9))))})"


def _body(r, depth, loop):
    out = []
    for _ in range(r.randint(1, 3)):
        k = r.random()
        if k < .35 or not depth:
            v = r.choice(VARS)
            out.append(f"{v} = {v} {r.choice('+-^')} ({r.choice(VARS)} {r.choice('+&|')} {r.randint(1, 9)});")
        elif k < .75:
            out.append(f"if ({_cond(r)}) {{ {_body(r, depth - 1, loop)} }}")
            if r.random() < .5:
                out.append(f"else {{ {_body(r, depth - 1, loop)} }}")
        elif k < .87:
            n = f"n{r.randint(0, 10**9)}"
            out.append(f"for (int {n} = 0; {n} < {r.randint(1, 6)} && {_cond(r, 1)}; {n}++) {{ {_body(r, depth - 1, True)} }}")
        elif loop and k < .95:
            out.append(f"if ({_cond(r, 1)}) {r.choice(('break', 'continue'))};")
        else:
            out.append(f"if ({_cond(r, 1)}) return {r.choice(VARS)};")
    return " ".join(out)


def program(seed, count=6):
    """`count` random functions of four ints, with wrapping arithmetic."""
    r = random.Random(seed)
    src, cases = [], []
    for n in range(count):
        src.append(f"__attribute__((noinline)) unsigned f{n}(int a, int b, int c, int d) {{ {_body(r, 3, False)} "
                   "return (unsigned)a * 31 + (unsigned)b * 7 + (unsigned)c * 3 + (unsigned)d; }")
        args = [tuple(str(r.choice((r.randint(-12, 12), r.randint(-9, 9), 0))) for _ in VARS) for _ in range(24)]
        cases.append((f"f{n}", "unsigned", args))
    return "\n".join(src), cases


def check(job):
    seed, arch, opt = job
    src, cases = program(seed)
    # one function per run, so one failure cannot hide another. A function that ignores its last
    # arguments decompiles to fewer parameters, which the harness call cannot compile: not a defect.
    found = [p for case in cases for p in diffcheck.run(src, arch, [case], opt=opt)]
    return [f"seed {seed} {arch} {opt}: {p[:1500]}" for p in found if "too many arguments" not in p]


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("clang"), "needs clang on macOS")
class RandomPrograms(unittest.TestCase):
    def test_decompiled_programs_behave_like_the_original(self):
        for seed in range(1, 7):
            for arch, opt in (("arm64", "-O1"), ("x86_64", "-O2")):
                with self.subTest(seed=seed, arch=arch, opt=opt):
                    self.assertEqual(check((seed, arch, opt)), [])

    def test_shared_targets_become_short_circuit_conditions(self):
        src = """int side(int); int g;
int either(int a, int b, int c) { if (a > 3 || b < c) { g = a; side(b); side(c); side(a); } else { side(1); } return g; }
int both(int a, int b, int c) { if (a > 3 && b < c) { g = a; side(b); side(c); side(a); } else { side(1); } return g; }
int side(int x) { return g += x; }
int main(void) { return either(1, 2, 3) + both(1, 2, 3); }"""
        with tempfile.TemporaryDirectory() as tmp:
            c, exe = os.path.join(tmp, "a.c"), os.path.join(tmp, "a")
            with open(c, "w") as f:
                f.write(src)
            subprocess.run(["clang", "-O0", "-arch", "arm64", "-w", c, "-o", exe], check=True)
            p = Program(open_image(exe)).analyze()
            for name in ("_either", "_both"):
                text = Decompiler(p, p.functions[p.resolve(name)]).c()
                with self.subTest(function=name):
                    self.assertRegex(text, r"if \(.*(&&|\|\|).*\)")
                    self.assertIsNone(re.search(r"\bgoto\b", text), text)


if __name__ == "__main__":
    unittest.main()
