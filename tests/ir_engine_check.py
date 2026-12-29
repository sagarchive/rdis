"""Measure IR-engine (RDIS_IR=1) pass rate across opt, held, and struct tiers at -O2.

    python tests/ir_engine_check.py [--egraph] [--verbose]
"""
import argparse
import os
import subprocess
import sys

os.environ["RDIS_IR"] = "1"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import diffcheck
import maturity_cases as M
from rdis.decompile import Decompiler


def classify(probs):
    if not probs:
        return "ok"
    p = probs[0]
    if p.startswith("decompiled C did not compile"):
        return "no-compile"
    if p.startswith("MISMATCH"):
        return "wrong"
    return "other"


def main(argv=None):
    ap = argparse.ArgumentParser(description="IR engine maturity check (opt, held, struct at -O2)")
    ap.add_argument("--egraph", action="store_true", help="enable egglog e-graph simplification")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every non-ok case with details")
    args = ap.parse_args(argv)

    if args.egraph:
        diffcheck.Decompiler = lambda prog, func, *a, **kw: Decompiler(prog, func, *a, use_egraph=True, **kw)

    tiers = ("opt", "held", "struct")
    archs = ("arm64", "x86_64")
    per_arch = {a: {"ok": 0, "no-compile": 0, "wrong": 0, "other": 0} for a in archs}
    totals = {"ok": 0, "no-compile": 0, "wrong": 0, "other": 0}

    for tier in tiers:
        src, sup, cases, _, _ = M.TIERS[tier]
        for arch in archs:
            for case in cases:
                try:
                    probs = diffcheck.run(src, arch, [case], opt="-O2", support=sup)
                except subprocess.TimeoutExpired:
                    probs = [f"harness timed out ({arch}) in {case[0]}"]
                cat = classify(probs)
                per_arch[arch][cat] += 1
                totals[cat] += 1
                if args.verbose and cat != "ok":
                    print(f"{cat:10} {arch:6} {tier:6} {case[0]:15} {probs[0][:260]}")

    for arch in archs:
        c = per_arch[arch]
        tot = sum(c.values())
        print(f"{arch:6}: {c['ok']} ok, {c['no-compile']} no-compile, {c['wrong']} wrong, {c['other']} other (total {tot})")
    tot = sum(totals.values())
    print(f"TOTAL : {totals['ok']} ok, {totals['no-compile']} no-compile, {totals['wrong']} wrong, {totals['other']} other (total {tot})")


if __name__ == "__main__":
    main()
