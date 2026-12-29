"""rdis CLI.

  rdis BIN                      list functions (addr, name)
  rdis BIN -f main              disassemble a function
  rdis BIN -f main --cfg        intraprocedural control-flow graph as Graphviz DOT
  rdis BIN -f main --callgraph  caller/callee graph as Graphviz DOT (direction/depth configurable)
  rdis BIN -f main -d           C pseudo-code (decompile)
  rdis BIN --strings            all strings
  rdis BIN --classes            Objective-C / Swift type declarations
  rdis BIN --imports            imported symbols
  rdis BIN --json ...           machine-readable form of any of the above
  rdis app.apk                  APK/IPA/AAR/JAR/ZIP/DMG: list the native libraries inside
  rdis app.apk -l lib/arm64-v8a/libfoo.so [any command above]   analyze that member
Options: --arch NAME (fat Mach-O slice), --loader raw --base 0xADDR (headerless blob).
"""
import argparse, json, sys

from .loader import open_image
from .analysis import Program
from . import cache, containers, render
from .decompile import Decompiler


def build(args, path):
    opts = {}
    if args.loader:
        opts["loader"] = args.loader
    if args.base:
        opts["base"] = args.base
    prog = cache.analyze(open_image(path, arch=args.arch, **opts))
    if isinstance(prog, Program):
        prog.load(prog.rdb_path(), allow_legacy=args.allow_legacy_rdb)  # local native workspace; legacy migration is opt-in
    return prog


def run_patch(a, prog):
    from . import edits
    try:
        for item in a.patch or ():
            where, sep, what = item.partition("=")
            if not sep:
                raise ValueError(f"expected ADDR=HEX or ADDR=nop:SIZE, got {item!r}")
            addr = prog.resolve(where)
            edits.patch(prog, addr, edits.nops(prog, addr, int(what[4:], 0)) if what.startswith("nop:")
                        else bytes.fromhex(what))
        out = edits.export_patched(prog, a.patch_out)
    except (ValueError, KeyError, OSError) as e:
        sys.exit(f"rdis: {e}")
    print(f"wrote {out} with {len(prog.patches)} patch(es)")
    note = edits.signature_note(prog)
    if note:
        print(f"note: {note}")


def run_diff(a, prog):
    from . import diff as diffmod
    other = build(a, a.diff)
    result = diffmod.diff(prog, other)
    out = result.as_dict()
    if a.transfer:
        report = diffmod.transfer(prog, other, result, a.min_confidence)
        other.save(other.rdb_path())
        out["transfer"] = {k: [{f: (hex(v) if isinstance(v, int) else v) for f, v in row.items()} for row in rows]
                           for k, rows in report.items()}
    if a.json:
        print(json.dumps(out, sort_keys=True))
        return
    c = out["counts"]
    print(f"matched {c['matched']}  only in A {c['only_a']}  only in B {c['only_b']}  ambiguous {c['ambiguous']}")
    print("by method: " + ", ".join(f"{k} {v}" for k, v in sorted(c["by_method"].items())))
    for m in out["matches"]:
        name = prog.display(int(m["a"], 16)) or ""
        print(f"  {m['a']} -> {m['b']}  {m['method']:<10} {m['confidence']:.2f}  {name}")
    for row in out["ambiguous"]:
        print(f"  {row['a']} ambiguous: {', '.join(row['candidates'])}")
    if a.transfer:
        t = out["transfer"]
        print(f"transferred {len(t['applied'])} annotations; skipped {len(t['skipped'])}")
        for row in t["skipped"]:
            print(f"  skipped {row['a']}: {row['reason']}")


def run_signatures(a, prog):
    from . import signatures
    if a.sig_make:
        db = signatures.make(prog)
        signatures.dump(db, a.sig_make)
        print(f"wrote {len(db['entries'])} signatures from {db['source']['name']} to {a.sig_make}")
        return
    out = signatures.match(prog, signatures.load(a.sig))
    if a.json:
        print(json.dumps({"matches": [{**m, "addr": hex(m["addr"])} for m in out["matches"]],
                          "ambiguous": [{**m, "addr": hex(m["addr"])} for m in out["ambiguous"]]}, sort_keys=True))
        return
    for m in out["matches"]:
        print(f"{m['addr']:#012x}  {m['name']}  confidence {m['confidence']:.2f}  ({m['size']} insns, from {m['source']})")
    for m in out["ambiguous"]:
        print(f"{m['addr']:#012x}  ambiguous: {', '.join(m['candidates'])}")
    print(f"{len(out['matches'])} named, {len(out['ambiguous'])} ambiguous")


def run_sig_build_db(a):
    """Build a signature database from system libraries."""
    from . import sig_db
    arch = a.arch or "x86_64"
    sig_db.build_platform_signature_db(
        a.sig_build_db,
        arch,
        lib_dirs=a.sig_lib_dir,
        extra_libs=a.sig_extra_lib,
    )


def run_triage(a, path):
    from .triage import triage
    out = triage(path, arch=a.arch)
    if a.json:
        print(json.dumps(out, sort_keys=True))
        return
    print(f"{out['file']}: {out['format']} {out['arch']}, {out['bytes']:,} bytes, overall entropy {out['overall_entropy']}")
    for s in out["sections"]:
        print(f"  {s['name']:<18} {s['size']:>10,}  entropy {s['entropy']:<6}{'  exec' if s['executable'] else ''}")
    for r in out["runtimes"]:
        print(f"runtime hint: {r['runtime']} ({', '.join(r['evidence'])})")
    for i in out["indicators"]:
        print(f"[{i['severity']}] {i['indicator']}: {i['evidence']}; consistent with {', '.join(i['consistent_with'])}")
    print(out["note"])


def run_bundle_triage(a, path):
    from .bundle import bundle_triage
    out = bundle_triage(path)
    if a.json:
        print(json.dumps(out, sort_keys=True, default=str))
        return
    s = out["summary"]
    print(f"{out['root']}: {out['kind']}, {s['binaries']} native binaries "
          f"({s['signed']} signed, {s['adhoc']} ad-hoc, {s['unsigned']} unsigned)")
    for p in out["plists"]:
        label = " ".join(str(p[k]) for k in ("CFBundleIdentifier", "CFBundleShortVersionString") if p.get(k))
        print(f"  {p['path']}: {label}".rstrip())
        for key, text in p.get("usage", {}).items():
            print(f"      asks for {key}: {str(text)[:70]}")
        for key in ("url_schemes", "allows_arbitrary_loads", "SMPrivilegedExecutables"):
            if p.get(key):
                print(f"      {key}: {p[key]}")
    if out["binaries"]:
        print(f"\n  {'binary':<44} {'format':<14} {'entropy':>7}  {'runtime':<12} signature")
    for b in out["binaries"]:
        if "error" in b:
            print(f"  {b['path'][:44]:<44} unreadable: {b['error'][:60]}")
            continue
        sig = b["signature"]
        if not sig.get("available"):
            sigtxt = "n/a (no codesign on this host)"
        elif not sig.get("signed"):
            sigtxt = "unsigned"
        elif sig.get("adhoc"):
            sigtxt = "ad-hoc"
        else:
            sigtxt = f"{(sig['authorities'] or ['signed'])[0]}" + (f" team {sig['team_id']}" if sig.get("team_id") else "")
        extra = (" hardened" if sig.get("hardened_runtime") else "") + (f" {len(sig['entitlements'])} entitlements" if sig.get("entitlements") else "")
        print(f"  {b['path'][-44:]:<44} {(b['format'] + ' ' + b['arch'])[:14]:<14} {b['max_section_entropy']:>7}  "
              f"{(', '.join(b['runtimes']) or '-')[:12]:<12} {sigtxt}{extra}")
        for ind in b["indicators"]:
            print(f"      [{ind}]")
    for sc in out.get("scripts", []):
        kind = "native binary" if sc["native"] else sc["interpreter"] or "no shebang"
        print(f"\n  install script {sc['component'] + '/' if sc['component'] else ''}{sc['name']}  ({sc['size']} bytes, {kind})")
        for f in sc["findings"]:
            print(f"      line {f['line']}: {f['rule']}: {f['text'][:90]}")
    for e in out.get("errors", []):
        print(f"  note: {e}")
    print(out["note"])


def run_go(a, path):
    from . import gobin
    image = None
    try:
        image = open_image(path, arch=a.arch)
    except Exception:
        pass
    build_info = gobin.read_build_info(path, image)
    funcs = gobin.read_pclntab(path, image)
    pkgs = gobin.packages(funcs)
    out = {"build_info": build_info, "go_version": build_info["go_version"] if build_info else None,
           "main_module": (build_info or {}).get("path"),
           "dependencies": [d["path"] for d in (build_info or {}).get("deps", [])],
           "function_count": len(funcs), "packages": pkgs}
    if a.json:
        print(json.dumps(out, sort_keys=True))
        return
    bi = build_info
    if bi:
        print(f"Go version: {bi['go_version']}")
        print(f"Module path: {bi.get('path')}")
        if bi.get("deps"):
            print(f"Dependencies:")
            for d in bi["deps"]:
                print(f"  {d['path']} {d.get('version', '')}")
    else:
        print("No Go build-info found (binary may be stripped of build info).")
    print(f"\nPclntab functions: {len(funcs)}")
    print(f"Packages ({len(pkgs)}):")
    for p in pkgs:
        print(f"  {p['function_count']:>6}  {p['package']}")
    if funcs:
        print(f"\nFirst 20 functions:")
        for f in funcs[:20]:
            print(f"  {f['entry_addr']:#012x}  {f['name']}")


def run_tool(a, prog):
    from . import plugins
    plugins.load_all()
    if a.tool not in plugins.tools:
        raise ValueError(f"no plugin tool {a.tool!r} (loaded: {', '.join(sorted(plugins.tools)) or 'none'})")
    try:
        kwargs = json.loads(a.tool_args)
    except ValueError as e:
        raise ValueError(f"--tool-args is not valid JSON: {e}") from None
    if not isinstance(kwargs, dict):
        raise ValueError("--tool-args must be a JSON object")
    print(json.dumps(plugins.tools[a.tool][0](prog, **kwargs), indent=1, sort_keys=True))


def list_containers(path, libs, as_json=False):
    if as_json:
        print(json.dumps([{"entry": s["entry"], "arch": s.get("arch"), "size": s.get("size")}
                          for s in libs], indent=2))
    else:
        print(f"{path}: {len(libs)} native libraries")
        for s in libs:
            size = f"{s['size']:>10,} B" if s.get("size") is not None else " " * 13
            print(f"  {size}  {s.get('arch') or '-':<7}  {s['entry']}")
        print(f"\npick one with:  rdis {path} -l {libs[0]['entry']}")


def list_archs():
    """CPUs rdis can load: Capstone-backed ones, then everything a SLEIGH spec describes."""
    from . import sleigh
    print("Capstone (full decompiler): x86 x86_64 arm arm64 mips mipsel mips64 mips64el riscv32 riscv64")
    print("\nSLEIGH short names (disassembly, CFG, P-code IR; --arch NAME):")
    for name, spec in sleigh._SPECS.items():
        print(f"  {name:<12} {spec[0]}")
    from . import plugins
    plugins.load_all()
    if plugins.arches:
        print("\nplugin architectures (RDIS_PLUGINS):")
        for name in sorted(plugins.arches):
            print(f"  {name}")
    ids = sleigh.languages()
    print(f"\nany of {len(ids)} SLEIGH languages as --arch sleigh:<id> (no calling convention):")
    print("  " + "\n  ".join(ids))


def list_plugins():
    from . import plugins
    rows = plugins.status()
    if not rows:
        print("no plugins loaded (set RDIS_PLUGINS to a directory of plugin .py files)")
    for r in rows:
        regs = ", ".join(f"{x['kind']} {x['name']}" for x in r["registered"]) or "nothing"
        print(f"{'ok      ' if r['ok'] else 'REJECTED'} {r['file']}: " + (f"registers {regs}" if r["ok"] else r["error"]))


def main(argv=None):
    args_list = sys.argv[1:] if argv is None else argv
    if "--list-archs" in args_list:
        return list_archs()
    if "--list-plugins" in args_list:
        return list_plugins()
    if "--capabilities" in args_list:
        from .capabilities import capabilities
        return print(json.dumps(capabilities(), indent=1, sort_keys=True))
    
    p = argparse.ArgumentParser(prog="rdis", description="multi-format disassembler and decompiler")
    p.add_argument("binary", nargs="?", help="binary file to analyze (optional for --sig-build-db)")
    p.add_argument("-f", "--func", help="function name, sub_xxx, or 0xADDR")
    p.add_argument("-d", "--decompile", action="store_true", help="emit C pseudo-code")
    p.add_argument("--egraph", action="store_true",
                   help="with -d/--decompile: simplify IR expressions with egglog (selects the IR engine; requires pypcode and egglog)")
    p.add_argument("--cfg", action="store_true", help="emit control-flow graph for one function (Graphviz DOT)")
    p.add_argument("--callgraph", action="store_true", help="emit bounded interprocedural caller/callee graph (Graphviz DOT)")
    p.add_argument("--callgraph-direction", choices=("both", "callers", "callees"), default="both",
                   help="call graph neighborhood direction (default: both)")
    p.add_argument("--callgraph-depth", type=int, choices=range(1, 5), default=1, metavar="{1,2,3,4}",
                   help="maximum number of call edges from the selected function (default: 1)")
    p.add_argument("--strings", action="store_true")
    p.add_argument("--behavior", action="store_true", help="capability summary from imports, strings, function names and Go modules, with evidence")
    p.add_argument("--iocs", action="store_true", help="extract indicators of compromise (URLs, domains, IPs, test hosts, execution and persistence strings)")
    p.add_argument("--classes", action="store_true", help="Objective-C / Swift declarations")
    p.add_argument("--imports", action="store_true")
    p.add_argument("-l", "--entry", metavar="MEMBER",
                   help="archive member to analyze (APK/IPA/AAR/JAR/ZIP/DMG): full path, or a "
                        "unique part like libfoo.so")
    p.add_argument("--arch", help="slice for a fat Mach-O (x86_64, arm64, ...), or the CPU for --loader raw "
                                  "(ppc, sparc, m68k, avr8, ebpf, ...; see --list-archs)")
    p.add_argument("--list-archs", action="store_true", help="print every CPU rdis can load, then exit")
    p.add_argument("--capabilities", action="store_true", help="print what rdis supports per CPU and level, as JSON, then exit")
    p.add_argument("--list-plugins", action="store_true", help="print each plugin from RDIS_PLUGINS and why any was rejected")
    p.add_argument("--tool", metavar="NAME", help="run a tool registered by a plugin on this binary")
    p.add_argument("--tool-args", metavar="JSON", default="{}", help="keyword arguments for --tool, as a JSON object")
    p.add_argument("--loader", help="force a plugin loader (e.g. raw)")
    p.add_argument("--base", help="load address for --loader raw")
    p.add_argument("--allow-legacy-rdb", action="store_true",
                   help="import an old sidecar without a content hash (verify the original binary first)")
    p.add_argument("--sig-make", metavar="DB", help="write a signature database from this binary's named functions")
    p.add_argument("--sig-build-db", metavar="DB", help="build a signature database from system libraries (libc, libc++, OpenSSL, zlib) for current platform/arch")
    p.add_argument("--sig-lib-dir", action="append", help="additional library directory for --sig-build-db")
    p.add_argument("--sig-extra-lib", action="append", help="extra library file to include in --sig-build-db")
    p.add_argument("--sig", metavar="DB", help="name this binary's unnamed functions from a signature database")
    p.add_argument("--emulate", metavar="ARGS", help="run -f/--func in the P-code emulator with comma-separated "
                   "integer arguments (e.g. 7,0x10); stops with an error on anything it cannot model")
    p.add_argument("--max-steps", type=int, default=1_000_000, help="instruction budget for --emulate")
    p.add_argument("--verify", action="store_true",
                   help="prove equivalence of -f/--func P-code semantics vs. lifted IR with Z3 (loop-free arm64/x86-64)")
    p.add_argument("--verify-timeout", type=int, default=2000, metavar="MS",
                   help="Z3 solver timeout in milliseconds for --verify (default: 2000)")
    p.add_argument("--patch", action="append", metavar="ADDR=HEX", help="change bytes in a copy of the binary: ADDR=HEX, "
                   "or ADDR=nop:SIZE; repeatable, together with patches saved for this binary; needs --patch-out")
    p.add_argument("--patch-out", metavar="FILE", help="new file for the patched copy (never overwrites)")
    p.add_argument("--go", action="store_true", help="Go binary analysis: build-info (Go version, module path, deps) and pclntab function table")
    p.add_argument("--triage", action="store_true", help="entropy, packing indicators and runtime identification (evidence, not verdicts)")
    p.add_argument("--diff", metavar="OTHER", help="match this binary's functions against another build of it")
    p.add_argument("--transfer", action="store_true",
                   help="with --diff: copy renames and comments onto OTHER for matches at or above --min-confidence")
    p.add_argument("--min-confidence", type=float, default=0.9, help="annotation transfer threshold (default 0.9)")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    if a.patch and not a.patch_out:
        p.error("--patch needs --patch-out FILE")
    if a.transfer and not a.diff:
        p.error("--transfer requires --diff")
    if a.callgraph and not a.func:
        p.error("--callgraph requires -f/--func")
    if a.verify and not a.func:
        p.error("--verify requires -f/--func")
    if a.egraph and not a.decompile:
        p.error("--egraph requires -d/--decompile")
    if a.callgraph and (a.cfg or a.decompile):
        p.error("--callgraph cannot be combined with --cfg or --decompile")
    if not a.callgraph and (a.callgraph_direction != "both" or a.callgraph_depth != 1):
        p.error("--callgraph-direction and --callgraph-depth require --callgraph")
    
    # Handle --sig-build-db which doesn't require a binary
    if a.sig_build_db:
        if not a.arch:
            p.error("--sig-build-db requires --arch")
        return run_sig_build_db(a)

    if not a.binary:
        p.error("binary argument is required")
    
    try:
        path = a.binary
        if a.triage and not a.entry:
            from . import bundle
            if bundle.is_bundle(path):
                return run_bundle_triage(a, path)
        if a.entry:
            path = containers.extract(path, containers.find_entry(path, a.entry))
        else:
            libs = [s for s in containers.slices(path) if s.get("entry") and not s.get("disabled")]
            if libs and len(libs) > 1:
                list_containers(path, libs, a.json)
                return
            if libs:
                print(f"rdis: 1 native library; analyzing {libs[0]['entry']}", file=sys.stderr)
                path = containers.extract(path, libs[0]["entry"])
        prog = build(a, path)
        if a.triage:
            return run_triage(a, path)
        if a.go:
            return run_go(a, path)
        if a.tool:
            return run_tool(a, prog)
        if a.diff:
            return run_diff(a, prog)
        if a.patch_out:
            return run_patch(a, prog)
        if a.sig or a.sig_make:
            return run_signatures(a, prog)
    except (KeyError, ValueError) as e:
        sys.exit(f"rdis: {e}")

    if a.strings:
        from .stringrefs import string_refs
        s = prog.strings()
        refs = string_refs(prog, s)
        if a.json:
            print(json.dumps({hex(k): v for k, v in s.items()}))
        else:
            for k, v in sorted(s.items()):
                users = ", ".join(r["name"] for r in refs.get(k, ())[:4])
                more = len(refs.get(k, ())) - 4
                print(f"{k:#x}  {v!r}" + (f"  <- {users}" + (f" (+{more})" if more > 0 else "") if users else ""))
        return
    if a.behavior:
        from .behavior import analyze
        out = analyze(prog)
        if a.json:
            print(json.dumps(out, sort_keys=True))
            return
        if out["modules"]:
            print(f"Go modules: {', '.join(out['modules'][:12])}" + (" ..." if len(out["modules"]) > 12 else ""))
        for b in out["behaviors"]:
            print(f"[{b['confidence']}] {b['title']}")
            for e in b["evidence"][:6]:
                where = f" @ {e['address']}" if e["address"] else ""
                used = f"  <- {', '.join(e['functions'][:3])}" if e["functions"] else ""
                print(f"    {e['kind']}: {e['value'][:80]}{where}{used}")
        if not out["behaviors"]:
            print("no capabilities found")
        print(out["note"])
        return
    if a.iocs:
        from .iocs import extract, attach_functions
        s = prog.strings()
        strs = [{"addr": a, "text": v} for a, v in s.items()]
        result = attach_functions(extract(strs), prog)
        fx = lambda f: ("  <- " + ", ".join(f["functions"])) if f.get("functions") else ""
        if a.json:
            print(json.dumps(result, sort_keys=True))
        else:
            # Readable grouped report
            smry = result["summary"]
            print(f"URLs:            {smry['urls']['total']} (showing {len(result['urls'])})" +
                  (" truncated" if smry['urls']['truncated'] else ""))
            for u in result["urls"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in u["addresses"])
                print(f"  {u['value']}  @ [{addrs}]{fx(u)}")
            print(f"Domains:         {smry['domains']['total']} (showing {len(result['domains'])})" +
                  (" truncated" if smry['domains']['truncated'] else ""))
            for d in result["domains"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in d["addresses"])
                hosts = ", ".join(d["hosts"])
                print(f"  {d['value']}  hosts: [{hosts}]  @ [{addrs}]{fx(d)}")
            print(f"IPs:             {smry['ips']['total']} (showing {len(result['ips'])})" +
                  (" truncated" if smry['ips']['truncated'] else ""))
            for ip in result["ips"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in ip["addresses"])
                flags = f"  class={ip.get('ip_class', '?')}"
                if ip["confidence"] == "low":
                    flags += "  low_signal"
                print(f"  {ip['value']}{flags}  @ [{addrs}]{fx(ip)}")
            print(f"Test hosts:      {smry['test_hosts']['total']} (showing {len(result['test_hosts'])})" +
                  (" truncated" if smry['test_hosts']['truncated'] else ""))
            for th in result["test_hosts"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in th["addresses"])
                print(f"  {th['value']}  @ [{addrs}]{fx(th)}")
            print(f"Execution:       {smry['execution']['total']} (showing {len(result['execution'])})" +
                  (" truncated" if smry['execution']['truncated'] else ""))
            for e in result["execution"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in e["addresses"])
                print(f"  {e['value']}  @ [{addrs}]  ({e['rule']}){fx(e)}")
            print(f"Persistence:     {smry['persistence']['total']} (showing {len(result['persistence'])})" +
                  (" truncated" if smry['persistence']['truncated'] else ""))
            for p in result["persistence"][:20]:
                addrs = ", ".join(f"{a:#x}" for a in p["addresses"])
                print(f"  {p['value']}  @ [{addrs}]  ({p['rule']}){fx(p)}")
        return
    if a.imports:
        imp = prog.image.imports
        print(json.dumps({hex(k): v for k, v in imp.items()}) if a.json else
              "\n".join(f"{k:#x}  {v}" for k, v in sorted(imp.items())))
        return
    if a.classes:
        decls = [c.declaration() for c in (prog.objc.protocols if prog.objc else [])]
        decls += [c.declaration() for c in (prog.objc.classes if prog.objc else [])]
        decls += [t.declaration() for t in (prog.swift.types if prog.swift else [])]
        print(json.dumps(decls) if a.json else "\n\n".join(decls) or "; no Objective-C/Swift metadata")
        return
    if not a.func:
        items = {a2: (prog.display(a2) or n) for a2, n in prog.names.items() if a2 in prog.functions}
        print(json.dumps({hex(k): v for k, v in items.items()}) if a.json else
              "\n".join(f"{k:#010x}  {v}" for k, v in sorted(items.items())))
        return

    try:
        addr = prog.resolve(a.func)
    except KeyError as e:
        sys.exit(str(e))
    func = prog.function_at(addr) or prog.functions.get(addr)
    if func is None:
        sys.exit(f"no function at {a.func}")
    if a.emulate is not None:
        from .emulate import EmulationError, emulate
        try:
            res = emulate(prog, func.addr, [int(t, 0) for t in a.emulate.split(",") if t.strip()], max_steps=a.max_steps)
        except (EmulationError, ValueError) as e:
            sys.exit(f"rdis: emulation stopped: {e}")
        print(json.dumps({"function": hex(func.addr), "value": res.value, "hex": hex(res.value), "steps": res.steps})
              if a.json else f"{res.value} ({hex(res.value)}) after {res.steps} instructions")
        return
    if a.verify:
        from .verify import verify_function
        res = verify_function(prog, func, timeout_ms=a.verify_timeout)
        if a.json:
            print(json.dumps(res, sort_keys=True))
        else:
            print(f"{res['status'].upper()} {res['function']} ({res['arch']}, engine={res['engine']}, {res['solver_ms']} ms): {res['reason']}")
            if res["covers_default_output"]:
                print("  scope:     verifies the IR engine (default decompiler for this CPU)")
            else:
                print(f"  scope:     verifies the IR engine (RDIS_IR=1), NOT the default {res['arch']} decompiler output")
            cex = res.get("counterexample")
            if cex:
                print(f"  counterexample: {json.dumps(cex, sort_keys=True)}")
            cov = res.get("coverage") or {}
            if cov.get("modeled"):
                print(f"  modeled:   {'; '.join(cov['modeled'])}")
            if cov.get("unmodeled"):
                print(f"  unmodeled: {'; '.join(cov['unmodeled'])}")
        return
    if a.decompile:
        if a.egraph:
            from . import egraph, ir
            ok, why = egraph.available()
            if not ok:
                sys.exit(f"rdis: --egraph unavailable: {why}")
            if not ir.IRLifter.supports(prog.arch):
                sys.exit(f"rdis: --egraph requires the IR engine (install pypcode: pip install 'rdis[ir]')")
            print(Decompiler(prog, func, engine="ir", use_egraph=True).c())
        else:
            print(Decompiler(prog, func).c())
    elif a.callgraph:
        if getattr(prog, "wasm", False):
            message = "WebAssembly call-graph edges are not yet reconstructed from validated module call indices"
            if a.json:
                print(json.dumps({"name": prog.display(addr), "addr": hex(addr), "dot": None,
                                  "direction": a.callgraph_direction, "depth": a.callgraph_depth,
                                  "nodes": 1, "edges": 0, "truncated": False, "note": message}))
            else:
                sys.exit(f"rdis: {message}")
            return
        result = render.callgraph(prog, func, direction=a.callgraph_direction, depth=a.callgraph_depth)
        print(json.dumps(result, sort_keys=True) if a.json else result["dot"])
    elif a.cfg:
        print(render.to_dot(prog, func))
    elif a.json:
        print(json.dumps({hex(b.addr): [f"{i.mnemonic} {i.op_str}" for i in b.shown]
                          for b in func.blocks.values()}))
    else:
        print(render.disassemble(prog, func))


if __name__ == "__main__":
    main()
