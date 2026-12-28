"""Command console: the bottom command bar in the UI (Hopper has a Python bar there).

    goto main            rename 0x1000 init     comment main entry point
    xrefs _printf        find usage             findhex 55 48 89 e5 ??
    decompile main       callgraph main [both|callers|callees] [depth]
    procs net              strings http
    mark P 0x1000        bookmark main          info
    proto main "int main(int argc, char **argv)"       struct "struct node { int id; struct node *next; };"
    var main local_10 count [int32_t]                  patch 0x1000 1f 20 03 d5 | patch 0x1000 nop 4 | patch

`py <expr>` evaluates Python against the open document only when the server was started with
--allow-python (local use). It is off by default: on a shared/online server it would be remote
code execution.
"""
import re
import shlex

HELP = __doc__.split("\n\n")[1]


def find_bytes(prog, pattern, limit=200):
    """Addresses where a hex byte pattern occurs; `??` matches any byte."""
    toks = pattern.replace(",", " ").split()
    if not toks or any(not re.fullmatch(r"[0-9a-fA-F]{2}|\?\?", t) for t in toks):
        raise ValueError("pattern must be hex bytes like '55 48 89 e5' (?? = any byte)")
    rx = re.compile(b"".join(b"." if t == "??" else re.escape(bytes([int(t, 16)])) for t in toks), re.S)
    out = []
    for s in prog.image.sections:
        data = prog.image.read(s.va, s.size)
        for m in rx.finditer(data):
            out.append(s.va + m.start())
            if len(out) >= limit:
                return out
    return out


def run(prog, line, allow_python=False):
    """Execute one console line. Returns {'output': str, 'goto': '0x..'?}."""
    line = line.strip()
    if not line:
        return {"output": ""}
    if line.startswith("py "):
        if not allow_python:
            return {"output": "python is disabled on this server (start it with --allow-python)"}
        ns = {"prog": prog, "doc": prog, "image": prog.image}
        try:
            return {"output": repr(eval(line[3:], ns))}  # noqa: S307 - gated, local-only by flag
        except Exception as e:
            return {"output": f"{type(e).__name__}: {e}"}
    try:
        argv = shlex.split(line)
    except ValueError as e:
        return {"output": f"parse error: {e}"}
    cmd, args = argv[0].lower(), argv[1:]
    try:
        return _dispatch(prog, cmd, args)
    except (KeyError, ValueError, IndexError) as e:
        return {"output": f"{cmd}: {e}"}


def _edit(prog, cmd, args, need):
    """User types, variable names and byte patches (edits.py)."""
    from . import edits
    if cmd == "struct":
        name, fields, size = edits.declare_struct(prog, " ".join(args))
        return {"output": f"struct {name}: {len(fields)} fields, {size} bytes", "changed": True}
    if cmd == "patch" and not args:
        return {"output": "\n".join(f"{a:#x}  {d.hex(' ')}" for a, d in getattr(prog, "patches", {}).items()) or "no patches"}
    a = prog.resolve(need(0))
    if cmd == "patch":
        if len(args) == 1:
            raise ValueError("usage: patch ADDR HEX... | patch ADDR nop SIZE | patch ADDR clear")
        data = b"" if args[1] == "clear" else edits.nops(prog, a, int(need(2), 0)) if args[1] == "nop" \
            else bytes.fromhex(" ".join(args[1:]))
        edits.patch(prog, a, data)
        return {"output": f"patched {len(data)} bytes at {a:#x} (written on export)" if data else f"removed the patch at {a:#x}",
                "changed": True}
    f = prog.function_at(a)
    if f is None:
        raise ValueError(f"no procedure at {a:#x}")
    if cmd == "proto":
        edits.set_prototype(prog, f.addr, " ".join(args[1:]))
        return {"output": f"{f.addr:#x}: {prog.func_edits[f.addr].get('proto', 'prototype cleared')}", "changed": True}
    edits.set_variable(prog, f.addr, need(1), need(2), " ".join(args[3:]) or None)
    return {"output": f"{args[1]} -> {' '.join(args[2:])}", "changed": True}


def _dispatch(prog, cmd, args):
    from .decompile import Decompiler

    def need(n):
        if len(args) <= n:
            raise IndexError("missing argument")
        return args[n]
    if cmd in ("help", "?"):
        return {"output": HELP}
    if cmd in ("goto", "g"):
        a = prog.resolve(need(0))
        return {"output": f"-> {a:#x} {prog.display(a) or ''}".rstrip(), "goto": hex(a)}
    if cmd in ("rename", "n"):
        a = prog.resolve(need(0))
        prog.rename(a, need(1))
        return {"output": f"renamed {a:#x} -> {args[1]}", "changed": True}
    if cmd in ("comment", ";"):
        a = prog.resolve(need(0))
        prog.comment(a, " ".join(args[1:]))
        return {"output": f"comment at {a:#x}", "changed": True}
    if cmd in ("xrefs", "x"):
        a = prog.resolve(need(0))
        from .render import _ref_name
        refs = prog.xrefs_to(a)
        lines = [f"{s:#x}  {k:<5} {_ref_name(prog, s)}" for s, k in refs] or ["no references"]
        return {"output": "\n".join(lines)}
    if cmd in ("decompile", "d"):
        a = prog.resolve(need(0))
        f = prog.function_at(a)
        if f is None:
            raise ValueError(f"no procedure at {a:#x}")
        return {"output": Decompiler(prog, f).c()}
    if cmd in ("callgraph", "cg"):
        if getattr(prog, "wasm", False):
            raise ValueError("WebAssembly call-graph edges are not yet reconstructed from validated module call indices")
        if len(args) > 3:
            raise ValueError("usage: callgraph NAME [both|callers|callees] [depth 1..4]")
        a = prog.resolve(need(0))
        f = prog.function_at(a) or prog.functions.get(a)
        if f is None:
            raise ValueError(f"no procedure at {a:#x}")
        direction = args[1] if len(args) > 1 else "both"
        if direction not in ("both", "callers", "callees"):
            raise ValueError("direction must be one of: both, callers, callees")
        raw_depth = args[2] if len(args) > 2 else "1"
        try:
            depth = int(raw_depth)
        except (TypeError, ValueError):
            raise ValueError("depth must be an integer from 1 to 4") from None
        if not 1 <= depth <= 4:
            raise ValueError("depth must be from 1 to 4")
        from .render import callgraph
        result = callgraph(prog, f, direction=direction, depth=depth)
        cap = " (truncated at configured graph limits)" if result["truncated"] else ""
        return {"output": result["dot"], "goto": hex(a), "nodes": result["nodes"],
                "edges": result["edges"], "truncated": result["truncated"],
                "summary": f"{direction}, depth {depth}: {result['nodes']} nodes, {result['edges']} edges{cap}"}
    if cmd == "find":
        q = need(0).lower()
        hits = [f"{a:#x}  {n}" for a, n in sorted(prog.names.items()) if q in (prog.display(a) or n).lower()]
        hits += [f"{a:#x}  \"{s[:70]}\"" for a, s in sorted(prog.strings().items()) if q in s.lower()]
        return {"output": "\n".join(hits[:300]) or "no matches"}
    if cmd == "findhex":
        from .render import _ref_name
        hits = find_bytes(prog, " ".join(args))
        return {"output": "\n".join(f"{a:#x}  {_ref_name(prog, a)}" for a in hits) or "no matches"}
    if cmd == "procs":
        q = (args[0] if args else "").lower()
        rows = [f"{a:#x}  {prog.display(a)}" for a in sorted(prog.functions) if q in (prog.display(a) or "").lower()]
        return {"output": "\n".join(rows[:500]) or "no procedures"}
    if cmd == "strings":
        q = (args[0] if args else "").lower()
        rows = [f"{a:#x}  {s[:90]!r}" for a, s in sorted(prog.strings().items()) if q in s.lower()]
        return {"output": "\n".join(rows[:500]) or "no strings"}
    if cmd == "mark":
        kind, a = need(0).upper(), prog.resolve(need(1))
        if kind == "P":
            prog.create_function(a)
        elif kind == "U":
            prog.remove_function(a)
            prog.set_type(a, None)
        elif kind in ("D", "A", "C"):
            prog.set_type(a, {"D": "data", "A": "ascii", "C": "code"}[kind])
            if kind == "C":
                prog.create_function(a)
        else:
            raise ValueError("kind must be D, A, C, P or U")
        return {"output": f"marked {a:#x} as {kind}", "changed": True, "goto": hex(a)}
    if cmd in ("proto", "var", "struct", "patch"):
        return _edit(prog, cmd, args, need)
    if cmd == "bookmark":
        a = prog.resolve(need(0))
        on = a not in prog.bookmarks
        prog.bookmark(a, on)
        return {"output": f"{'bookmarked' if on else 'removed bookmark'} {a:#x}", "changed": True}
    if cmd == "info":
        im = prog.image
        return {"output": f"{im.path}\n{im.format} {im.arch.name}  entry {im.entry:#x}  base {im.base:#x}\n"
                          f"{len(prog.functions)} procedures, {len(prog.strings())} strings, "
                          f"{len(im.imports)} imports"}
    raise ValueError(f"unknown command '{cmd}' (try: help)")
