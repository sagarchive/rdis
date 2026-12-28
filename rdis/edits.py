"""User edits that shape the pseudo-code, and byte patches.

  * prototypes: `int find(const char *name, int n)` sets a function's return, parameter types and names
  * variables:  rename any decompiler variable; retype a stack local
  * structs:    `struct node { int id; struct node *next; };`, usable in prototypes and local types
  * patches:    bytes to change, applied only to an exported copy of the file

All of it lives on the Program (saved in the `.rdb` sidecar) and is validated here, whoever sets it."""
import os
import re
import shutil
import tempfile
from dataclasses import dataclass

MAX_PATCH = 1 << 16
MAX_STRUCT = 1 << 20

_IDENT = re.compile(r"[A-Za-z_]\w{0,254}")
_SCALARS = {"char": 1, "short": 2, "int": 4, "long": 8, "float": 4, "double": 8, "bool": 1, "_Bool": 1,
            "int8_t": 1, "int16_t": 2, "int32_t": 4, "int64_t": 8,
            "uint8_t": 1, "uint16_t": 2, "uint32_t": 4, "uint64_t": 8}
_POINTER_SIZED = {"size_t", "ssize_t", "intptr_t", "uintptr_t", "id", "SEL"}
_KEYWORDS = {"auto", "break", "case", "const", "continue", "default", "do", "else", "enum", "extern", "for",
             "goto", "if", "inline", "register", "restrict", "return", "signed", "sizeof", "static", "struct",
             "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "code", "v128"}
_INTEGER = {"unsigned", "signed", "long", "short", "int", "char"}
_SPECIFIERS = _INTEGER | set(_SCALARS) | {"void"}
RESERVED = _KEYWORDS | set(_SCALARS) | _POINTER_SIZED


@dataclass(frozen=True)
class Prototype:
    ret: str
    params: tuple        # ((C type, name or None, register), ...) in declaration order
    ints: int
    floats: int
    variadic: bool


# ---- C declarations --------------------------------------------------------
def _identifier(name, what, taken=RESERVED):
    if not isinstance(name, str) or not _IDENT.fullmatch(name) or name in taken:
        raise ValueError(f"{what} must be a C identifier that is not a keyword or type name: {name!r}")
    return name


def _declarator(text):
    """`const char *name[4]` -> (normalized type, name or None, array length or None)."""
    fail = ValueError(f"cannot read the declaration {text.strip()[:200]!r}")
    toks = [t for t in re.findall(r"\w+|\S", text[:1000]) if t not in ("const", "volatile", "register", "restrict")]
    if len(text) > 1000 or not toks:
        raise fail
    count = name = None
    if toks[-1] == "]":
        size = toks[-2] if len(toks) > 2 and toks[-2] != "[" else "0"
        toks = toks[:-2] if size == "0" and toks[-2] == "[" else toks[:-3] if toks[-3:-2] == ["["] else [""]
        try:
            count = int(size, 0)
        except ValueError:
            raise ValueError(f"array length must be a number in {text.strip()!r}") from None
    stars = toks.count("*")
    words = toks[:toks.index("*")] if stars else toks
    rest = toks[len(words) + stars:]
    if toks[len(words):len(words) + stars] != ["*"] * stars or len(rest) > 1 or not all(re.fullmatch(r"\w+", w) for w in words + rest):
        raise fail
    if stars:
        name = rest[0] if rest else None
    elif len(words) > 1 and words[-1] not in _SPECIFIERS and _base(words[:-1], quiet=True):
        name, words = words[-1], words[:-1]
    base = _base(words)
    if name is not None:
        _identifier(name, "a name", _KEYWORDS | set(_SCALARS))
    return base + (" " + "*" * stars if stars else ""), name, count


def _base(words, quiet=False):
    if len(words) == 2 and words[0] == "struct" and _IDENT.fullmatch(words[1]):
        return " ".join(words)
    if len(words) == 1 and (words[0] in _SCALARS or words[0] in _POINTER_SIZED or words[0] == "void"):
        return words[0]
    if words and set(words) <= _INTEGER:
        unsigned = "unsigned" in words
        size = 1 if "char" in words else 2 if "short" in words else 8 if "long" in words else 4
        if size == 1 and "signed" not in words and not unsigned:
            return "char"
        return f"{'u' if unsigned else ''}int{size * 8}_t"
    if quiet:
        return None
    raise ValueError(f"unknown type {' '.join(words)!r} (use C scalars, stdint types, `struct NAME`, or pointers to them)")


def _type(prog, text):
    ctype, name, count = _declarator(text)
    if name is not None or count is not None:
        raise ValueError(f"expected a type, got {text.strip()!r}")
    _known_struct(prog, ctype)
    if ctype == "void" or (ctype.startswith("struct ") and not ctype.endswith("*")):
        raise ValueError(f"a variable cannot have the type {ctype!r}")
    return ctype


def _known_struct(prog, ctype):
    m = re.match(r"struct (\w+)", ctype)
    if m and m[1] not in prog.structs:
        raise ValueError(f"unknown struct {m[1]!r}: declare it first")


def parse_struct(prog, decl):
    """(name, {offset: (type, size, field name)}, total size) with natural alignment."""
    m = re.fullmatch(r"\s*(?:typedef\s+)?struct\s+(\w+)\s*\{(.*)\}\s*;?\s*", decl or "", re.S)
    if not m:
        raise ValueError("expected `struct NAME { type field; ... };`")
    name = _identifier(m[1], "a struct name")
    body = re.sub(r"/\*.*?\*/|//[^\n]*", " ", m[2], flags=re.S)
    if re.search(r"[{}:(]", body):
        raise ValueError("bit-fields, nested definitions and function pointers are not supported (use `void *`)")
    ptr = prog.arch.bits // 8
    fields, seen, pos, align = {}, set(), 0, 1
    for part in filter(str.strip, body.split(";")):
        ctype, field, count = _declarator(part)
        if field is None or ctype == "void" or count == 0:
            raise ValueError(f"field needs a type, a name and a known size: {part.strip()!r}")
        if field in seen:
            raise ValueError(f"duplicate field {field!r}")
        seen.add(field)
        if ctype.endswith("*"):
            size = al = ptr
        elif ctype.startswith("struct "):
            _known_struct(prog, ctype)
            if ctype[7:] == name:
                raise ValueError("a struct cannot contain itself (use a pointer)")
            _, size, al = prog.structs[ctype[7:]][1:]
        else:
            size = al = ptr if ctype in _POINTER_SIZED else _SCALARS[ctype]
        pos = -(-pos // al) * al
        total = size * (count or 1)
        fields[pos] = (ctype, total, field, count)
        pos, align = pos + total, max(align, al)
        if pos > MAX_STRUCT:
            raise ValueError("struct is larger than 1 MiB")
    if not fields:
        raise ValueError("struct has no fields")
    return name, fields, -(-pos // align) * align, align


def parse_prototype(prog, text):
    m = re.fullmatch(r"\s*(.*?)\(([^()]*)\)\s*;?\s*", text or "", re.S)
    if not m:
        raise ValueError("expected `type name(type a, type b)`")
    head = m[1].strip()
    ret, name, count = _declarator(head)
    if name is None or count is not None:
        raise ValueError("expected `type name(type a, type b)`")
    _known_struct(prog, ret)
    if ret.startswith("struct ") and not ret.endswith("*"):
        raise ValueError("returning a struct by value is not supported")
    parts = [p.strip() for p in m[2].split(",")] if m[2].strip() not in ("", "void") else []
    variadic = bool(parts) and parts[-1] == "..."
    params, ints, floats, names = [], 0, 0, set()
    arch = prog.arch
    for part in parts[:-1] if variadic else parts:
        ctype, pname, count = _declarator(part)
        if count is not None:                      # `char *argv[]` is a pointer parameter
            ctype += "*" if ctype.endswith("*") else " *"
        _type(prog, ctype)
        if pname is not None:
            _identifier(pname, "a parameter name")
        if pname in names:
            raise ValueError(f"duplicate parameter {pname!r}")
        names.add(pname) if pname else None
        fp = ctype in ("float", "double")
        regs, n = (arch.fargs, floats) if fp else (arch.args, ints)
        if n >= len(regs):
            raise ValueError(f"{arch.name}: only {len(arch.args)} integer and {len(arch.fargs)} floating-point "
                             "register parameters are supported")
        params.append((ctype, pname, regs[n]))
        floats, ints = floats + fp, ints + (not fp)
    return name, Prototype(ret, tuple(params), ints, floats, variadic)


# ---- applying edits ----------------------------------------------------------
def _editable(prog):
    if not hasattr(prog, "func_edits"):
        raise ValueError("this file format has no decompiler output to edit")


def _function(prog, addr):
    _editable(prog)
    if addr not in prog.functions:
        raise ValueError(f"no function starts at {addr:#x}")
    return prog.functions[addr]


def _edit(prog, addr):
    return prog.func_edits.setdefault(addr, {"names": {}, "types": {}})


def _forget_callers(prog):
    """A signature changed: drop what was inferred through calls. New dicts, never cleared ones, because
    session overlays share the old ones with every other visitor."""
    prog._argc_cache = {}
    for cache in ("_void_cache", "_ret_types_cache", "_vec_hint"):
        prog.__dict__[cache] = {}


def set_prototype(prog, addr, text):
    """Set (or with empty text clear) a function's prototype; its name becomes the function's name."""
    _function(prog, addr)
    if text and text.strip():
        if prog.arch.name not in ("x86", "x86_64", "arm64", "arm"):
            raise ValueError(f"prototypes are not supported on {prog.arch.name} yet")
        name, proto = parse_prototype(prog, text)
        names = {reg: pname for _, pname, reg in proto.params if pname}
        kept = {k: v for k, v in _edit(prog, addr)["names"].items() if k not in {r for _, _, r in proto.params}}
        clash = set(names.values()) & set(kept.values())
        if clash:
            raise ValueError(f"already used for another variable: {', '.join(sorted(clash))}")
        prog.protos[addr] = proto
        _edit(prog, addr).update(proto=" ".join(text.split()), names={**kept, **names})
        if name != (prog.display(addr) or "").lstrip("_"):
            prog.rename(addr, name)
    else:
        prog.protos.pop(addr, None)
        _edit(prog, addr).pop("proto", None)
    _forget_callers(prog)


def variables(prog, addr):
    """{current name: generated name} of the variables in a function's pseudo-code."""
    from .decompile import Decompiler
    d = Decompiler(prog, _function(prog, addr))
    d.c()
    return d.variables, d.identifiers


def set_variable(prog, addr, name, new_name=None, ctype=None):
    """Rename a variable and/or set the type of a stack local. `name` is what the pseudo-code shows."""
    shown, used = variables(prog, addr)
    if name not in shown:
        raise ValueError(f"no variable {name!r} here (variables: {', '.join(sorted(shown)) or 'none'})")
    gen = shown[name]
    if ctype:
        if not gen.startswith("local_"):
            raise ValueError("only stack locals can be retyped; use a prototype for parameters")
        ctype = _type(prog, ctype)
    if new_name and new_name != name:
        if new_name != gen:
            _identifier(new_name, "a variable name")
        if new_name in used:
            raise ValueError(f"{new_name!r} is already used in this function")
        if new_name == gen:
            _edit(prog, addr)["names"].pop(gen, None)
        else:
            _edit(prog, addr)["names"][gen] = new_name
    if ctype:
        _edit(prog, addr)["types"][gen] = ctype


def declare_struct(prog, decl):
    """Add or replace a struct. Returns (name, fields, size)."""
    _editable(prog)
    name, fields, size, align = parse_struct(prog, decl)
    prog.structs[name] = (" ".join(decl.split()), fields, size, align)
    return name, fields, size


_TOKENS = re.compile(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|\d[\w.]*|(?:->|\.)\s*\w+|[A-Za-z_]\w*', re.S)


def rename_tokens(text, names):
    """Rename identifiers in C text, leaving strings, comments, numbers and member names alone."""
    return _TOKENS.sub(lambda m: names.get(m[0], m[0]), text) if names else text


# ---- byte patches ------------------------------------------------------------
def patch(prog, addr, data):
    """Record bytes to write at `addr` in an exported copy; empty data removes the patch at `addr`."""
    _editable(prog)
    if not data:
        if prog.patches.pop(addr, None) is None:
            raise ValueError(f"no patch at {addr:#x}")
        return
    if len(data) > MAX_PATCH:
        raise ValueError(f"a patch is limited to {MAX_PATCH} bytes")
    _file_range(prog, addr, len(data))
    prog.patches.pop(addr, None)          # re-insert last: a later patch wins where they overlap
    prog.patches[addr] = bytes(data)


def nops(prog, addr, size):
    """`size` bytes of this CPU's no-op instruction."""
    nop = prog.arch.nop
    if prog._is_thumb(addr):
        nop = b"\x00\xbf"
    if not nop or size <= 0 or size > MAX_PATCH or size % len(nop):
        raise ValueError(f"size must be a positive multiple of {len(nop or b'?')} bytes")
    return nop * (size // len(nop))


def _file_range(prog, addr, size):
    """File offset of [addr, addr + size), which must be one stretch of file-backed bytes."""
    im = prog.image
    s = im.section_at(addr)
    if s is None or addr + size > s.va + s.size:
        raise ValueError(f"{addr:#x}..{addr + size:#x} is not inside one section")
    start, last = im.file_offset(addr), im.file_offset(addr + size - 1)
    if not isinstance(start, int) or last != start + size - 1:
        raise ValueError(f"{addr:#x} has no bytes in the file (zero-filled data?)")
    start += getattr(getattr(im, "lief", None), "fat_offset", 0) or 0      # offsets are per slice in a fat file
    with open(im.path, "rb") as f:
        f.seek(start)
        if f.read(size) != im.read(addr, size):
            raise ValueError(f"bytes at {addr:#x} are not stored as-is in the file, so they cannot be patched")
    return start


def patched_bytes(prog):
    """The whole file with every patch applied."""
    _editable(prog)
    if not prog.patches:
        raise ValueError("nothing to export: no patches")
    with open(prog.image.path, "rb") as f:
        out = bytearray(f.read())
    for addr, data in prog.patches.items():
        at = _file_range(prog, addr, len(data))
        out[at:at + len(data)] = data
    return bytes(out)


def signature_note(prog):
    """What the user must still do before macOS will run the patched copy, or None."""
    b = getattr(prog.image, "lief", None)
    if prog.image.format == "macho" and getattr(b, "has_code_signature", False):
        return "the code signature no longer matches: re-sign the copy with `codesign -f -s - FILE` before running it"
    return None


def export_patched(prog, output):
    """Write a patched copy to `output`, which must not exist. The original is never modified."""
    data, output = patched_bytes(prog), os.path.abspath(os.fspath(output))
    fd, tmp = tempfile.mkstemp(prefix=".rdis-patch-", dir=os.path.dirname(output))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        shutil.copymode(prog.image.path, tmp)
        os.link(tmp, output)               # fails if `output` exists, with no window to overwrite it
    except FileExistsError:
        raise ValueError(f"{output} already exists; choose a new file name") from None
    finally:
        os.unlink(tmp)
    return output


# ---- persistence ---------------------------------------------------------------
def dump(prog):
    return {"functions": {str(a): e for a, e in prog.func_edits.items() if any(e.values())},
            "structs": [s[0] for s in prog.structs.values()],
            "patches": [[a, d.hex()] for a, d in prog.patches.items()]}


def restore(prog, data):
    """Re-apply saved edits through the same validation; an entry that no longer fits is skipped."""
    if not isinstance(data, dict):
        return
    def attempt(fn, *args):
        try:
            fn(prog, *args)
        except (ValueError, TypeError, KeyError, AttributeError):
            pass
    rows = lambda key, kind: data[key] if isinstance(data.get(key), kind) else kind()
    for decl in rows("structs", list)[:4096]:
        attempt(declare_struct, decl)
    for key, e in list(rows("functions", dict).items())[:65536]:
        if not isinstance(e, dict) or not str(key).isdecimal() or int(key) not in prog.functions:
            continue
        addr = int(key)
        if isinstance(e.get("proto"), str):
            known = prog.user_names.get(addr)
            attempt(set_prototype, addr, e["proto"])
            if known:                      # a later rename wins over the name in the prototype
                prog.user_names[addr] = known
        for field, ok in (("names", lambda v: _identifier(v, "a name")), ("types", lambda v: _type(prog, v))):
            values = e.get(field)
            for gen, v in values.items() if isinstance(values, dict) else ():
                if isinstance(gen, str) and _IDENT.fullmatch(gen):
                    try:
                        _edit(prog, addr)[field][gen] = ok(v)
                    except (ValueError, TypeError):
                        pass
    for row in rows("patches", list)[:65536]:
        attempt(lambda p, r: patch(p, int(r[0]), bytes.fromhex(r[1])), row)
