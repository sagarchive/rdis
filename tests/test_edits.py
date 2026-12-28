"""User prototypes, variable names, structs and byte patches: effect, validation, persistence, isolation."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import warnings

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from rdis import console, edits, mcp_server
from rdis.analysis import Program
from rdis.decompile import Decompiler
from rdis.loader import open_image

SRC = """#include <stdio.h>
struct node { int id; short kind; struct node *next; double weight; };
__attribute__((noinline)) int total(struct node *n, int limit) {
    int sum = 0;
    while (n && limit-- > 0) { sum += n->id * n->kind; n = n->next; }
    return sum;
}
__attribute__((noinline)) double scale(double w, int k) { return w * k; }
__attribute__((noinline)) int gate(int x) { int local[4] = {x, 1, 2, 3}; if (x == 7) return local[x & 3]; return 42; }
int main(int argc, char **argv) {
    struct node a = {argc, 2, 0, 1.5};
    printf("%d %d %f\\n", total(&a, 3), gate(argc), scale(a.weight, argc));
    return 0;
}
"""
NODE = "struct node { int id; short kind; struct node *next; double weight; };"


@unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
class Edits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        src = os.path.join(cls.tmp, "a.c")
        with open(src, "w") as f:
            f.write(SRC)
        cls.built = os.path.join(cls.tmp, "built")
        subprocess.run(["cc", "-O1", "-o", cls.built, src], check=True, capture_output=True)
        cls.base = Program(open_image(cls.built)).analyze()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.exe = os.path.join(self.tmp, self.id().rsplit(".", 1)[1])
        shutil.copy(self.built, self.exe)
        self.p = Program(open_image(self.exe)).analyze()

    def at(self, name, p=None):
        p = p or self.p
        return next(a for a in p.functions if (p.display(a) or "").lstrip("_") == name)

    def c(self, addr, p=None):
        p = p or self.p
        return Decompiler(p, p.functions[addr]).c()

    # -- prototypes, structs, variables
    def test_prototype_and_struct_shape_the_body_and_the_callers(self):
        a = self.at("total")
        edits.declare_struct(self.p, NODE)
        edits.set_prototype(self.p, a, "int sum_nodes(struct node *head, int limit)")
        text = self.c(a)
        self.assertIn("int sum_nodes(struct node *head, int limit)", text)
        self.assertIn("struct node {", text)
        self.assertRegex(text, r"\w+->(id|kind|next)\b")
        self.assertNotIn("recovered from field accesses", text)
        self.assertIn("sum_nodes(", self.c(self.at("main")))

    def test_void_prototype_turns_the_call_into_a_statement(self):
        edits.set_prototype(self.p, self.at("gate"), "void gate(int x)")
        self.assertRegex(self.c(self.at("main")), r"(?m)^\s*_?gate\(.*\);")
        self.assertIn("void ", self.c(self.at("gate")).split("(")[0])

    def test_mixed_parameters_keep_their_declared_order(self):
        edits.set_prototype(self.p, self.at("scale"), "double scale(int k, double w)")
        self.assertIn("double scale(int k, double w)", self.c(self.at("scale")).replace("_scale", "scale"))

    def test_variable_rename_changes_only_that_identifier(self):
        a = self.at("gate")
        before = self.c(a)
        shown, _ = edits.variables(self.p, a)
        old = sorted(shown)[0]
        edits.set_variable(self.p, a, old, "chosen")
        after = self.c(a)
        self.assertNotRegex(after, rf"(?<![\w.]){old}\b")
        self.assertEqual(edits.rename_tokens(after, {"chosen": old}), before)
        edits.set_variable(self.p, a, "chosen", old)          # and back to the generated name
        self.assertEqual(self.c(a), before)

    def test_rename_leaves_strings_comments_numbers_and_members_alone(self):
        text = 'x10 = 0x10 + p->x10; /* x10 */ f("x10", x10);'
        self.assertEqual(edits.rename_tokens(text, {"x10": "n"}), 'n = 0x10 + p->x10; /* x10 */ f("x10", n);')

    def test_struct_layout_matches_the_compiler(self):
        name, fields, size = edits.declare_struct(self.p, "struct t { char a; long b; char c[3]; short d; void *e; uint8_t f; };")
        self.assertEqual((name, size, {n: at for at, (_, _, n, _) in fields.items()}),
                         ("t", 40, {"a": 0, "b": 8, "c": 16, "d": 20, "e": 24, "f": 32}))

    def test_invalid_input_is_rejected_and_changes_nothing(self):
        a = self.at("gate")
        before = self.c(a)
        bad = [(edits.set_prototype, a, t) for t in ("int", "int f(struct nope *p)", "int f(blob x)", "int f(int a, int a)",
                                                     "int while(int x)", "int f(int a); system(1)", "int f(" + ", ".join(["int"] * 40) + ")")]
        bad += [(edits.declare_struct, t) for t in ("struct { int a; };", "struct s { int a : 3; };", "struct s { struct s x; };",
                                                    "struct s { void v; };", "struct s { };", "struct s { int a; int a; };",
                                                    "struct s { char big[99999999]; };")]
        shown = sorted(edits.variables(self.p, a)[0])
        bad += [(edits.set_variable, a, shown[0], n) for n in ("2x", "return", "a b", "x;y", "int64_t")]
        bad += [(edits.set_variable, a, "no_such_name", "y")]
        for fn, *args in bad:
            with self.subTest(args=args), self.assertRaises(ValueError):
                fn(self.p, *args)
        self.assertEqual(self.c(a), before)
        self.assertEqual((self.p.protos, self.p.structs), ({}, {}))

    def test_edits_survive_save_and_load_and_clear_again(self):
        a = self.at("total")
        plain = self.c(a)
        edits.declare_struct(self.p, NODE)
        edits.set_prototype(self.p, a, "int sum_nodes(struct node *head, int limit)")
        edits.patch(self.p, a, edits.nops(self.p, a, 4))
        self.p.save(self.p.rdb_path())
        q = Program(open_image(self.exe)).analyze().load(self.p.rdb_path())
        self.assertEqual(self.c(a, q), self.c(a))
        self.assertEqual(q.patches, self.p.patches)
        edits.set_prototype(q, a, "")
        q.user_names.pop(a)
        q.func_edits.clear()
        self.assertEqual(self.c(a, q), plain)

    def test_damaged_saved_edits_are_skipped(self):
        edits.restore(self.p, {"functions": {"x": 1, str(self.at("gate")): {"proto": "bad(", "names": {"x0": "1;"}, "types": 3}},
                               "structs": [5, "struct"], "patches": [[1, "zz"], 7, [None, None]]})
        self.assertEqual((self.p.protos, self.p.structs, self.p.patches), ({}, {}, {}))

    def test_one_session_does_not_change_another(self):
        one, two = self.base.overlay(), self.base.overlay()
        main, before = self.at("main", two), self.c(self.at("main", two), two)
        edits.set_prototype(one, self.at("gate", one), "void renamed(void)")
        self.assertIn("renamed()", self.c(main, one))
        self.assertEqual(self.c(main, two), before)
        self.assertEqual(self.c(main, self.base), before)

    # -- patches
    def test_patched_copy_differs_only_where_patched_and_runs(self):
        a, out = self.at("gate"), self.exe + ".patched"
        with open(self.exe, "rb") as f:
            original = f.read()
        ret7 = {"arm64": "e0008052c0035fd6", "x86_64": "b807000000c3"}.get(self.p.arch.name)   # return 7
        if ret7 is None:
            self.skipTest("no encoding for this CPU here")
        edits.patch(self.p, a, bytes.fromhex(ret7))
        edits.export_patched(self.p, out)
        with open(self.exe, "rb") as f, open(out, "rb") as g:
            self.assertEqual(f.read(), original)              # the original is untouched
            data = g.read()
        changed = [i for i, (x, y) in enumerate(zip(original, data)) if x != y]
        self.assertEqual(len(data), len(original))
        self.assertLessEqual(changed[-1] - changed[0], len(ret7) // 2)
        if sys.platform == "darwin":
            self.assertIn("codesign", edits.signature_note(self.p))
            subprocess.run(["codesign", "-f", "-s", "-", out], check=True, capture_output=True)
        run = subprocess.run([out], capture_output=True, text=True, check=True).stdout
        self.assertEqual(run.split()[1], "7")
        with self.assertRaises(ValueError):                   # never overwrites
            edits.export_patched(self.p, out)

    @unittest.skipUnless(sys.platform == "darwin", "needs a fat Mach-O")
    def test_patch_lands_in_the_right_slice_of_a_fat_file(self):
        fat = self.exe + ".fat"
        subprocess.run(["cc", "-arch", "arm64", "-arch", "x86_64", "-O1", "-o", fat, os.path.join(self.tmp, "a.c")],
                       check=True, capture_output=True)
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                p = Program(open_image(fat, arch=arch)).analyze()
                a, out = self.at("gate", p), f"{fat}.{arch}"
                edits.patch(p, a, edits.nops(p, a, 4))
                edits.export_patched(p, out)
                self.assertEqual(open_image(out, arch=arch).read(a, 4), p.arch.nop * (4 // len(p.arch.nop)))
                other = "x86_64" if arch == "arm64" else "arm64"
                b = self.at("gate", Program(open_image(fat, arch=other)).analyze())
                self.assertEqual(open_image(out, arch=other).read(b, 64), open_image(fat, arch=other).read(b, 64))

    def test_impossible_patches_are_rejected(self):
        a = self.at("gate")
        end = max(s.va + s.size for s in self.p.image.sections)
        for addr, data in ((0x10, b"x"), (end - 1, b"xxxx"), (a, b"x" * (edits.MAX_PATCH + 1)), (a, b"")):
            with self.subTest(addr=hex(addr), size=len(data)), self.assertRaises(ValueError):
                edits.patch(self.p, addr, data)
        with self.assertRaises(ValueError):
            edits.patched_bytes(self.p)

    # -- interfaces
    def test_console_commands(self):
        run = lambda line: console.run(self.p, line)
        self.assertTrue(run(f'struct "{NODE}"')["changed"])
        self.assertTrue(run('proto _total "int total(struct node *head, int limit)"')["changed"], self.p.names)
        self.assertTrue(run("var total head first")["changed"])
        self.assertIn("struct node *first", run("decompile total")["output"])
        self.assertTrue(run("patch total nop 4")["changed"])
        self.assertIn(hex(self.at("total")), run("patch")["output"])
        self.assertTrue(run("patch total clear")["changed"])
        self.assertIn("var:", run("var total first return")["output"])

    def test_mcp_tools_and_annotations_from_an_earlier_session(self):
        def call(tool, **args):
            r = mcp_server._handle({"method": "tools/call", "params": {"name": tool, "arguments": {"path": self.exe, **args}}})
            return r.get("isError", False), r["content"][0]["text"]
        gate = hex(self.at("gate"))
        self.assertFalse(call("rename", addr=gate, name="first_session")[0])
        with mcp_server._CACHE_LOCK:
            mcp_server._CACHE.clear()                          # what a server restart does
        self.assertFalse(call("declare_struct", declaration=NODE)[0])
        self.assertFalse(call("set_prototype", func=hex(self.at("total")), prototype="int total(struct node *head, int limit)")[0])
        self.assertFalse(call("set_variable", func="total", name="limit", new_name="budget")[0])
        self.assertIn("budget", call("decompile", func="total")[1])
        self.assertFalse(call("patch_bytes", addr=gate, nop=4)[0])
        self.assertFalse(call("export_patched", output=self.exe + ".mcp")[0])
        self.assertTrue(call("export_patched", output=self.exe + ".mcp")[0])
        self.assertTrue(call("set_variable", func="total", name="budget")[0])
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            q = Program(open_image(self.exe)).analyze().load(self.p.rdb_path())
        self.assertEqual(q.display(int(gate, 16)), "first_session")   # not lost by the later saves


if __name__ == "__main__":
    unittest.main()
