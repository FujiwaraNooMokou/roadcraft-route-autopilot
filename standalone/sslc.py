"""SSL -> .sslbin compiler (work in progress).

Front end: ssl_parse.py (full grammar). Supported so far: imports, #file, attributes, `class`/`native class`/
`abstract`, enums, class members without code (fields without initializers, constants, events, native
methods/overrides, `constructor = delete`). Everything else raises Unsupported.
Layout rules: analysis/SSLBIN_FORMAT.md.

usage:
  python -I sslc.py <src.ssc> <module.name> <out.sslbin> <classdb.json>
  python -I sslc.py --check <corpus_dir> <src_root> <classdb.json> [-v]   # compile all supported, compare
  python -I sslc.py --diff <src.ssc> <orig.sslbin> <classdb.json>         # first differences vs original
"""
import glob
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ssl_parse as P
from sslbin_model import Msg, decode, encode
from sslc_code import RELEASE_STRIPPED as STRIPPED, FuncGen, Unsupported, split_sig, tstr
import sslbin_canon

PRIMITIVES = {"int", "float", "bool", "string", "void", "variant"}
GENERICS = {"array", "dict", "reactive"}  # built-in generic classes with one type parameter `T`
U32_MINUS_1 = 0xFFFFFFFF


def msg(*pairs):
    m = Msg()
    for k, v in pairs:
        m.add(k, v)
    return m


# ---------------------------------------------------------------- emitter

class Emitter:
    def __init__(self, modname, classdb):
        self.modname = modname
        self.db = classdb
        self.type_names = []     # 4.1, names in creation order
        self.types = []          # 5
        self.type_key = {}
        self.local_classes = []  # names, index = 8 order
        self.local = {}          # name -> layout entry like classdb's (for local parents)
        self.declared = []       # 3.1 type indices
        self.const_types = []    # deferred type_of() for constants (phase 3)
        self.bodies = []         # (function msg, class name, func node, is ctor) compiled after declarations
        self.inits = {}          # class name -> [(field name, init expr)] for __initializer
        self.gfuncs = {}         # 4.2: imported global functions, name -> msg
        self.gvars = {}          # 4.3: imported global variables, name -> msg

    # -- type table
    def name_idx(self, name):
        if name not in self.type_names:
            self.type_names.append(name)
        return self.type_names.index(name)

    def new_type(self, key, t):
        self.types.append(t)
        if key is not None:
            self.type_key[key] = len(self.types) - 1
        return len(self.types) - 1

    def type_of(self, name):
        """type-table index for a named type (local class, external class or primitive)."""
        if name in self.local_classes:
            key = ("local", name)
        else:
            key = ("prim" if name in PRIMITIVES else "ext", name)
        if key[0] == "ext" and name in self.db.get("__handles__", ()):
            key = ("handle", name)
        if key[0] == "ext" and name in self.db.get("__delegates__", {}):
            key = ("delegate", name)
        if key in self.type_key:
            return self.type_key[key]
        if key[0] == "delegate":  # external delegate by name: 8 {1: signature, 2: S text, 3: name}
            dd = self.db["__delegates__"][name]
            d8 = msg((1, None), (2, dd["text"]), (3, self.name_idx(name)))
            idx = self.new_type(key, msg((1, 7), (8, d8)))
            sig = Msg()
            d8[1][0] = self.new_type(None, msg((1, 11), (4, sig)))
            sig.add(1, self.tref(P.Parser(dd["ret"]).type_()))
            for p in dd["params"]:
                sig.add(2, self.tref(P.Parser(p).type_()))
            return idx
        if key[0] == "handle":
            t = msg((1, 13), (2, self.name_idx(name)))
        elif key[0] == "local":
            t = msg((1, 2), (2, self.local_classes.index(name)))
        elif key[0] == "prim":
            t = msg((1, 4), (2, self.name_idx(name)))
        else:
            t = msg((1, 6), (10, msg((1, self.name_idx(name)))))
        return self.new_type(key, t)

    def tref_str(self, t):
        try:
            node = P.Parser(t).type_()
        except P.ParseError:
            raise Unsupported("type " + t)
        return self.tref(node)

    def tref(self, node):
        """type-table index for a parsed type node."""
        if node.k != "type":
            raise Unsupported("delegate type")
        if not node.args:
            return self.type_of(node.name)
        if node.name not in GENERICS or len(node.args) != 1:
            raise Unsupported("generic " + node.name)
        g = self.generic(node.name)
        arg = self.tref(node.args[0])
        key = ("inst", g, arg)
        if key not in self.type_key:
            self.new_type(key, msg((1, 12), (6, msg((1, g), (2, U32_MINUS_1), (3, arg)))))
        return self.type_key[key]

    def generic(self, name):
        key = ("generic", name)
        if key not in self.type_key:
            tp = self.new_type(None, msg((1, 8), (3, "T")))
            self.new_type(key, msg((1, 6), (10, msg((1, self.name_idx(name)), (2, tp)))))
        return self.type_key[key]

    def iface_type(self, name):
        key = ("iface", name)
        if key not in self.type_key:
            self.new_type(key, msg((1, 5), (9, msg((1, self.name_idx(name))))))
        return self.type_key[key]

    def sig_from_str(self, s):
        """signature type from 'func(a, b) : r', filled immediately. Generic functions (`<targ>` = the type
        argument) get a type parameter T first; `<targ>` is then {1: 9, 2: T} and the signature has 3: T."""
        params, ret = split_sig(s)
        tp = self.new_type(None, msg((1, 8), (3, "T"))) if "<targ>" in params + [ret] else None
        body = Msg()
        idx = self.new_type(None, msg((1, 11), (4, body)))

        def ref(t):
            return self.new_type(None, msg((1, 9), (2, tp))) if t == "<targ>" else self.tref_str(t)
        body.add(1, ref(ret))
        for prm in params:
            body.add(2, ref(prm))
        if tp is not None:
            body.add(3, tp)
        return idx

    def anon_delegate(self, params, ret):
        """delegate type made for a method reference: kind 3 {7 {1: signature, 2: S text, 3: S "", 4: 0}}"""
        text = f"delegate ({', '.join(params)}) : {ret}"
        key = ("anon", text)
        if key not in self.type_key:
            sig = self.sig_from_str(f"func({', '.join(params)}) : {ret}")
            self.new_type(key, msg((1, 3), (7, msg((1, sig), (2, text), (3, ""), (4, 0)))))
        return self.type_key[key]

    def global_func(self, name):
        """import entry 4.2 {1: S name, 2: T signature, 3: global ID, 4: flag}; returns the global ID."""
        if name not in self.gfuncs:
            g = self.db["__globals__"][name]
            e = msg((1, name), (2, None), (3, g["id"]), (4, g.get("flag", 0)))
            self.gfuncs[name] = e
            e[2][0] = self.sig_from_str(g["type"])
        return self.gfuncs[name][3][0]

    def global_var(self, name):
        """import entry 4.3 {1: S name, 4: T type}; returns the variable's type."""
        t = self.db.get("__globalvars__", {}).get(name)
        if t is None:
            raise Unsupported("unknown global $" + name)
        if name not in self.gvars:
            self.gvars[name] = msg((1, name), (4, self.tref_str(t)))
        return t

    def local_parent(self, cls):
        return self.entry(cls)["parent"]

    # -- class layout helpers
    def entry(self, name):
        return self.local.get(name) or self.db.get(name)

    def chain(self, name):
        out, seen = [], set()
        while name and name not in seen and self.entry(name):
            seen.add(name)
            out.append(self.entry(name))
            name = self.entry(name)["parent"]
        return out

    def max_slot(self, parent):
        slots = [m["slot"] for e in self.chain(parent) for m in e["members"]]
        return max(slots + [3])

    def find_member(self, cls, name):
        for e in self.chain(cls):
            for m in e["members"]:
                if m["name"] == name and m["kind"] != 6:
                    return m
        return None

    def not_constructible(self, parent):
        """flag 15 is inherited from the parent (set by `constructor = delete`)"""
        e = self.entry(parent)
        return bool(e and e["flags"][3])

    # -- constants / attributes
    def const(self, node, cls=None):
        """constant message {1: kind, ...} for a constant expression node."""
        kv = self.cvalue(node, cls)
        self.later({1: "int", 2: "bool", 3: "float", 4: "string"}[kv[0]])
        return self.value_msg(kv)

    def cvalue(self, node, cls=None):
        """[kind, value] of a compile-time constant expression (kinds as in classdb.json: 1 int, 2 bool,
        3 float, 4 string): literals, -x, Type.CONST, own CONST, arithmetic on constants."""
        k = node.k
        if k == "int":
            return [1, node.value - (1 << 32) if node.value >= 1 << 31 else node.value]
        if k == "float":
            return [3, node.value]
        if k == "bool":
            return [2, int(node.value)]
        if k == "str":
            return [4, node.value]
        if k == "paren":
            return self.cvalue(node.a, cls)
        if k == "un" and node.op == "-":
            kind, v = self.cvalue(node.a, cls)
            if kind in (1, 3):
                return [kind, -v]
        if k == "member" and node.obj.k == "name" and not node.obj.targs:
            mem = self.find_member(node.obj.name, node.name)
            if mem is not None and mem["kind"] == 7 and "value" in mem:
                return list(mem["value"])
        if k == "name" and cls is not None:
            mem = self.find_member(cls, node.name)
            if mem is not None and mem["kind"] == 7 and "value" in mem:
                return list(mem["value"])
        if k == "bin" and node.op in ("+", "-", "*", "/"):
            ka, a = self.cvalue(node.a, cls)
            kb, b = self.cvalue(node.b, cls)
            if node.op == "+" and ka == kb == 4:
                return [4, a + b]
            if ka in (1, 3) and kb in (1, 3):
                if node.op == "/" and ka == kb == 1:
                    raise Unsupported("non-literal constant")
                v = {"+": a + b, "-": a - b, "*": a * b, "/": a / b if b else 0}[node.op]
                return [1 if ka == kb == 1 else 3, v]
        raise Unsupported("non-literal constant")

    def later(self, name):
        """types of constants/attribute arguments are created after all signatures are reserved."""
        self.const_types.append(name)

    def attrs(self, attrs, fills=None):
        """attribute list message; with `fills`, argument types are created in the fill phase (member attrs)."""
        if not attrs:
            return b""
        saved = self.const_types
        if fills is not None:
            self.const_types = []
        out = Msg()
        for a in attrs:
            am = msg((1, a.name))
            for arg in a.args:
                am.add(2, self.const(arg))
            out.add(1, am)
        if fills is not None:
            names, self.const_types = self.const_types, saved
            fills.append(lambda: [self.type_of(n) for n in names])
        return out

    @staticmethod
    def attrs_from_db(attrs):
        if not attrs:
            return b""
        out = Msg()
        for name, args in attrs:
            am = msg((1, name))
            for kind, val in args:
                field = {1: 2, 2: 3, 3: 4, 4: 5}[kind]
                am.add(2, msg((1, kind), (field, ("f32", val, None) if kind == 3 else val)))
            out.add(1, am)
        return out

    # -- compile
    def compile(self, mod):
        decls = [d for d in mod.decls if d.k == "enum"] + [d for d in mod.decls if d.k != "enum"]
        for d in decls:
            if d.k not in ("class", "enum"):
                raise Unsupported("top-level " + d.k)
        # phase 1: declare classes (parent type first, then own local type)
        for d in decls:
            parent = d.parent.name if d.k == "class" and d.parent else "object"
            if d.k == "class" and d.parent and d.parent.args:
                raise Unsupported("generic parent")
            d.parent_name = parent
            d.parent_t = self.type_of(parent)
            self.local_classes.append(d.name)
            self.declared.append(self.type_of(d.name))
        # phase 2: members / attributes
        # phase 2 (all classes): members, reserving signature types
        classes, funcs, later = [], [], []
        for d in decls:
            fills = []
            c = msg((1, d.name), (2, d.parent_t))
            if d.k == "enum":
                self.enum_members(d, c)
            else:
                self.class_members(d, c, funcs, fills)
            c.add(11, self.attrs(d.attrs))
            later.append((self.const_types, fills))
            self.const_types = []
            native = "native" in d.mods
            enum = d.k == "enum"
            c.add(12, int(native or enum))
            c.add(13, int(enum))
            c.add(14, int("abstract" in d.mods))
            deleted = any(m.k == "ctor_delete" for m in getattr(d, "members", ()))
            c.add(15, int(self.not_constructible(d.parent_name) or deleted) if not enum else 0)
            classes.append(c)
        # phase 3 (per class): constant/attribute types, fill member types, inherited interfaces
        for (names, fills), d, c in zip(later, decls, classes):
            for name in names:
                self.type_of(name)
            for fill in fills:
                fill()
            self.inherit_ifaces(d, c)
        # enum underlying type
        if any(d.k == "enum" for d in decls):
            self.type_of("int")
        # global variables used anywhere in code are imported (4.3) before any body is compiled
        for _, cls, node, _ in self.bodies:
            if any(a in STRIPPED for a in self.effective_attrs(cls, node)):
                continue
            for g in walk(node.body, "global"):
                self.global_var(g.name)
        for lst in self.inits.values():
            for _, v in lst:
                for g in walk(v, "global"):
                    self.global_var(g.name)
        # function bodies, class by class: __initializer (signature first), then the class's functions
        for d, c in zip(decls, classes):
            todo = [b for b in self.bodies if b[1] == d.name]
            if self.inits.get(d.name):
                f = msg((1, self.sig_from_str("func() : void")), (2, msg((1, "__initializer"))), (3, 0))
                c[6][0] = len(funcs)
                funcs.append(f)
                body = [P.N("assign", 0, op="=", target=P.N("name", 0, name=n, targs=[]), value=v)
                        for n, v in self.inits[d.name]]
                todo.append((f, d.name, P.N("func", 0, params=[], ret=None, body=body, attrs=[], kind="func",
                                            name="__initializer"), False))
            for f, cls, node, is_ctor in todo:
                gen = FuncGen(self, cls, node.params, node.ret, node.body, self.effective_attrs(cls, node))
                consts, code = gen.compile(self.ctor_prologue(cls, node) if is_ctor else None)
                for k in consts:
                    f.add(4, k)
                cm = Msg()
                for w in code:
                    cm.add(1, w)
                f.add(5, cm)
        return self.serialize(classes, funcs)

    def stripped_call(self, e):
        """call of a global [debug]/[profile] function (its value is null in release builds)"""
        if e.k != "call" or e.fn.k != "name":
            return False
        g = self.db.get("__globals__", {}).get(e.fn.name)
        return g is not None and any(a in STRIPPED for a in g.get("attrs", ()))

    def effective_attrs(self, cls, node):
        """attribute names of a function; overrides without own attributes inherit the parent member's"""
        names = [a.name for a in node.attrs]
        if not names and getattr(node, "kind", None) == "override":
            base = self.find_member(self.local_parent(cls), node.name)
            names = [a[0] for a in (base or {}).get("attrs", [])]
        return names

    def ctor_prologue(self, cls, node):
        """explicit constructors call the parent's default constructor unless they start with parent(...)"""
        pt = self.local_parent(cls)
        pe = self.entry(pt) or {}
        if not pe.get("ctors"):
            return None
        b = node.body
        if b and b[0].k == "sexpr" and b[0].expr.k == "call" and b[0].expr.fn.k == "parent":
            return None

        def prologue(gen):
            gen.op("load", 0)
            gen.op("dup", 0)
            gen.op("pushint", 0)
            gen.op("pushk", gen.k_type(pt))
            gen.op("ctor", 0)
            gen.op("pop")
        return prologue

    def inherit_ifaces(self, d, c):
        """interfaces inherited from the parent are re-listed (8.8) with their slots (8.9)"""
        pe = self.entry(d.parent_name) or {}
        if not pe.get("ifaces"):
            return
        tail = [(k, c[k]) for k in (11, 12, 13, 14, 15)]
        for k, _ in tail:
            del c[k]
        c.order = [o for o in c.order if o[0] not in (11, 12, 13, 14, 15)]
        for iname, x in pe["ifaces"]:
            c.add(8, msg((1, self.iface_type(iname)), (2, x)))
        for slot in pe["impl"]:
            c.add(9, slot)
        for k, vs in tail:
            for v in vs:
                c.add(k, v)

    def enum_members(self, d, c):
        for v, item in enumerate(d.items):
            if item.value is not None or item.attrs:
                raise Unsupported("enum with values/attrs")
            c.add(4, msg((1, item.name), (2, 4 + v), (3, 7), (4, 1), (6, msg((1, 1), (2, v))), (10, b"")))
        self.local[d.name] = {"parent": "object", "members": [], "flags": [1, 1, 0, 0], "ctors": 0}

    def sig_type(self, params, ret, fills):
        """reserve a signature type now, fill return/params in phase 3."""
        body = Msg()
        idx = self.new_type(None, msg((1, 11), (4, body)))

        def fill():
            body.add(1, self.tref(ret) if ret else self.type_of("void"))
            for p in params:
                if p.type is None:
                    raise Unsupported("untyped param")
                body.add(2, self.tref(p.type))
        fills.append(fill)
        return idx

    def class_members(self, d, c, funcs, fills):
        kinds = {m.k for m in d.members}
        for m in d.members:
            if m.k in ("delegate", "implements", "handle", "interface"):
                raise Unsupported("member " + m.k)
            if m.k == "func" and m.kind == "handler":
                raise Unsupported("handler")
            if m.k == "ctor" and "native" in m.mods:
                raise Unsupported("native ctor")
            if m.k == "func" and (m.tparams or "static" in m.mods or "abstract" in m.mods):
                raise Unsupported("func modifiers")
        parent_e = self.entry(d.parent_name) or {}
        # binary member order: consts, events, fields (event storage at the event's place), methods
        consts = [m for m in d.members if m.k == "const"]
        events = [m for m in d.members if m.k == "event"]
        fields = [m for m in d.members if m.k in ("var", "event")]
        methods = [m for m in d.members if m.k == "func"]
        slot = self.max_slot(d.parent_name) + 1
        ev_slot = {}

        def take():
            nonlocal slot
            slot += 1
            return slot - 1

        layout = self.local.setdefault(d.name, {"parent": d.parent_name, "members": [], "flags": [0, 0, 0, 0]})[
            "members"]
        for m in consts:
            mem = msg((1, m.name), (2, take()), (3, 7), (4, 1), (6, self.const(m.init, d.name)),
                      (10, self.attrs(m.attrs)))
            c.add(4, mem)
            layout.append({"name": m.name, "slot": mem[2][0], "kind": 7, "value": self.cvalue(m.init, d.name)})
        for m in events:
            s = take()
            ev_slot[m.name] = s
            mem = msg((1, m.name), (2, s), (3, 3), (4, 0))
            ev = msg((1, self.sig_type(m.params, m.ret, fills)), (2, s))
            names = msg((1, m.name))
            for p in m.params:
                names.add(2, msg((1, p.name)))
            ev.add(4, names)
            mem.add(7, ev)
            mem.add(10, self.attrs(m.attrs, fills))
            c.add(4, mem)
            layout.append({"name": m.name, "slot": s, "kind": 3, "type": sig_str(m.params, m.ret)})
        for m in fields:
            s = take()
            if m.k == "event":
                c[4][[x[1][0] for x in c[4]].index(m.name)][7][0].add(5, s)
                ft = Msg()
                mem = msg((1, m.name), (2, s), (3, 6), (4, 0), (9, ft), (10, b""))
                fills.append(lambda ft=ft: (ft.add(1, self.type_of("variant")), ft.add(2, 1)))
            elif "native" in m.mods:
                mem = msg((1, m.name), (2, s), (3, 5), (4, 0))
                mem.add(5, None)
                mem.add(10, self.attrs(m.attrs, fills))
                fills.append(lambda mem=mem, t=m.type: mem[5].__setitem__(0, self.tref(t)))
            else:
                ft = Msg()
                mem = msg((1, m.name), (2, s), (3, 6), (4, 0), (9, ft), (10, self.attrs(m.attrs, fills)))
                fills.append(lambda ft=ft, t=m.type: (ft.add(1, self.tref(t)), ft.add(2, 0)))
            c.add(4, mem)
            layout.append({"name": m.name, "slot": s, "kind": 6,
                           "type": "variant" if m.k == "event" else tstr(m.type)})
        for m in methods:
            native = "native" in m.mods
            attrs = self.attrs(m.attrs, fills)
            if m.kind == "override":
                base = self.find_member(d.parent_name, m.name)
                if base is None:
                    raise Unsupported("override of unknown member")
                s = base["slot"]
                if not m.attrs:
                    attrs = self.attrs_from_db(base.get("attrs"))
            else:
                s = take()
            f = msg((1, self.sig_type(m.params, m.ret, fills)))
            hdr = msg((1, m.name))
            self.param_names(hdr, m.params)
            f.add(2, hdr)
            f.add(3, int(native))
            if not native:
                self.bodies.append((f, d.name, m, False))
            mem = msg((1, m.name), (2, s), (3, 1 if native else 2), (4, 0), (5, len(funcs)), (10, attrs))
            funcs.append(f)
            c.add(4, mem)
            layout.append({"name": m.name, "slot": s, "kind": 1 if native else 2, "type": sig_str(m.params, m.ret),
                           "attrs": [[a.name, []] for a in m.attrs],
                           "defaults": [self.default_value(p.default, p.type) for p in m.params]})
        ctors = [m for m in d.members if m.k == "ctor"]
        for m in ctors:
            f = msg((1, self.sig_type(m.params, None, fills)))
            hdr = msg((1, "__constructor"))
            self.param_names(hdr, m.params)
            f.add(2, hdr)
            f.add(3, 0)
            self.bodies.append((f, d.name, P.N("func", m.line, params=m.params, ret=None, body=m.body,
                                               attrs=m.attrs, kind="ctor", name="__constructor"), True))
            c.add(5, msg((1, len(funcs)), (2, 0)))
            funcs.append(f)
        if not ctors and parent_e.get("ctors"):
            c.add(5, self.implicit_ctor(d, funcs, fills))
        # field initializers: literals go to 8.10 {1: slot, 2: value}, the rest into __initializer (8.6)
        lits = []
        for m in fields:
            if m.k == "var" and m.init is not None:
                slot_ = next(x["slot"] for x in layout if x["name"] == m.name and x["kind"] == 6)
                try:
                    kv = [8, None] if m.init.k == "null" or self.stripped_call(m.init) else \
                        self.cvalue(m.init, d.name)
                except Unsupported:
                    self.inits.setdefault(d.name, []).append((m.name, m.init))
                    continue
                if tstr(m.type) == "float" and kv[0] == 1:
                    kv = [3, float(kv[1])]
                if kv[0] == 8:
                    lits.append((slot_, kv))
                    continue
                lits.append((slot_, kv))
        if self.inits.get(d.name):
            c.add(6, None)
        for slot_, kv in lits:
            c.add(10, msg((1, slot_), (2, self.value_msg(kv))))
        self.local[d.name] = {"parent": d.parent_name, "members": layout,
                              "flags": [int("native" in d.mods), 0, int("abstract" in d.mods),
                                        int(self.not_constructible(d.parent_name) or "ctor_delete" in kinds)],
                              "ctors": len(ctors) or int(bool(parent_e.get("ctors"))),
                              "ctor_sigs": [sig_str(m.params, None) for m in ctors] or (
                                  ["func() : void"] if parent_e.get("ctors") else []),
                              "ctor_defaults": [[self.default_value(p.default, p.type) for p in m.params]
                                                for m in ctors] or [[]],
                              "ifaces": parent_e.get("ifaces", []), "impl": parent_e.get("impl", [])}

    def param_names(self, hdr, params):
        """function header parameters {1: S name, 2: default value}"""
        for prm in params:
            pm = msg((1, prm.name))
            if prm.default is not None:
                kv = self.default_value(prm.default, prm.type)
                pm.add(2, self.value_msg(kv) if kv[0] != 8 else msg((1, 8)))
            hdr.add(2, pm)

    def default_value(self, node, t=None):
        """default parameter value [kind, value]; an int literal for a float parameter becomes a float"""
        if node is None:
            return None
        kv = [8, None] if node.k == "null" else self.cvalue(node)
        if t is not None and t.k == "type" and t.name == "float" and kv[0] == 1:
            kv = [3, float(kv[1])]
        return kv

    def value_msg(self, kv):
        kind, val = kv
        if kind == 8:
            return msg((1, 8))
        field = {1: 2, 2: 3, 3: 4, 4: 5}[kind]
        return msg((1, kind), (field, ("f32", val, None) if kind == 3 else val))

    def implicit_ctor(self, d, funcs, fills):
        """`parent()` constructor: signature now, body (void) later."""
        sig_body = Msg()
        self.new_type(None, msg((1, 11), (4, sig_body)))
        f = msg((1, len(self.types) - 1), (2, msg((1, "__constructor"))), (3, 0),
                (4, msg((1, 5), (6, d.parent_t))))
        code = Msg()
        for w in (0x80000006, 0x80000007, 0x80000003, 0x80000005, 0x80000047, 0x80000001, 0x80000116):
            code.add(1, w)
        f.add(5, code)
        funcs.append(f)
        fills.insert(0, lambda: sig_body.add(1, self.type_of("void")))
        return msg((1, len(funcs) - 1), (2, 0))

    # -- output
    def serialize(self, classes, funcs=()):
        strings = []

        def s(x):
            if x not in strings:
                strings.append(x)
            return strings.index(x)

        def consts(k):
            if 5 in k:
                k[5][0] = s(k[5][0])

        def attrs(a):
            if isinstance(a, Msg):
                for am in a.all(1):
                    am[1][0] = s(am[1][0])
                    for k in am.all(2):
                        consts(k)

        top = Msg()
        top.add(1, s(self.modname))
        dep = Msg()
        for t in self.declared:
            dep.add(1, msg((2, t)))
        top.add(3, dep)
        imp = Msg()
        for n in self.type_names:
            imp.add(1, msg((1, s(n))))
        for e in self.gvars.values():  # 4.3 names are interned before 4.2 names
            e[1][0] = s(e[1][0])
        for e in sorted(self.gfuncs.values(), key=lambda e: e[3][0]):  # 4.2 is sorted by global ID
            e[1][0] = s(e[1][0])
            imp.add(2, e)
        for e in self.gvars.values():
            imp.add(3, e)
        top.add(4, imp)
        for t in self.types:  # type strings (generic parameter names)
            if t.get1(1) == 8:
                t[3][0] = s(t[3][0])
            elif t.get1(1) == 7:
                t[8][0][2][0] = s(t[8][0][2][0])
            elif t.get1(1) == 3:
                d7 = t[7][0]
                d7[3][0] = s(d7[3][0])
                d7[2][0] = s(d7[2][0])
            top.add(5, t)
        for c in classes:  # class strings in compile order
            c[1][0] = s(c[1][0])
            for mem in c.all(4):
                mem[1][0] = s(mem[1][0])
                attrs(mem.get1(10))
                if 6 in mem:
                    consts(mem[6][0])
                if 7 in mem:
                    names = mem[7][0][4][0]
                    names[1][0] = s(names[1][0])
                    for p in names.all(2):
                        p[1][0] = s(p[1][0])
            attrs(c.get1(11))
            for x in c.all(10):
                consts(x[2][0])
        for f in funcs:
            hdr = f[2][0]
            hdr[1][0] = s(hdr[1][0])
            for p in hdr.all(2):
                p[1][0] = s(p[1][0])
            for k in f.all(4):
                consts(k)
        for x in strings:
            top.add(6, x.encode("utf-8"))
        for c in classes:
            top.add(8, c)
        for f in funcs:
            top.add(9, f)
        return encode(top)


def sig_str(params, ret):
    return f"func({', '.join(tstr(p.type) for p in params)}) : {tstr(ret)}"


def walk(node, kind):
    """all AST nodes of `kind` under node (lists/tuples/N), in source order"""
    if isinstance(node, P.N):
        if node.k == kind:
            yield node
        for v in node.__dict__.values():
            yield from walk(v, kind)
    elif isinstance(node, (list, tuple)):
        for x in node:
            yield from walk(x, kind)


def compile_source(src, modname, db):
    try:
        mod = P.parse(src)
    except P.ParseError as e:
        raise Unsupported("parse error: " + str(e))
    return Emitter(modname, db).compile(mod)


def wrap(body, h=0):
    return struct.pack("<4sHHII", b"SSLB", 7, 3, h, len(body)) + body


# ---------------------------------------------------------------- verification

def first_diffs(a, b, path="", out=None, limit=6):
    """paths where two decoded Msg trees differ."""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(a, Msg) and isinstance(b, Msg):
        for k in sorted(set(a) | set(b)):
            va, vb = a.get(k, []), b.get(k, [])
            for i in range(max(len(va), len(vb))):
                p = f"{path}.{k}[{i}]"
                if i >= len(va) or i >= len(vb):
                    out.append((p, va[i] if i < len(va) else "<missing>", vb[i] if i < len(vb) else "<missing>"))
                else:
                    first_diffs(va[i], vb[i], p, out, limit)
                if len(out) >= limit:
                    return out
        if not out and [k for k, _ in a.order] != [k for k, _ in b.order]:
            out.append((path + " (field order)", [k for k, _ in a.order], [k for k, _ in b.order]))
    elif a != b:
        out.append((path, a, b))
    return out


def show_diff(body, orig):
    a, b = decode(body), decode(orig)
    sa = [x.decode("utf-8", "replace") for x in a.all(6)]
    sb = [x.decode("utf-8", "replace") for x in b.all(6)]
    if sa != sb:
        n = next((i for i in range(min(len(sa), len(sb))) if sa[i] != sb[i]), min(len(sa), len(sb)))
        print(f"    strings differ at {n}: ours {sa[n:n + 4]} orig {sb[n:n + 4]}")
    for p, x, y in first_diffs(a, b):
        print(f"    {p}: ours {str(x)[:100]} | orig {str(y)[:100]}")


def check(corpus, src_root, dbpath, verbose=False, only=None):
    db = json.load(open(dbpath, encoding="utf-8"))
    tried = same = 0
    diffs, reasons, crashes = [], {}, []
    semsame, semhist, semex = 0, {}, {}
    for f in sorted(glob.glob(os.path.join(src_root, "ssl", "**", "*.ss[cl]"), recursive=True)):
        rel = os.path.relpath(f, src_root)[:-4]
        orig = os.path.join(corpus, rel + "_release.sslbin")
        if not os.path.exists(orig):
            continue
        modname = rel.replace(os.sep, ".")[len("ssl."):]
        try:
            body = compile_source(open(f, encoding="utf-8", errors="replace").read(), modname, db)
        except Unsupported as e:
            key = str(e).split(":")[0]
            reasons[key] = reasons.get(key, 0) + 1
            continue
        except Exception as e:  # compiler bug: count, keep going
            key = f"CRASH {type(e).__name__}"
            reasons[key] = reasons.get(key, 0) + 1
            crashes.append((rel, repr(e)))
            continue
        tried += 1
        ob = open(orig, "rb").read()[16:]
        if body == ob:
            same += 1
            continue
        try:
            sd = sslbin_canon.diff(sslbin_canon.canon(sslbin_canon.from_bytes(body)),
                                   sslbin_canon.canon(sslbin_canon.from_bytes(ob)), limit=1)
        except Exception as e:
            sd = [("<canon error>", repr(e), "")]
        if not sd:
            semsame += 1
        else:
            key = re.sub(r"\[\d+\]", "", sd[0][0])
            semhist[key] = semhist.get(key, 0) + 1
            semex.setdefault(key, []).append(rel)
        diffs.append((rel, body, ob))
    print(f"compiled {tried}, byte-identical {same}, semantically identical {same + semsame}, "
          f"different {tried - same - semsame}")
    print("first semantic differences:", sorted(semhist.items(), key=lambda x: -x[1])[:12])
    if verbose:
        for key, n in sorted(semhist.items(), key=lambda x: -x[1])[:10]:
            print(f"   {key}: {', '.join(semex[key][:6])}")
    print("unsupported:", sorted(reasons.items(), key=lambda x: -x[1])[:25])
    for rel, e in crashes[:5]:
        print("  crash:", rel, e)
    hist, examples = {}, {}
    for rel, body, ob in diffs:
        try:
            fd = first_diffs(decode(body), decode(ob), limit=1)
        except Exception:
            fd = [("<undecodable>", 0, 0)]
        key = re.sub(r"\[\d+\]", "", fd[0][0]) if fd else "?"
        hist[key] = hist.get(key, 0) + 1
        examples.setdefault(key, []).append(rel)
    print("first differences:", sorted(hist.items(), key=lambda x: -x[1])[:15])
    if verbose:
        for key, n in sorted(hist.items(), key=lambda x: -x[1])[:8]:
            print(f"   {key}: {', '.join(examples[key][:6])}")
    shown = diffs if not only else [d for d in diffs if only in d[0]]
    for rel, body, ob in shown[:12]:
        print("  diff:", rel)
        if verbose:
            show_diff(body, ob)


if __name__ == "__main__":
    if sys.argv[1] == "--check":
        only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
        check(sys.argv[2], sys.argv[3], sys.argv[4], "-v" in sys.argv, only)
    elif sys.argv[1] == "--diff":
        db = json.load(open(sys.argv[4], encoding="utf-8"))
        rel = sys.argv[2].replace("\\", "/")
        modname = rel[rel.index("ssl/") + 4:].rsplit(".", 1)[0].replace("/", ".")
        body = compile_source(open(sys.argv[2], encoding="utf-8").read(), modname, db)
        ob = open(sys.argv[3], "rb").read()[16:]
        show_diff(body, ob)
        print("  semantic:")
        for p_, x, y in sslbin_canon.diff(sslbin_canon.canon(sslbin_canon.from_bytes(body)),
                                          sslbin_canon.canon(sslbin_canon.from_bytes(ob))):
            print(f"    {p_}: ours {str(x)[:150]} | orig {str(y)[:150]}")
    else:
        db = json.load(open(sys.argv[4], encoding="utf-8"))
        body = compile_source(open(sys.argv[1], encoding="utf-8").read(), sys.argv[2], db)
        open(sys.argv[3], "wb").write(wrap(body))
