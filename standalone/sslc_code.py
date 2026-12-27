"""Function body code generation for sslc.py (stack VM bytecode, see analysis/SSLBIN_FORMAT.md).

Types are tracked statically as strings in classdb.json's notation: "int", "Foo", "array<Foo>",
"func(int, Foo) : bool"; "null" for the null literal, "<targ>" for a generic function's type argument.
"""
import re

import ssl_parse as P
from sslbin_model import Msg


class Unsupported(Exception):
    pass


def msg(*pairs):
    m = Msg()
    for k, v in pairs:
        m.add(k, v)
    return m


OPC = {
    "locals": 0x00, "pop": 0x01, "pushnull": 0x02, "pushint": 0x03, "pushbool": 0x04, "pushk": 0x05, "load": 0x06,
    "dup": 0x07, "pushnone": 0x08, "global": 0x09, "getfld": 0x0A, "callk": 0x0D, "callv": 0x0E,
    "callsuper": 0x0F, "callg": 0x10, "calldlg": 0x11, "evfire": 0x12, "evadd": 0x13, "evclear": 0x14,
    "ret": 0x15, "retv": 0x16, "mkdlg": 0x17, "jz": 0x1C, "jzkeep": 0x1E, "jnzkeep": 0x1F, "jmp": 0x20,
    "not": 0x21, "negi": 0x23, "negf": 0x24, "addi": 0x27, "addf": 0x28, "adds": 0x29, "subi": 0x2B,
    "subf": 0x2C, "muli": 0x2E, "mulf": 0x2F, "divi": 0x31, "divf": 0x32, "modi": 0x34, "modf": 0x35,
    "cmpeq": 0x3C, "cmpi": 0x3D, "cmpf": 0x3E, "cmps": 0x3F, "cast": 0x42, "is": 0x43, "as": 0x44,
    "default": 0x45, "new": 0x46, "ctor": 0x47, "store": 0x48, "setfld": 0x49,
}
CMP = {"==": 7, "!=": 8, "<": 9, ">": 10, "<=": 11, ">=": 12}
ARITH = {"+": ("addi", "addf", "adds"), "-": ("subi", "subf", None), "*": ("muli", "mulf", None),
         "/": ("divi", "divf", None), "%": ("modi", "modf", None)}
NUMERIC = {"int", "float"}
RELEASE_STRIPPED = {"debug", "profile"}  # functions with these attributes are empty, calls to them dropped
POSTFIX = ("member", "call", "index")
JUMPS = ("jz", "jzkeep", "jnzkeep", "jmp")

# signatures of built-in generic classes (slots come from classdb's builtin entries); T = element type
BUILTIN_SIGS = {
    "array": {"Get": "func(int) : T", "Set": "func(int, T) : void", "Add": "func(T) : void",
              "PushBack": "func(T) : void", "PopBack": "func() : T", "PushFront": "func(T) : void",
              "PopFront": "func() : T", "Back": "func() : T", "Front": "func() : T", "Count": "func() : int",
              "IsEmpty": "func() : bool", "Resize": "func(int) : void", "Reserve": "func(int) : void",
              "IndexOf": "func(T) : int", "Contains": "func(T) : bool", "Insert": "func(int, T) : void",
              "RemoveAt": "func(int, int) : void", "Remove": "func(T) : bool", "Clone": "func() : array<T>",
              "Clear": "func() : void"},
    "dict": {"Get": "func(string) : T", "Set": "func(string, T) : void", "Add": "func(string, T) : void",
             "TryGet": "func(string) : T", "Count": "func() : int", "IsEmpty": "func() : bool",
             "Contains": "func(string) : bool", "Remove": "func(string) : bool", "Clear": "func() : void",
             "Clone": "func() : dict<T>", "Keys": "func() : array<string>"},
}
# parameter defaults of built-in methods (as push_value pairs); the game passes them explicitly:
# RemoveAt(index) is called with count = 1, and the native RemoveAt crashes when given only the index
BUILTIN_DEFAULTS = {("array", "RemoveAt"): [None, (1, 1)]}
OBJECT_SIGS = {"IsKindOf": (0, "func(variant) : bool"), "GetClassName": (1, "func() : string"),
               "ToString": (2, "func() : string"), "Dispose": (3, "func() : void")}


def split_sig(t):
    """'func(a, b<c>) : r' -> ([a, b<c>], r)"""
    m = re.fullmatch(r"func\((.*)\) : (.*)", t)
    if not m:
        raise Unsupported("not a signature: " + t)
    params, depth, cur = [], 0, ""
    for ch in m.group(1):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
        if ch == "," and depth == 0:
            params.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        params.append(cur.strip())
    return params, m.group(2)


def generic_parts(t):
    m = re.fullmatch(r"(\w+)<(.*)>", t or "")
    return (m.group(1), m.group(2)) if m else (t, None)


def tstr(node):
    """parsed type node -> type string"""
    if node is None:
        return "void"
    if node.k == "tdelegate":
        raise Unsupported("delegate type")
    if node.args:
        return f"{node.name}<{', '.join(tstr(a) for a in node.args)}>"
    return node.name


class FuncGen:
    """Compiles one function body. `cls` = owning class name, `params` = parsed params, `body` = statements."""

    def __init__(self, em, cls, params, ret, body, attrs=()):
        self.em = em
        self.cls = cls
        self.body = body
        self.attrs = attrs
        self.code = []
        self.consts = []
        self.ckeys = {}
        self.params = {p.name: (i + 1, tstr(p.type)) for i, p in enumerate(params)}
        self.scopes = [{}]
        self.scope_base = [0]
        self.nlocals = 0
        self.cur_locals = 0
        self.retn = 1 + len(params)
        self.ret_type = tstr(ret) if ret else "void"
        self.loops = []  # [continue target or None, break jumps, continue jumps]

    # -- emission
    def op(self, name, arg=0):
        self.code.append((0x80000000 + (arg << 8) + OPC[name]) & 0xFFFFFFFF)
        return len(self.code) - 1

    def patch(self, at, target):
        self.code[at] = (0x80000000 + (target << 8) + (self.code[at] & 0xFF)) & 0xFFFFFFFF

    def here(self):
        return len(self.code)

    def const(self, key, m):
        if key not in self.ckeys:
            self.ckeys[key] = len(self.consts)
            self.consts.append(m)
        return self.ckeys[key]

    def k_type_idx(self, idx):
        return self.const(("t", idx), msg((1, 5), (6, idx)))

    def k_type(self, t):
        return self.k_type_idx(self.em.tref_str(t))

    def k_str(self, s):
        return self.const(("s", s), msg((1, 4), (5, s)))

    def k_float(self, f):
        return self.const(("f", f), msg((1, 3), (4, ("f32", f, None))))

    # -- function
    def compile(self, prologue=None):
        body = self.body
        if any(a in RELEASE_STRIPPED for a in self.attrs):  # [debug]/[profile]: empty in release builds
            if self.ret_type != "void":
                self.push_default(self.ret_type)
                self.op("ret", self.retn)
                return self.consts, self.code
            body = []
        if prologue:
            prologue(self)
        self.block(body)
        if self.ret_type == "void" and not (body and body[-1].k == "return"):
            self.op("retv", self.retn)
        if self.nlocals:
            self.code.insert(0, (0x80000000 + (self.nlocals << 8)) & 0xFFFFFFFF)
            for i, w in enumerate(self.code[1:], 1):  # absolute jump targets shift by one
                if w & 0xFF in [OPC[j] for j in JUMPS]:
                    self.patch(i, ((w - 0x80000000) >> 8) + 1)
        return self.consts, self.code

    def push_default(self, t):
        if t == "bool":
            self.op("pushbool", 0)
        elif t == "int":
            self.op("pushint", 0)
        elif t == "float":
            self.op("pushk", self.k_float(0.0))
        elif t == "string":
            self.op("pushk", self.k_str(""))
        else:
            self.op("pushnull")

    def new_local(self, name, t):
        """locals live until the end of their block; slots of finished blocks are reused"""
        self.cur_locals += 1
        self.nlocals = max(self.nlocals, self.cur_locals)
        self.scopes[-1][name] = (-self.cur_locals, t)
        return -self.cur_locals

    # -- statements
    def block(self, stmts):
        self.push_scope()
        for st in stmts:
            self.stmt(st)
        self.pop_scope()

    def push_scope(self):
        self.scopes.append({})
        self.scope_base.append(self.cur_locals)

    def pop_scope(self):
        self.scopes.pop()
        self.cur_locals = self.scope_base.pop()

    def stmt(self, st):
        k = st.k
        if k == "sexpr":
            if self.is_stripped_call(st.expr):  # calls to [debug]/[profile] methods are dropped in release builds
                return
            e = st.expr
            if e.k == "call" and e.fn.k == "parent":
                self.parent_ctor_call(e.args)
                return
            self.expr(e)
            self.op("pop")
        elif k == "svar":
            if st.init is not None:
                t = self.expr(st.init, tstr(st.type) if st.type is not None else None)
                if st.type is not None:
                    t = tstr(st.type)
            else:
                t = tstr(st.type)
                self.op("default", self.k_type(t))
            slot = self.new_local(st.name, t)
            self.op("store", slot)
            self.op("pop")
        elif k == "assign":
            self.assign(st)
        elif k == "return":
            if st.value is not None:
                self.expr(st.value, self.ret_type)
                self.op("ret", self.retn)
            else:
                self.op("retv", self.retn)
        elif k == "if":
            ends = []
            for i, (cond, body) in enumerate(st.arms):
                self.expr(cond)
                jz = self.op("jz")
                self.block(body)
                if i < len(st.arms) - 1 or st.els is not None:
                    ends.append(self.op("jmp"))
                self.patch(jz, self.here())
            if st.els is not None:
                self.block(st.els)
            for j in ends:
                self.patch(j, self.here())
        elif k == "while":
            top = self.here()
            self.expr(st.cond)
            jz = self.op("jz")
            self.loops.append([top, [], []])
            self.block(st.body)
            self.op("jmp", top)
            self.patch(jz, self.here())
            self.end_loop()
        elif k == "forin":
            self.forin(st)
        elif k in ("break", "continue"):
            if not self.loops:
                raise Unsupported(k + " outside loop")
            loop = self.loops[-1]
            j = self.op("jmp", loop[0] if k == "continue" and loop[0] is not None else 0)
            if k == "break":
                loop[1].append(j)
            elif loop[0] is None:
                loop[2].append(j)
        else:
            raise Unsupported("stmt " + k)

    def end_loop(self, cont=None):
        _, breaks, conts = self.loops.pop()
        for j in breaks:
            self.patch(j, self.here())
        for j in conts:
            self.patch(j, cont)

    def forin(self, st):
        """array iteration: copy, count, index locals, then the element (allocated after the hidden ones)."""
        self.push_scope()
        t = self.expr(st.iter)
        base, arg = generic_parts(t)
        if base != "array" or len(st.names) != 1:
            raise Unsupported("forin over " + str(base))
        arr = self.new_local(" arr", t)
        self.op("store", arr)
        self.op("pop")
        self.op("load", arr)
        self.op("dup", 0)
        self.op("pushint", 0)
        self.op("callv", self.member_of(t, "Count")["slot"])
        cnt = self.new_local(" cnt", "int")
        self.op("store", cnt)
        self.op("pop")
        self.op("pushint", 0)
        idx = self.new_local(" idx", "int")
        self.op("store", idx)
        self.op("pop")
        top = self.here()
        self.op("load", idx)
        self.op("load", cnt)
        self.op("cmpi", CMP["<"])
        jz = self.op("jz")
        self.op("load", arr)
        self.op("load", idx)
        self.op("dup", 1)
        self.op("pushint", 1)
        self.op("callv", self.member_of(t, "Get")["slot"])
        el = self.new_local(st.names[0], arg)
        self.op("store", el)
        self.op("pop")
        self.loops.append([None, [], []])
        self.block(st.body)
        cont = self.here()
        self.op("load", idx)
        self.op("pushint", 1)
        self.op("addi")
        self.op("store", idx)
        self.op("pop")
        self.op("jmp", top)
        self.patch(jz, self.here())
        self.end_loop(cont)
        self.pop_scope()

    def parent_ctor_call(self, args):
        pt = self.em.local_parent(self.cls)
        pe = self.em.entry(pt) or {}
        sigs = pe.get("ctor_sigs") or []
        idx, sig = self.pick_ctor(sigs, args, pe.get("ctor_defaults"))
        self.op("load", 0)
        params, _ = split_sig(sig)
        self.push_args(params, args, [], (pe.get("ctor_defaults") or [None] * len(sigs))[idx])
        self.op("dup", len(params))
        self.op("pushint", len(params))
        self.op("pushk", self.k_type(pt))
        self.op("ctor", idx)
        self.op("pop")

    def pick_ctor(self, sigs, args, defaults=None):
        """constructor overload by argument count and (where known) argument types"""
        cands = [{"type": s, "defaults": (defaults or [None] * len(sigs))[i], "index": i} for i, s in enumerate(sigs)]
        c = self.choose(cands, args, [])
        return c["index"], c["type"]

    def choose(self, cands, args, targs):
        """overload resolution: count must fit (trailing parameters may have defaults); among those, the first
        whose parameter types accept the statically known argument types"""
        allargs = [tstr(t) for t in targs] + [self.guess_type(a) for a in args]
        fits = []
        for c in cands:
            params, _ = split_sig(c["type"])
            dfl = c.get("defaults") or [None] * len(params)
            required = len(params)
            while required and dfl[required - 1] is not None:
                required -= 1
            if required <= len(allargs) <= len(params):
                fits.append((c, params))
        if not fits:
            raise Unsupported("no matching overload")
        for c, params in fits:
            if all(self.compatible(a, p) for a, p in zip(allargs, params)):
                return c
        return fits[0][0]

    def guess_type(self, e):
        """static type of an expression without compiling it (None = unknown)"""
        k = e.k
        if k in ("int", "float", "bool", "null"):
            return k
        if k == "str":
            return "string"
        if k == "this":
            return self.cls
        if k == "paren":
            return self.guess_type(e.a)
        if k == "un":
            return "bool" if e.op == "!" else self.guess_type(e.a)
        if k in ("new", "cast"):
            return tstr(e.type)
        if k == "name" and not e.targs:
            loc = self.lookup_local(e.name)
            if loc is not None:
                return loc[1]
            mem = self.member_of(self.cls, e.name)
            if mem is not None and mem["kind"] in (5, 6):
                return mem["type"]
            return None
        if k == "member":
            tn = self.type_name_of(e.obj)
            if tn is not None and self.is_enum(tn):
                return tn
        return None

    def class_names(self, t):
        out, seen = [], set()
        while t and t not in seen and self.em.entry(t):
            seen.add(t)
            out.append(t)
            t = self.em.entry(t)["parent"]
        return out

    def compatible(self, a, p):
        if a is None or p in ("variant", "object", "<targ>") or a == p:
            return True
        if a == "null":
            return p not in ("int", "float", "bool")
        if a == "int":
            return p == "float" or self.is_enum(p)
        if self.is_enum(a):
            return p == "int"
        if a in ("float", "bool", "string") or p in ("int", "float", "bool", "string"):
            return False
        return generic_parts(p)[0] in self.class_names(generic_parts(a)[0])

    def assign(self, st):
        tgt = st.target
        if st.op == "+=" and self.event_add(tgt, st.value):
            return
        if st.op != "=":
            if st.op not in ("+=", "-=", "*=", "/="):
                raise Unsupported("compound " + st.op)
            value = P.N("bin", st.line, op=st.op[0], a=tgt, b=st.value)  # x op= v  ->  x = x op v
        else:
            value = st.value
        if tgt.k == "name" and not tgt.targs:
            loc = self.lookup_local(tgt.name)
            if loc is not None:
                self.expr(value, loc[1])
                self.op("store", loc[0])
                self.op("pop")
                return
            mem = self.member_of(self.cls, tgt.name)
            if mem is not None and mem["kind"] in (5, 6):
                self.expr(value, mem["type"])
                self.op("load", 0)
                self.op("setfld", mem["slot"])
                self.op("pop")
                return
            raise Unsupported("assign to " + tgt.name)
        if tgt.k == "member" and not tgt.safe and st.op == "=":
            if self.type_name_of(tgt.obj):
                raise Unsupported("static field assign")
            # the value is pushed first, then the object; the object's static type decides the slot
            at = self.here()
            self.expr(value)
            vcode = self.code[at:]
            del self.code[at:]
            ot = self.reg(self.expr(tgt.obj))
            mem = self.member_of(ot, tgt.name)
            if mem is None or mem["kind"] not in (5, 6):
                raise Unsupported("assign to member")
            ocode = self.code[at:]
            del self.code[at:]
            # both were compiled at `at`: the value stays there, the object moves after it
            jumps = [OPC[j] for j in JUMPS]
            ocode = [(w + (len(vcode) << 8)) & 0xFFFFFFFF if w & 0xFF in jumps else w for w in ocode]
            self.code += vcode + ocode
            self.op("setfld", mem["slot"])
            self.op("pop")
            return
        if tgt.k == "index" and st.op == "=":
            t = self.reg(self.expr(tgt.obj))
            mem = self.member_of(t, "Set")
            if mem is None:
                raise Unsupported("index assign")
            params, _ = split_sig(mem["type"])
            self.expr(value, params[1])
            self.expr(tgt.idx)
            self.op("dup", 2)
            self.op("pushint", 2)
            self.op("callv", mem["slot"])
            self.op("pop")
            return
        raise Unsupported("assign target " + tgt.k)

    def event_add(self, tgt, handler):
        """`obj.Event += handler`: obj, handler, dup 1, pushint 1, evadd slot, pop. False if not an event."""
        jumps = []
        mem = self.event_ref(tgt, jumps)
        if mem is None:
            return False
        if jumps:
            raise Unsupported("?. in event target")
        self.expr(handler)
        self.op("dup", 1)
        self.op("pushint", 1)
        self.op("evadd", mem["slot"])
        self.op("pop")
        return True

    def is_stripped_call(self, e):
        if e.k != "call" or e.fn.k != "name" or self.lookup_local(e.fn.name) is not None:
            return False
        mem = self.member_of(self.cls, e.fn.name)
        if mem is not None:
            return any(a[0] in RELEASE_STRIPPED for a in mem.get("attrs", ()))
        if e.fn.name in ("assert", "assert_fail"):
            return True
        g = self.em.db.get("__globals__", {}).get(e.fn.name)
        if g is not None and any(a in RELEASE_STRIPPED for a in g.get("attrs", ())):
            self.em.global_func(e.fn.name)  # the import stays even though the call is dropped
            return True
        return False

    # -- lookup
    def lookup_local(self, name):
        for sc in reversed(self.scopes):
            if name in sc:
                return sc[name]
        return self.params.get(name)

    def member_of(self, t, name):
        """member dict (slot, kind, type) of type t, with generic T substituted."""
        base, arg = generic_parts(t)
        if base in BUILTIN_SIGS:
            sig = BUILTIN_SIGS[base].get(name)
            if sig is None:
                return None
            mem = next(m for m in self.em.entry(base)["members"] if m["name"] == name)
            return dict(mem, type=re.sub(r"\bT\b", arg, sig), defaults=BUILTIN_DEFAULTS.get((base, name)))
        found = None
        for e in self.em.chain(base):
            for m in e["members"]:
                if m["name"] == name:
                    if found is None or (found["kind"] == 6 and m["kind"] == 3):
                        found = m
            if found is not None:
                return found
        if name in OBJECT_SIGS:
            slot, sig = OBJECT_SIGS[name]
            return {"name": name, "slot": slot, "kind": 2, "type": sig}
        return None

    def type_name_of(self, e):
        """class/enum name if expression `e` names a type (not shadowed by a local or member)."""
        if e.k != "name" or e.targs or self.lookup_local(e.name) is not None:
            return None
        if self.member_of(self.cls, e.name) is not None:
            return None
        if e.name in self.em.local_classes or (e.name in self.em.db and not e.name.startswith("__")):
            return e.name
        return None

    # -- expressions (each leaves exactly one value on the stack and returns its static type)
    def expr(self, e, want=None):
        """`want` = expected type; an int literal where a float is expected becomes a float constant."""
        k = e.k
        if want == "float" and (k == "int" or k == "un" and e.op == "-" and e.a.k == "int"):
            v = e.value if k == "int" else -e.a.value
            self.op("pushk", self.k_float(float(v)))
            return "float"
        if k in POSTFIX:
            jumps = []
            t = self.postfix(e, jumps)
            for j in jumps:
                self.patch(j, self.here())
            return t
        if k == "int":
            self.op("pushint", e.value)
            return "int"
        if k == "float":
            self.op("pushk", self.k_float(e.value))
            return "float"
        if k == "str":
            self.op("pushk", self.k_str(e.value))
            return "string"
        if k == "bool":
            self.op("pushbool", int(e.value))
            return "bool"
        if k == "null":
            self.op("pushnull")
            return "null"
        if k == "this":
            self.op("load", 0)
            return self.cls
        if k == "paren":
            return self.expr(e.a, want)
        if k == "un":
            if e.op == "-" and e.a.k == "int":
                self.op("pushint", -e.a.value)
                return "int"
            if e.op == "-" and e.a.k == "float":
                self.op("pushk", self.k_float(-e.a.value))
                return "float"
            t = self.expr(e.a)
            if e.op == "!":
                self.op("not")
                return "bool"
            if e.op == "-":
                self.op("negi" if t == "int" else "negf")
                return t
            raise Unsupported("unary " + e.op)
        if k == "name":
            return self.name(e, want)
        if k == "bin":
            return self.binary(e)
        if k == "cast":
            at = self.here()
            ta = self.expr(e.a)
            t = tstr(e.type)
            if t == "string" and self.is_enum(ta):
                return self.enum_to_string(at, ta)
            self.op("cast", self.k_type(t))
            return t
        if k == "new":
            return self.new(e)
        if k == "global":
            t = self.em.global_var(e.name)
            self.op("global", self.k_str(e.name))
            return t
        if k == "ternary":
            self.expr(e.cond)
            jz = self.op("jz")
            ta = self.expr(e.a, want)
            j = self.op("jmp")
            self.patch(jz, self.here())
            tb = self.expr(e.b, want)
            self.patch(j, self.here())
            return ta if ta != "null" else tb
        raise Unsupported("expr " + k)

    def new(self, e):
        t = tstr(e.type)
        k = self.k_type(t)
        self.op("new", k)
        base, _ = generic_parts(t)
        ent = self.em.entry(base) or {}
        sigs = ent.get("ctor_sigs") or []
        if not sigs:
            if e.args:
                raise Unsupported("new with args, no ctor")
            return t
        idx, sig = self.pick_ctor(sigs, e.args, ent.get("ctor_defaults"))
        params, _ = split_sig(sig)
        self.push_args(params, e.args, [], (ent.get("ctor_defaults") or [None] * len(sigs))[idx])
        self.op("dup", len(params))
        self.op("pushint", len(params))
        self.op("pushk", k)
        self.op("ctor", idx)
        return t

    def name(self, e, want=None):
        if e.targs:
            raise Unsupported("generic name")
        loc = self.lookup_local(e.name)
        if loc is not None:
            self.op("load", loc[0])
            return loc[1]
        mem = self.member_of(self.cls, e.name)
        if mem is not None:
            if mem["kind"] in (5, 6):
                self.op("load", 0)
                self.op("getfld", mem["slot"])
                return mem["type"]
            if mem["kind"] == 7:
                return self.push_value(mem["value"])
            if mem["kind"] in (1, 2):  # method reference -> delegate bound to this
                return self.method_delegate(mem, want)
        raise Unsupported("name " + e.name)

    def method_delegate(self, mem, want=None):
        """this.Method as a delegate value: target, captures, ncapt, k7 arg map, k5 delegate type, k8, ?, mkdlg.
        The delegate type is the expected named delegate type, or an anonymous one with the method's signature."""
        params, ret = split_sig(mem["type"])
        self.op("load", 0)
        self.op("pushint", 0)
        self.op("pushk", self.const(("k7", (0,)), msg((1, 7), (7, 0))))
        if want and want in self.em.db.get("__delegates__", {}):
            self.op("pushk", self.k_type(want))
        else:
            self.op("pushk", self.k_type_idx(self.em.anon_delegate(params, ret)))
        self.op("pushk", self.const(("k8",), msg((1, 8))))
        self.op("pushint", len(params))
        self.op("mkdlg", mem["slot"])
        return f"delegate ({', '.join(params)}) : {ret}"

    def push_value(self, kv):
        kind, val = kv
        if kind == 8:
            self.op("pushnull")
            return "null"
        if kind == 1:
            self.op("pushint", val)
            return "int"
        if kind == 2:
            self.op("pushbool", val)
            return "bool"
        if kind == 3:
            self.op("pushk", self.k_float(val))
            return "float"
        self.op("pushk", self.k_str(val))
        return "string"

    def obj(self, e, jumps):
        """object part of a postfix chain (shares the chain's ?. jumps)"""
        return self.postfix(e, jumps) if e.k in POSTFIX else self.expr(e)

    def safe_check(self, jumps):
        self.op("dup", 0)
        self.op("pushnull")
        self.op("cmpeq", CMP["!="])
        jumps.append(self.op("jz"))

    def postfix(self, e, jumps):
        if e.k == "member":
            tn = self.type_name_of(e.obj)
            if tn is not None:  # Type.CONST / Enum.VALUE
                self.em.tref_str(tn)
                mem = self.member_of(tn, e.name)
                if mem is None or mem["kind"] != 7:
                    raise Unsupported("static member " + e.name)
                t = self.push_value(mem["value"])
                return tn if self.is_enum(tn) else t
            ot = self.reg(self.obj(e.obj, jumps))
            if e.safe:
                self.safe_check(jumps)
            mem = self.member_of(ot, e.name)
            if mem is None:
                raise Unsupported("member " + e.name)
            if mem["kind"] in (5, 6):
                self.op("getfld", mem["slot"])
                return mem["type"]
            raise Unsupported("member kind")
        if e.k == "index":
            t = self.reg(self.obj(e.obj, jumps))
            mem = self.member_of(t, "Get")
            if mem is None:
                raise Unsupported("index on " + t)
            params, ret = split_sig(mem["type"])
            self.expr(e.idx, params[0])
            self.op("dup", 1)
            self.op("pushint", 1)
            self.op("callv", mem["slot"])
            return ret
        return self.call(e, jumps)

    def call(self, e, jumps):
        fn = e.fn
        if fn.k == "name" and self.lookup_local(fn.name) is None:
            mem = self.member_of(self.cls, fn.name)
            if mem is not None and mem["kind"] in (1, 2):
                self.op("load", 0)
                return self.invoke(mem, e.args, fn.targs, owner=self.cls)
            g = self.em.db.get("__globals__", {}).get(fn.name)
            if mem is None and g is not None:
                self.op("pushnone")
                params, ret = split_sig(g["type"])
                self.push_args(params, e.args, fn.targs, g.get("defaults"))
                self.op("dup", len(params))
                self.op("pushint", len(params))
                self.op("callg", self.em.global_func(fn.name))
                return self.targ_ret(ret, fn.targs)
            raise Unsupported("call " + fn.name)
        if fn.k == "member":
            if fn.obj.k == "parent":
                pt = self.em.local_parent(self.cls)
                mem = self.member_of(pt, fn.name)
                if mem is None or mem["kind"] not in (1, 2):
                    raise Unsupported("parent call")
                self.op("load", 0)
                return self.invoke(mem, e.args, fn.targs, super_type=pt, owner=pt)
            tn = self.type_name_of(fn.obj)
            if tn is not None:  # static method
                mem = self.member_of(tn, fn.name)
                if mem is None or mem["kind"] not in (1, 2):
                    raise Unsupported("static call")
                self.op("pushnull")
                return self.invoke(mem, e.args, fn.targs, super_type=tn, owner=tn)
            if fn.name == "Clear" and len(e.args) == 1:
                ev = self.event_ref(fn.obj, jumps)
                if ev is not None:  # obj.Event.Clear(subscriber)
                    self.expr(e.args[0])
                    self.op("dup", 1)
                    self.op("pushint", 1)
                    self.op("evclear", ev["slot"])
                    return "void"
            ot = self.reg(self.obj(fn.obj, jumps))
            if fn.safe:
                self.safe_check(jumps)
            mem = self.member_of(ot, fn.name)
            if mem is None or mem["kind"] not in (1, 2):
                raise Unsupported("call member " + fn.name)
            return self.invoke(mem, e.args, fn.targs, owner=ot)
        raise Unsupported("call form")

    def event_ref(self, e, jumps):
        """if `e` names an event (obj.Event / Event), push its object and return the event member."""
        if e.k == "name":
            if self.lookup_local(e.name) is not None:
                return None
            mem = self.member_of(self.cls, e.name)
            if mem is None or mem["kind"] != 3:
                return None
            self.op("load", 0)
            return mem
        if e.k != "member" or self.type_name_of(e.obj):
            return None
        # compile the object, then check the member; undo if it is not an event
        at, nk, nt = self.here(), len(self.consts), len(self.em.types)
        ot = self.obj(e.obj, jumps)
        mem = self.member_of(ot, e.name)
        if mem is None or mem["kind"] != 3:
            del self.code[at:]
            if len(self.consts) != nk or len(self.em.types) != nt:
                raise Unsupported("event probe side effects")
            return None
        self.reg(ot)
        if e.safe:
            self.safe_check(jumps)
        return mem

    def overloads(self, t, mem):
        """all methods named like `mem` visible on type t (most derived first; overrides share slots)"""
        base, _ = generic_parts(t)
        if base in BUILTIN_SIGS or mem["name"] in OBJECT_SIGS:
            return [mem]
        out, slots = [], set()
        for e in self.em.chain(base):
            for m in e["members"]:
                if m["name"] == mem["name"] and m["kind"] in (1, 2) and m["slot"] not in slots and m.get("type"):
                    slots.add(m["slot"])
                    out.append(m)
        return out or [mem]

    def invoke(self, mem, args, targs, super_type=None, owner=None):
        """target is on the stack: push arguments right to left, argc, call."""
        if owner is not None:
            cands = self.overloads(owner, mem)
            if len(cands) > 1:
                mem = self.choose(cands, args, targs)
        if not mem.get("type"):
            raise Unsupported("untyped member")
        params, ret = split_sig(mem["type"])
        self.push_args(params, args, targs, mem.get("defaults"))
        n = len(params)
        self.op("dup", n)
        self.op("pushint", n)
        if super_type is not None:
            self.op("pushk", self.k_type(super_type))
            self.op("callsuper", mem["slot"])
        else:
            self.op("callv", mem["slot"])
        return self.targ_ret(ret, targs)

    @staticmethod
    def targ_ret(ret, targs):
        if ret == "<targ>":
            return tstr(targs[0]) if targs else "variant"
        return ret

    def push_args(self, params, args, targs, defaults):
        """arguments right to left; generic type arguments first, missing ones from parameter defaults."""
        allargs = [("type", tstr(t)) for t in targs] + [("expr", a) for a in args]
        if len(allargs) > len(params):
            raise Unsupported("too many args")
        for i in reversed(range(len(params))):
            if i < len(allargs):
                kind, a = allargs[i]
                if kind == "type":
                    self.op("pushk", self.k_type(a))
                else:
                    self.expr(a, params[i])
            else:
                d = (defaults or [None] * len(params))[i]
                if d is None:
                    raise Unsupported("missing arg")
                self.push_value(d)

    def reg(self, t):
        """the compiler records in the module type table every type it looks members up on."""
        base, arg = generic_parts(t)
        if arg is not None:  # generic instance: only the generic class is recorded
            self.em.generic(base)
        elif t not in ("void", "null") and not t.startswith("delegate"):
            self.em.tref_str(t)
        return t

    def is_enum(self, t):
        e = self.em.entry(t) if t else None
        return bool(e and e.get("flags") and e["flags"][1])

    def insert(self, pos, words):
        """insert instruction words at pos; absolute jump targets at or after pos move along"""
        n = len(words)
        jumps = [OPC[j] for j in JUMPS]
        for i, w in enumerate(self.code):
            if w & 0xFF in jumps and ((w - 0x80000000) >> 8) >= pos:
                self.patch(i, ((w - 0x80000000) >> 8) + n)
        self.code[pos:pos] = words

    def word(self, name, arg=0):
        return (0x80000000 + (arg << 8) + OPC[name]) & 0xFFFFFFFF

    def enum_to_string(self, start, t):
        """the enum value compiled at code[start:] becomes __enumToString(value, type): pushnone before it,
        type, argc and callg after it"""
        self.insert(start, [self.word("pushnone")])
        gid = self.em.global_func("__enumToString")
        self.op("pushk", self.k_type(t))
        self.op("dup", 2)
        self.op("pushint", 2)
        self.op("callg", gid)
        return "string"

    def operands(self, a, b, concat=False):
        """both operands; an int literal next to a float operand becomes a float constant."""
        lit = a.k == "int" or a.k == "un" and a.op == "-" and a.a.k == "int"
        at = self.here()
        ta = self.expr(a)
        at_b = self.here()
        tb = self.expr(b, "float" if ta == "float" else None)
        if lit and tb == "float":
            v = a.value if a.k == "int" else -a.a.value
            self.code[at] = (0x80000000 + (self.k_float(float(v)) << 8) + OPC["pushk"]) & 0xFFFFFFFF
            ta = "float"
        if concat and (ta == "string" or tb == "string"):  # enum operands of string + are converted
            if self.is_enum(tb):
                tb = self.enum_to_string(at_b, tb)
            if self.is_enum(ta):
                tail = self.code[at_b:]
                del self.code[at_b:]
                ta = self.enum_to_string(at, ta)
                shift = self.here() - at_b
                for i, w in enumerate(tail):
                    if w & 0xFF in [OPC[j] for j in JUMPS]:
                        tail[i] = (w + (shift << 8)) & 0xFFFFFFFF
                self.code += tail
        return ta, tb

    def binary(self, e):
        op = e.op
        if op in ("and", "&&", "or", "||"):
            self.expr(e.a)
            j = self.op("jzkeep" if op in ("and", "&&") else "jnzkeep")
            self.op("pop")
            self.expr(e.b)
            self.patch(j, self.here())
            return "bool"
        if op in ("is", "as"):
            self.expr(e.a)
            t = tstr(e.b)
            if op == "is":
                self.op("pushk", self.k_type(t))
                self.op("is")
                return "bool"
            self.op("as", self.k_type(t))
            return t
        ta, tb = self.operands(e.a, e.b, concat=op == "+")
        if op in ("==", "!="):
            self.op("cmpeq", CMP[op])
            return "bool"
        if op in CMP:
            if ta == tb == "int":
                self.op("cmpi", CMP[op])
            elif ta in NUMERIC and tb in NUMERIC:
                self.op("cmpf", CMP[op])
            elif ta == tb == "string":
                self.op("cmps", CMP[op])
            else:
                raise Unsupported("compare types")
            return "bool"
        if op in ARITH:
            i, f, s = ARITH[op]
            if ta == tb == "int":
                self.op(i)
                return "int"
            if ta in NUMERIC and tb in NUMERIC:
                self.op(f)
                return "float"
            if s and (ta == "string" or tb == "string"):
                self.op(s)
                return "string"
            raise Unsupported("arith types")
        raise Unsupported("binary " + op)
