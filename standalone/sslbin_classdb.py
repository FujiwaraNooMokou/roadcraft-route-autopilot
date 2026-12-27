"""Class layout database built from the whole corpus.

Each class member (8.4) carries its own slot number in 8.4.2; overrides reuse the
parent's slot, new members continue after the parent's highest slot.
Member kinds (8.4.3): 2 = method, 3 = event, 6 = field, 7 = const (others: see stats).

usage:
  python -I sslbin_classdb.py <corpus_dir> build <out.json> [src_root]   # build DB
  python -I sslbin_classdb.py <db.json> show <ClassName>          # full layout incl. inherited
"""
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sslbin_model import Module, Msg

KIND = {1: "native-method", 2: "method", 3: "event", 4: "handler", 5: "native-field", 6: "field", 7: "const"}
# Built-in classes (engine "__builtin_module", not in the corpus). Member order taken from the
# editor's SSL debug db (sandbox/xgine/ssl_spdb/*.spdb); slots start after object's 0..3.
# Confirmed by bytecode: array.Get=4, array.Count=13, dict.Get=4, dict.Contains=10,
# ArrayIterator Value=4/IsDone=6/Next=7; object ToString=2/Dispose=3 by overrides.
OBJECT_SLOTS = {0: "IsKindOf", 1: "GetClassName", 2: "ToString", 3: "Dispose"}
BUILTIN_MEMBERS = {
    "array": ["Get", "Set", "Add", "PushBack", "PopBack", "PushFront", "PopFront", "Back", "Front", "Count",
              "IsEmpty", "Resize", "Reserve", "IndexOf", "Contains", "Insert", "RemoveAt", "Remove", "Clear",
              "Clone", "Iterator"],  # Clear = 22, Clone = 23 (confirmed by bytecode)
    "ArrayIterator": ["Value", "Key", "IsDone", "Next", "Iterator"],
    "dict": ["Get", "Set", "Add", "TryGet", "Count", "IsEmpty", "Contains", "Remove", "Clear", "Clone", "Keys",
             "Iterator"],
    "DictIterator": ["Value", "Key", "IsDone", "Next", "Iterator"],
    "EnumIterator": ["Init", "Value", "Key", "IsDone", "Next", "Iterator"],
    "delegate": ["__call__"],
    "reactive": ["OnChanged", "Set", "MarkAsChanged", "FlushChanged", "Get"],  # OnChanged = event (slot 4)
}
# global functions of the builtin module (callg IDs): __enumToString = 1 (seen in code)


def builtin_entry(name):
    return {"module": "__builtin_module", "parent": "object",
            "members": [{"name": n, "slot": 4 + i, "kind": 2} for i, n in enumerate(BUILTIN_MEMBERS[name])]}


def attr_arg(mod, k):
    kind = k.get1(1)
    if kind == 4:
        return [4, mod.s(k.get1(5))]
    if kind == 3:
        return [3, k.get1(4)[1]]
    return [kind, k.get1({1: 2, 2: 3}.get(kind, 2))]


def defaults(mod, fn):
    """per parameter: default value [kind, value] (kind 8 = null) or None"""
    out = []
    for p in fn.get1(2).all(2):
        d = p.get1(2)
        out.append(None if d is None else [8, None] if d.get1(1) == 8 else attr_arg(mod, d))
    return out


def class_entries(mod, modname):
    """(class name, layout entry) for each class of a module"""
    for c in mod.classes:
        name = mod.s(c.get1(1))
        parent = mod.type_name(c.get1(2)) if c.get1(2) is not None else None
        members = []
        for mem in c.all(4):
            kind = mem.get1(3)
            if kind == 6:
                t = mem.get1(9).get1(1)
            elif kind == 5:
                t = mem.get1(5)
            elif kind == 3:
                t = mem.get1(7).get1(1)
            elif kind in (1, 2, 4) and mem.get1(5) is not None:
                t = mod.funcs[mem.get1(5)].get1(1)
            else:
                t = None
            attrs = mem.get1(10)
            members.append({
                "name": mod.s(mem.get1(1)),
                "slot": mem.get1(2),
                "kind": kind,
                "static": mem.get1(4),
                "func": mem.get1(5),
                "type": mod.type_name(t) if t is not None else None,
                # [name, [(const kind, value)...]]; const kinds: 1 int, 2 bool, 3 float, 4 string
                "attrs": [[mod.s(a.get1(1)), [attr_arg(mod, x) for x in a.all(2)]]
                          for a in attrs.all(1)] if isinstance(attrs, Msg) else [],
            })
            if kind == 7:  # constant value [kind, value], same encoding as attribute arguments
                members[-1]["value"] = attr_arg(mod, mem.get1(6))
            if kind in (1, 2, 4) and mem.get1(5) is not None:
                members[-1]["defaults"] = defaults(mod, mod.funcs[mem.get1(5)])
        entry = {"module": modname, "parent": parent, "members": members,
                 "flags": [c.get1(k) for k in (12, 13, 14, 15)],
                 "ctors": len(c.all(5)),  # 8.5 = constructors {1: func index, 2: 0}
                 "ctor_sigs": [mod.type_name(mod.funcs[x.get1(1)].get1(1)) for x in c.all(5)],
                 "ctor_defaults": [defaults(mod, mod.funcs[x.get1(1)]) for x in c.all(5)],
                 # 8.8 = implemented interfaces {1: T[] (kind 5), 2: ?}, 8.9 = implementing slots
                 "ifaces": [[mod.type_name(x.get1(1)), x.get1(2)] for x in c.all(8)],
                 "impl": c.all(9)}
        yield name, entry


def build(corpus):
    db = {}
    handles, delegates, globals_, globalvars = set(), {}, {}, {}
    for f in glob.glob(os.path.join(corpus, "**", "*.sslbin"), recursive=True):
        mod = Module(f)
        modname = mod.s(mod.m.get1(1))
        # global functions: imported (4.2 {1 name, 2 signature, 3 global ID, 4 ?}) and exported (10 {1 ID, 2 name,
        # 3 function index}); global variables: imported (4.3 {1 name, 4 type})
        imp = mod.m.get1(4, Msg())
        for g in imp.all(2):
            globals_.setdefault(mod.s(g.get1(1)), {"id": g.get1(3), "type": mod.type_name(g.get1(2)),
                                                   "flag": g.get1(4)})
        for g in mod.exports:
            globals_[mod.s(g.get1(2))] = dict(globals_.get(mod.s(g.get1(2)), {}), id=g.get1(1), module=modname,
                                              type=mod.type_name(mod.funcs[g.get1(3)].get1(1)),
                                              defaults=defaults(mod, mod.funcs[g.get1(3)]),
                                              flag=mod.funcs[g.get1(3)].get1(3))  # 4.2.4 = native
        for g in imp.all(3):
            globalvars[mod.s(g.get1(1))] = mod.type_name(g.get1(4))
        for t in mod.types:
            if t.get1(1) == 13:  # `handle X`: type kind 13 {2: name}, referenced by name like classes
                handles.add(mod.ext_types[t.get1(2)])
            elif t.get1(1) == 3 and mod.s(t.get1(7).get1(3)):  # named delegate: 7 {1: signature, 2: S text, 3: S name}
                d = t.get1(7)
                sig = mod.types[d.get1(1)].get1(4)
                delegates[mod.s(d.get1(3))] = {"module": modname, "text": mod.s(d.get1(2)),
                                               "ret": mod.type_name(sig.get1(1)),
                                               "params": [mod.type_name(p) for p in sig.all(2)]}
        for name, entry in class_entries(mod, modname):
            if name in db and db[name]["module"] != modname:
                db.setdefault("__dups__", {}).setdefault(name, [db[name]["module"]]).append(modname)
            db[name] = entry
    db["__handles__"] = sorted(handles)
    db["__delegates__"] = delegates
    db["__globals__"] = globals_
    db["__globalvars__"] = globalvars
    for name in BUILTIN_MEMBERS:
        db.setdefault(name, builtin_entry(name))
    return db


def add_source_attrs(db, src_root):
    import ssl_parse
    for f in glob.glob(os.path.join(src_root, "ssl", "**", "*.ss[cl]"), recursive=True):
        try:
            mod = ssl_parse.parse(open(f, encoding="utf-8", errors="replace").read())
        except ssl_parse.ParseError:
            continue
        for d in mod.decls:
            if d.k == "func" and d.name in db["__globals__"]:
                db["__globals__"][d.name]["attrs"] = [a.name for a in d.attrs]


def chain(db, name):
    out = []
    seen = set()
    while name and name in db and name not in seen:
        seen.add(name)
        out.append(name)
        name = db[name]["parent"]
    return out


def layout(db, name):
    """slot -> (owner class, member) with overrides resolved to the most derived class."""
    slots = {s: ("object", {"name": n, "slot": s, "kind": 2}) for s, n in OBJECT_SLOTS.items()}
    for cls in reversed(chain(db, name)):
        for mem in db[cls]["members"]:
            slots[mem["slot"]] = (cls, mem)
    return dict(sorted(slots.items()))


def main():
    a = sys.argv
    if a[2] == "build":
        db = build(a[1])
        if len(a) > 4:  # attributes of global functions come from the sources (release binaries drop them)
            add_source_attrs(db, a[4])
        with open(a[3], "w", encoding="utf-8") as f:
            json.dump(db, f)
        print("classes:", len(db) - ("__dups__" in db), "dups:", len(db.get("__dups__", {})))
    elif a[2] == "show":
        db = json.load(open(a[1], encoding="utf-8"))
        print(" -> ".join(chain(db, a[3])))
        for slot, (cls, mem) in layout(db, a[3]).items():
            print(f"{slot:4d} {KIND.get(mem['kind'], mem['kind']):<7} {cls}.{mem['name']}")


if __name__ == "__main__":
    main()
