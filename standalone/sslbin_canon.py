"""Canonical (order-independent) form of an .sslbin module for semantic comparison.

Indices into the type, string and constant tables are replaced by what they refer to, so two modules
that differ only in table order compare equal. Used by `sslc.py --check` next to the byte comparison.

usage: python -I sslbin_canon.py <a.sslbin> <b.sslbin>     # print first semantic differences
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sslbin_model import Module, Msg

CONST_OPS = {0x05, 0x09, 0x0B, 0x0C, 0x42, 0x44, 0x45, 0x46}  # operand = function constant index


def const_desc(mod, k):
    kind = k.get1(1)
    if kind == 4:
        return ("str", mod.s(k.get1(5)))
    if kind == 5:
        return ("type", mod.type_name(k.get1(6)))
    if kind == 3:
        return ("float", k.get1(4)[1])
    if kind == 1:
        return ("int", k.get1(2))
    if kind == 2:
        return ("bool", k.get1(3))
    if kind == 7:
        return ("k7", tuple(k.all(7)))
    return ("k", kind)


def attrs_desc(mod, a):
    if not isinstance(a, Msg):
        return ()
    return tuple((mod.s(x.get1(1)), tuple(const_desc(mod, y) for y in x.all(2))) for x in a.all(1))


def canon(mod):
    out = {"declared": tuple(mod.type_name(t) for t in mod.local_types)}
    imp = mod.m.get1(4, Msg())
    out["gfuncs"] = tuple(sorted((mod.s(g.get1(1)), g.get1(3), g.get1(4), mod.type_name(g.get1(2)))
                                 for g in imp.all(2)))
    out["gvars"] = tuple(sorted((mod.s(g.get1(1)), mod.type_name(g.get1(4))) for g in imp.all(3)))
    classes = []
    for c in mod.classes:
        members = []
        for m in c.all(4):
            t = m.get1(9).get1(1) if isinstance(m.get1(9), Msg) else m.get1(5) if m.get1(3) == 5 else None
            ev = m.get1(7)
            members.append((mod.s(m.get1(1)), m.get1(2), m.get1(3), m.get1(4),
                            mod.func_name(m.get1(5)) if m.get1(3) in (1, 2, 4) and m.get1(5) is not None else None,
                            mod.type_name(t) if t is not None else None,
                            const_desc(mod, m.get1(6)) if m.get1(6) is not None else None,
                            (mod.type_name(ev.get1(1)), ev.get1(2), ev.get1(5)) if isinstance(ev, Msg) else None,
                            attrs_desc(mod, m.get1(10))))
        classes.append((mod.s(c.get1(1)), mod.type_name(c.get1(2)), tuple(members),
                        tuple(mod.func_name(x.get1(1)) for x in c.all(5)),
                        mod.func_name(c.get1(6)) if c.get1(6) is not None else None,
                        tuple((x.get1(1), const_desc(mod, x.get1(2))) for x in c.all(10)),
                        tuple((mod.type_name(x.get1(1)), x.get1(2)) for x in c.all(8)), tuple(c.all(9)),
                        attrs_desc(mod, c.get1(11)), tuple(c.get1(k) for k in (12, 13, 14, 15))))
    out["classes"] = tuple(classes)
    funcs = []
    for f in mod.funcs:
        hdr = f.get1(2)
        consts = f.all(4)
        code = []
        for w in (f.get1(5).all(1) if isinstance(f.get1(5), Msg) else ()):
            op, arg = w & 0xFF, ((w - 0x80000000) >> 8) if w >= 0x80000000 else ((w - 0x80000000) >> 8)
            if op in CONST_OPS and 0 <= arg < len(consts):
                code.append((op, const_desc(mod, consts[arg])))
            else:
                code.append((op, arg))
        funcs.append((mod.s(hdr.get1(1)), mod.type_name(f.get1(1)), f.get1(3),
                      tuple((mod.s(p.get1(1)), const_desc(mod, p.get1(2)) if p.get1(2) is not None else None)
                            for p in hdr.all(2)), tuple(code)))
    out["funcs"] = tuple(funcs)
    return out


def diff(a, b, path="", out=None, limit=6):
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(a, dict):
        for k in a:
            diff(a[k], b.get(k), f"{path}.{k}", out, limit)
    elif isinstance(a, tuple) and isinstance(b, tuple):
        if len(a) != len(b):
            out.append((path + " (len)", len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, f"{path}[{i}]", out, limit)
    elif a != b:
        out.append((path, a, b))
    return out


def from_bytes(body):
    import struct
    return Module("<mem>", struct.pack("<4sHHII", b"SSLB", 7, 3, 0, len(body)) + body)


if __name__ == "__main__":
    a, b = canon(Module(sys.argv[1])), canon(Module(sys.argv[2]))
    for p, x, y in diff(a, b):
        print(f"{p}: {str(x)[:120]} | {str(y)[:120]}")
