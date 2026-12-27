"""Generic in-memory model of an .sslbin module (protobuf body as nested dicts).

Msg: {field_no: [values...]}, values are int (varint/fixed) or Msg / bytes for length-delimited.
Field meanings are documented in analysis/SSLBIN_FORMAT.md; this module only decodes.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sslbin_dump import parse

# length-delimited paths that hold raw bytes/strings, never sub-messages
RAW_PATHS = {"6"}


class Msg(dict):
    """field -> [values]; `order` keeps the wire order of (field, index) for exact re-encoding."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.order = []

    def add(self, fn, v):
        self.setdefault(fn, []).append(v)
        self.order.append((fn, len(self[fn]) - 1))
        return v

    def get1(self, fn, default=None):
        v = self.get(fn)
        return v[0] if v else default

    def all(self, fn):
        return self.get(fn, [])


def decode(b, path=""):
    m = Msg()
    msg = parse(b)
    if msg is None:
        return None
    for fn, wt, v, s, e in msg:
        p = f"{path}.{fn}" if path else str(fn)
        if wt == 2 and p not in RAW_PATHS:
            sub = decode(v, p) if v else Msg()
            v = sub if sub is not None and all(k < 64 for k in sub) else v
        elif wt == 5:
            v = ("f32", struct.unpack("<f", struct.pack("<I", v))[0], v)
        m.add(fn, v)
    return m


def _varint(v):
    if v < 0:
        v += 1 << 64
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode(m):
    """Inverse of decode(): Msg -> protobuf bytes. Ints are varints, ("f32", f, raw) fixed32,
    bytes/str length-delimited, Msg nested. Fields without `order` entries go in dict order."""
    order = m.order if len(m.order) == sum(len(v) for v in m.values()) else [(fn, i) for fn, vs in m.items() for i in range(len(vs))]
    out = bytearray()
    for fn, i in order:
        v = m[fn][i]
        if isinstance(v, tuple):
            out += _varint(fn << 3 | 5) + struct.pack("<I", v[2] if v[2] is not None else struct.unpack("<I", struct.pack("<f", v[1]))[0])
        elif isinstance(v, int):
            out += _varint(fn << 3) + _varint(v)
        else:
            b = encode(v) if isinstance(v, Msg) else (v.encode("utf-8") if isinstance(v, str) else bytes(v))
            out += _varint(fn << 3 | 2) + _varint(len(b)) + b
    return bytes(out)


class Module:
    def __init__(self, path, data=None):
        d = open(path, "rb").read() if data is None else data
        self.path = path
        self.magic, self.v1, self.v2, self.hash, self.size = struct.unpack_from("<4sHHII", d)
        self.body = d[16:]
        self.m = decode(self.body)
        self.strings = [v.decode("utf-8", "replace") for v in self.m.all(6)]
        dep = self.m.get1(3, Msg())
        imp = self.m.get1(4, Msg())
        self.local_types = [x.get1(2) for x in dep.all(1)]  # 3.1: type indices declared by this module
        self.ext_types = [self.s(x.get1(1)) for x in imp.all(1)]
        self.ext_funcs = imp.all(2)
        self.types = self.m.all(5)
        self.classes = self.m.all(8)
        self.funcs = self.m.all(9)
        self.exports = self.m.all(10)

    def s(self, i):
        if i is None:
            return None
        return self.strings[i] if 0 <= i < len(self.strings) else f"<S{i}?>"

    def type_name(self, ti, depth=0):
        if ti is None or not (0 <= ti < len(self.types)) or depth > 6:
            return f"T{ti}"
        t = self.types[ti]
        k = t.get1(1)
        if k == 1:  # interface defined in this module: index into field 7
            i = t.get1(2, 0)
            ifs = self.m.all(7)
            return self.s(ifs[i].get1(1)) if i < len(ifs) else f"iface{i}"
        if k == 2:  # class defined in this module: index into field 8
            i = t.get1(2, 0)
            return self.s(self.classes[i].get1(1)) if i < len(self.classes) else f"cls{i}"
        if k == 4:
            i = t.get1(2, 0)
            return self.ext_types[i] if i < len(self.ext_types) else f"ext{i}"
        if k == 5:  # interface by name: 9.1 indexes 4.1
            i = t.get1(9, Msg()).get1(1, 0)
            return self.ext_types[i] if i < len(self.ext_types) else f"ext{i}"
        if k == 6:  # class by name: 10.1 indexes 4.1
            i = t.get1(10, Msg()).get1(1, 0)
            return self.ext_types[i] if i < len(self.ext_types) else f"ext{i}"
        if k == 11:
            sig = t.get1(4, Msg())
            ret = self.type_name(sig.get1(1), depth + 1) if sig.get1(1) is not None else "void"
            params = ", ".join(self.type_name(p, depth + 1) for p in sig.all(2))
            return f"func({params}) : {ret}"
        if k == 8:  # generic type parameter
            return self.s(t.get1(3))
        if k == 12:  # generic instance: 6 {1: generic class, 2: ?, 3: argument}
            g = t.get1(6, Msg())
            return f"{self.type_name(g.get1(1), depth + 1)}<{self.type_name(g.get1(3), depth + 1)}>"
        if k == 9:  # type given by the generic argument of a generic function (`Get<T>() : T`)
            return "<targ>"
        if k == 3:  # delegate declared in this module: 7 {1: signature, 2: S "delegate (..) : ..", 3: S name}
            return self.s(t.get1(7, Msg()).get1(3))
        if k == 7:  # anonymous delegate type: 8 {1: signature, 2: S "delegate (..) : ..", 3: S ""}
            return self.s(t.get1(8, Msg()).get1(2))
        return f"T{ti}<k{k}>"

    def func_name(self, fi):
        f = self.funcs[fi]
        return self.s(f.get1(2, Msg()).get1(1))

    def method_owner(self):
        """function index -> (class name, member name)"""
        res = {}
        for c in self.classes:
            for mem in c.all(4):
                if mem.get1(5) is not None and mem.get1(3) in (1, 2, 4):  # native-method, method, handler
                    res[mem.get1(5)] = (self.s(c.get1(1)), self.s(mem.get1(1)))
        return res

    def ext_func_by_id(self):
        return {f.get1(3): self.s(f.get1(1)) for f in self.ext_funcs}
