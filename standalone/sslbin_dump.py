"""Generic dump of an .sslbin (16-byte SSLB header + protobuf body).

Usage: python -I sslbin_dump.py <pak> <entry-name> [max_depth]
Prints the string table with indices, then the protobuf tree.
"""
import sys, zipfile, struct

def read_varint(b, i):
    shift = val = 0
    while True:
        c = b[i]; i += 1
        val |= (c & 0x7F) << shift
        if not c & 0x80:
            return val, i
        shift += 7

def parse(b):
    """Yield (field_no, wire_type, value, start, end) for one message level; None if not a valid message."""
    out, i = [], 0
    try:
        while i < len(b):
            start = i
            key, i = read_varint(b, i)
            fn, wt = key >> 3, key & 7
            if fn == 0:
                return None
            if wt == 0:
                v, i = read_varint(b, i)
            elif wt == 2:
                ln, i = read_varint(b, i)
                if i + ln > len(b):
                    return None
                v = b[i:i + ln]; i += ln
            elif wt == 5:
                v = struct.unpack_from("<I", b, i)[0]; i += 4
            elif wt == 1:
                v = struct.unpack_from("<Q", b, i)[0]; i += 8
            else:
                return None
            out.append((fn, wt, v, start, i))
    except IndexError:
        return None
    return out

def dump(b, depth, maxd, strings):
    msg = parse(b)
    for fn, wt, v, s, e in msg:
        pad = "  " * depth
        if wt == 2:
            sub = parse(v) if depth < maxd and v else None
            if sub and all(f[0] < 64 for f in sub):
                print(f"{pad}{fn}: {{")
                dump(v, depth + 1, maxd, strings)
                print(f"{pad}}}")
            else:
                try:
                    txt = v.decode("utf-8")
                    print(f"{pad}{fn}: \"{txt}\"")
                except UnicodeDecodeError:
                    print(f"{pad}{fn}: bytes {v.hex()}")
        else:
            hint = f"  (str[{v}]={strings[v]!r})" if wt == 0 and strings and 0 <= v < len(strings) and fn in (1,) else ""
            print(f"{pad}{fn}: {v}{hint}")

if __name__ == "__main__":
    pak, name = sys.argv[1], sys.argv[2]
    maxd = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    d = zipfile.ZipFile(pak).read(name)
    magic, v1, v2, h, size = struct.unpack_from("<4sHHII", d)
    print(f"header {magic} v{v1}.{v2} hash={h:#010x} size={size} (file {len(d)})")
    body = d[16:]
    top = parse(body)
    strings = [v.decode("utf-8", "replace") for fn, wt, v, s, e in top if fn == 6]
    print("string table:")
    for i, s in enumerate(strings):
        print(f"  [{i}] {s!r}")
    print("top-level fields:", [(fn, len(v) if wt == 2 else v) for fn, wt, v, s, e in top if fn != 6])
    print("\ntree (strings field 6 omitted):")
    for fn, wt, v, s, e in top:
        if fn == 6:
            continue
        if wt == 2:
            print(f"{fn}: {{")
            dump(v, 1, maxd, strings)
            print("}")
        else:
            print(f"{fn}: {v}")
