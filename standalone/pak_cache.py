"""Generate a RoadCraft <pak>.cache index (the game does not regenerate it by itself).

Record per zip entry, in central-directory order:
  u32 6, u8 0x3F, u32 name_len, name, u64 data_offset, u64 uncomp_size, u64 comp_size, u16 method, u32 crc32

Usage:
  python -I pak_cache.py <pak> <out.cache>
  python -I pak_cache.py verify <pak> <existing.cache>   (generated must be byte-identical)
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pak_patch import _read_central, _zip64_fields


def build_cache(pak_path):
    raw = open(pak_path, "rb").read()
    entries = _read_central(raw)[0]
    out = bytearray()
    for e in entries:
        off, comp, uncomp = _zip64_fields(e)
        n_len, e_len = struct.unpack_from("<HH", raw, off + 26)
        data_off = off + 30 + n_len + e_len
        f = e["fixed"]
        method, crc = f[4], f[7]
        out += struct.pack("<IBI", 6, 0x3F, len(e["name"])) + e["name"]
        out += struct.pack("<QQQHI", data_off, uncomp, comp, method, crc)
    return bytes(out)


if __name__ == "__main__":
    if sys.argv[1] == "verify":
        gen = build_cache(sys.argv[2])
        orig = open(sys.argv[3], "rb").read()
        print("identical:", gen == orig, len(gen), len(orig))
        if gen != orig:
            i = next((i for i in range(min(len(gen), len(orig))) if gen[i] != orig[i]), min(len(gen), len(orig)))
            print("first diff at", i, gen[i - 16:i + 16].hex(" "), "|", orig[i - 16:i + 16].hex(" "))
    else:
        data = build_cache(sys.argv[1])
        open(sys.argv[2], "wb").write(data)
        print("written", sys.argv[2], len(data))
