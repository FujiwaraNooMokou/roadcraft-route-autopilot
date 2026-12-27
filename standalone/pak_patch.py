"""Rewrite a RoadCraft .pak (plain ZIP, stored entries, ZIP64 offset extras) replacing some entries,
while keeping every other byte of the layout exactly as the original writer produced it.

Library use:  rebuild(src_path, dst_path, {"entry/name": new_bytes, ...})
CLI self-test: python -I pak_patch.py selftest <pak>   (rebuild without changes must be byte-identical)
"""
import struct, sys, zlib

SIG_LOCAL, SIG_CENTRAL, SIG_EOCD = 0x04034B50, 0x02014B50, 0x06054B50
SIG_EOCD64, SIG_EOCD64_LOC = 0x06064B50, 0x07064B50


def _parse_extra(extra):
    out, i = [], 0
    while i + 4 <= len(extra):
        hid, ln = struct.unpack_from("<HH", extra, i)
        out.append((hid, extra[i + 4:i + 4 + ln]))
        i += 4 + ln
    return out


def _build_extra(fields):
    return b"".join(struct.pack("<HH", hid, len(d)) + d for hid, d in fields)


def _read_central(raw):
    eocd = raw.rfind(struct.pack("<I", SIG_EOCD))
    (_, disk, cd_disk, n_disk, n_total, cd_size, cd_off, cmt_len) = struct.unpack_from("<IHHHHIIH", raw, eocd)
    loc = eocd - 20
    eocd64 = None
    if loc >= 0 and struct.unpack_from("<I", raw, loc)[0] == SIG_EOCD64_LOC:
        eocd64 = struct.unpack_from("<Q", raw, loc + 8)[0]
        n_total = struct.unpack_from("<Q", raw, eocd64 + 32)[0]
        cd_size, cd_off = struct.unpack_from("<QQ", raw, eocd64 + 40)
    entries, p = [], cd_off
    for _ in range(n_total):
        assert struct.unpack_from("<I", raw, p)[0] == SIG_CENTRAL, f"bad central record at {p}"
        fixed = list(struct.unpack_from("<IHHHHHHIIIHHHHHII", raw, p))
        n_len, e_len, c_len = fixed[10], fixed[11], fixed[12]
        name = raw[p + 46:p + 46 + n_len]
        extra = raw[p + 46 + n_len:p + 46 + n_len + e_len]
        comment = raw[p + 46 + n_len + e_len:p + 46 + n_len + e_len + c_len]
        entries.append(dict(fixed=fixed, name=name, extra=extra, comment=comment))
        p += 46 + n_len + e_len + c_len
    return entries, cd_off, cd_size, eocd, eocd64


def _zip64_fields(e):
    """Return (local_offset, comp_size, uncomp_size) honouring ZIP64 extra semantics."""
    f = e["fixed"]
    comp, uncomp, off = f[8], f[9], f[16]
    for hid, d in _parse_extra(e["extra"]):
        if hid == 1:
            vals, i = [], 0
            while i + 8 <= len(d):
                vals.append(struct.unpack_from("<Q", d, i)[0]); i += 8
            if uncomp == 0xFFFFFFFF: uncomp = vals.pop(0)
            if comp == 0xFFFFFFFF: comp = vals.pop(0)
            if off == 0xFFFFFFFF or vals: off = vals.pop(0) if vals else off
    return off, comp, uncomp


def _set_zip64_offset(e, new_off):
    """Update the local-header offset wherever the original stored it (32-bit field or ZIP64 extra)."""
    f = e["fixed"]
    fields = _parse_extra(e["extra"])
    for k, (hid, d) in enumerate(fields):
        if hid == 1:
            n = len(d) // 8
            vals = [struct.unpack_from("<Q", d, 8 * i)[0] for i in range(n)]
            idx = (f[9] == 0xFFFFFFFF) + (f[8] == 0xFFFFFFFF)
            if idx < len(vals):
                vals[idx] = new_off
                fields[k] = (hid, b"".join(struct.pack("<Q", v) for v in vals))
                e["extra"] = _build_extra(fields)
                if f[16] != 0xFFFFFFFF:
                    f[16] = new_off if new_off < 0xFFFFFFFF else 0xFFFFFFFF
                return
    f[16] = new_off


def rebuild(src, dst, replacements, additions=None):
    """additions: {"new/entry/name": bytes} — new stored entries, inserted in sorted name order
    (the game's paks are sorted), modelled on the first existing entry."""
    raw = open(src, "rb").read()
    entries, cd_off, cd_size, eocd, eocd64 = _read_central(raw)
    pending = dict(replacements)
    if additions:
        existing = {e["name"].decode("utf-8") for e in entries}
        tmpl = next(e for e in entries if e["fixed"][4] == 0)  # a stored (uncompressed) entry
        toff, _, _ = _zip64_fields(tmpl)
        tlh = list(struct.unpack_from("<IHHHHHIIIHH", raw, toff))
        for name in additions:
            assert name not in existing, f"{name} already in pak"
            assert eocd64 is not None
            nb = name.encode("utf-8")
            f = list(tmpl["fixed"])
            f[10] = len(nb)
            lh = list(tlh)
            lh[9], lh[10] = len(nb), 0
            entries.append(dict(fixed=f, name=nb, extra=_build_extra([(1, struct.pack("<Q", 0))]),
                                comment=b"", new_local=lh, new_data=b""))
            pending[name] = additions[name]
        entries.sort(key=lambda e: e["name"].decode("utf-8"))
    out = bytearray()
    for e in entries:
        if "new_local" in e:
            lh, name, lextra, data = e["new_local"], e["name"], b"", e["new_data"]
        else:
            off, comp, uncomp = _zip64_fields(e)
            assert struct.unpack_from("<I", raw, off)[0] == SIG_LOCAL
            lh = list(struct.unpack_from("<IHHHHHIIIHH", raw, off))
            ln, le = lh[9], lh[10]
            name = raw[off + 30:off + 30 + ln]
            lextra = raw[off + 30 + ln:off + 30 + ln + le]
            data = raw[off + 30 + ln + le:off + 30 + ln + le + comp]
        key = name.decode("utf-8")
        if key in pending:
            raw_data = pending.pop(key)
            crc = zlib.crc32(raw_data) & 0xFFFFFFFF
            if lh[3] == 0:
                data = raw_data
            elif lh[3] == 8:
                co = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
                data = co.compress(raw_data) + co.flush()
            else:
                raise ValueError(f"{key}: unsupported compression method {lh[3]}")
            lh[6], lh[7], lh[8] = crc, len(data), len(raw_data)
            f = e["fixed"]
            f[7], f[8], f[9] = crc, len(data), len(raw_data)
        _set_zip64_offset(e, len(out))
        out += struct.pack("<IHHHHHIIIHH", *lh) + name + lextra + data
    if pending:
        raise KeyError(f"entries not found: {sorted(pending)}")
    new_cd_off = len(out)
    for e in entries:
        f = e["fixed"]
        f[11] = len(e["extra"])
        out += struct.pack("<IHHHHHHIIIHHHHHII", *f) + e["name"] + e["extra"] + e["comment"]
    new_cd_size = len(out) - new_cd_off
    if eocd64 is not None:
        rec = bytearray(raw[eocd64:eocd - 20])
        struct.pack_into("<QQ", rec, 24, len(entries), len(entries))
        struct.pack_into("<QQ", rec, 40, new_cd_size, new_cd_off)
        new_eocd64 = len(out)
        out += rec
        loc = bytearray(raw[eocd - 20:eocd])
        struct.pack_into("<Q", loc, 8, new_eocd64)
        out += loc
    tail = bytearray(raw[eocd:])
    old_size, old_off = struct.unpack_from("<II", tail, 12)
    struct.pack_into("<I", tail, 12, new_cd_size if old_size != 0xFFFFFFFF else old_size)
    struct.pack_into("<I", tail, 16, new_cd_off if old_off != 0xFFFFFFFF else old_off)
    out += tail
    open(dst, "wb").write(out)
    return len(out)


if __name__ == "__main__":
    if sys.argv[1] == "selftest":
        import os, tempfile
        src = sys.argv[2]
        tmp = os.path.join(tempfile.gettempdir(), "pak_selftest.pak")
        rebuild(src, tmp, {})
        a, b = open(src, "rb").read(), open(tmp, "rb").read()
        print("identical:", a == b, len(a), len(b))
        if a != b:
            i = next(i for i in range(min(len(a), len(b))) if a[i] != b[i])
            print("first diff at", i)
        os.remove(tmp)
