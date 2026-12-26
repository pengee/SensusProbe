"""Dump + shape-diff the CDDB descriptor of two VBFs (diagnostic: why would the
IHU accept QD but reject QF with 'data could not be read')."""
import re
import struct
import sys


def inner_descriptor(path):
    raw = open(path, "rb").read()
    e = raw.index(b"}") + 1
    start, length = struct.unpack(">II", raw[e:e + 8])
    return raw[e + 8:e + 8 + length].decode("ascii", "replace"), raw


def flatten(t):
    return re.sub(r"[\r\n\" ]+", "", t)


def shape(t):
    t = flatten(t)
    for key in ("Z", "a", "l", "C", "L"):
        t = re.sub(rf"({key}=)[0-9A-Fa-f]{{8}}", rf"\1*", t)
    t = re.sub(r"(V=)[^,]+", r"V=*", t)
    return t


def main(a, b):
    da, rawa = inner_descriptor(a)
    db, rawb = inner_descriptor(b)
    print(f"shape identical ignoring version/offsets/lengths/crcs: {shape(da) == shape(db)}")
    for nm, t, raw in (("A", da, rawa), ("B", db, rawb)):
        f = flatten(t)
        hdr = re.search(r"M=\d+,Z=[0-9A-Fa-f]{8},W=[^,]+,V=[^,]+", f)
        print(f"{nm}: {hdr.group(0) if hdr else '??'}")
        rows = re.findall(r'"([^"]*)"', t)
        print(f"{nm}: descriptor rows (1 banner + {len(rows) - 1} data), "
              f"total_vbf={len(raw)}, row_widths={sorted(set(len(r) for r in rows[1:]))}")
        for name, off, ln in re.findall(r"F=([A-Za-z0-9_.]+),a=([0-9A-Fa-f]{8}),l=([0-9A-Fa-f]{8})", f):
            off, ln = int(off, 16), int(ln, 16)
            seg = raw[off:off + ln]
            print(f"    {name:20s} a={off:6d} l={ln:6d} reads={len(seg) == ln}")
        # the S= metadata row for each file (its L= must match the F= l=)
        for ln_hex, crc_hex in re.findall(r"B=\w+,L=([0-9A-Fa-f]{8}),A=\w+,C=([0-9A-Fa-f]{8})", f):
            pass
    if shape(da) != shape(db):
        sa, sb = shape(da), shape(db)
        for i in range(min(len(sa), len(sb))):
            if sa[i] != sb[i]:
                print(f"first shape divergence at {i}:")
                print("  A:", sa[max(0, i - 60):i + 60])
                print("  B:", sb[max(0, i - 60):i + 60])
                break


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
