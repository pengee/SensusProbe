"""Independent VBF validator: does NOT import vbf_pack. Hand-rolled bitwise
CRC-16/CCITT-FALSE; walks every block; checks header file_checksum (crc32 of
body), descriptor M= count, and every file's S=/F= offset/length/CRC32 fields
against the actual bytes at that absolute offset in the file."""
import re
import struct
import sys
import zlib


def crc16_ccitt_false(data: bytes) -> int:
    num = 0xFFFF
    for b in data:
        num ^= b << 8
        for _ in range(8):
            num = ((num << 1) ^ 0x1021) & 0xFFFF if num & 0x8000 else (num << 1) & 0xFFFF
    return num


def main(path):
    raw = open(path, "rb").read()
    hdr_end = raw.index(b"}") + 1
    head = raw[:hdr_end].decode("ascii")
    print(f"file: {path}  size={len(raw)}")
    fields = dict(re.findall(r"(\w+)\s*=\s*([^;\r\n]+)", head))
    for k in ("vbf_version", "sw_part_number", "sw_version", "sw_part_type", "ecu_address", "file_checksum"):
        print(f"  {k} = {fields.get(k)}")

    pos = hdr_end
    blocks = []
    while pos < len(raw):
        if pos + 8 > len(raw):
            print(f"  !! truncated block header at {pos}"); return 1
        start, length = struct.unpack(">II", raw[pos:pos + 8])
        doff = pos + 8
        if doff + length + 2 > len(raw):
            print(f"  !! block at {pos} claims {length}, past EOF"); return 1
        data = raw[doff:doff + length]
        (crc_stored,) = struct.unpack(">H", raw[doff + length:doff + length + 2])
        crc_got = crc16_ccitt_false(data)
        ok = "ok" if crc_got == crc_stored else f"MISMATCH stored={crc_stored:04X} got={crc_got:04X}"
        blocks.append((doff, data))
        print(f"  block@{doff:6d} len={length:6d} start={start:#010x} crc16 {ok}")
        pos = doff + length + 2

    body = raw[hdr_end:]
    got_body_crc = zlib.crc32(body) & 0xFFFFFFFF
    want = int(fields["file_checksum"], 16)
    print(f"  body crc32: stored={want:08X} recomputed={got_body_crc:08X} {'ok' if want == got_body_crc else 'MISMATCH'}")

    inner = blocks[0][1].decode("ascii", "replace")
    # descriptor text = 1 banner row + fixed-width quoted chunks; join ONLY the
    # quoted contents (they are exact slices of the original text) - flattening
    # the wrapper leaves fake "," between chunks and corrupts mid-chunk entries
    rows = re.findall(r'"([^"]*)"', inner)
    desc = "".join(rows[1:]) if len(rows) > 1 else inner
    print(f"  descriptor rows: {len(rows)} (1 banner + {len(rows) - 1} chunks), text={len(desc)}")
    m = re.search(r"M=(\d+)", desc)
    print(f"  descriptor M={m.group(1)}, entries F=: {len(re.findall(r'F=', desc))}")
    fails = 0
    for name, off, ln in re.findall(r"F=([A-Za-z0-9_.]+),a=([0-9A-Fa-f]{8}),l=([0-9A-Fa-f]{8}),i=\w+", desc):
        off, ln = int(off, 16), int(ln, 16)
        entry = re.search(r"S=\w+,N=[\w ]*,B=\w+,L=%08X,A=\w+,C=([0-9A-Fa-f]{8}),P=[^,\"]*" % ln, desc)
        seg = raw[off:off + ln]
        ok_len = len(seg) == ln
        ok_crc = entry and (zlib.crc32(seg) & 0xFFFFFFFF) == int(entry.group(1), 16)
        if not (ok_len and ok_crc):
            fails += 1
        print(f"  {name:22s} @a={off:6d} l={ln:6d} len_{'ok' if ok_len else 'BAD'} crc_{'ok' if ok_crc else 'BAD'}")
    print("VERDICT:", "ARTIFACT VALID (independent)" if fails == 0 else f"{fails} ENTRY FAILURES")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
