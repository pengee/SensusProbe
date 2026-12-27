#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""backup_keys_extract.py - offline extractor for Volvo SPA Sensus `BackupData` keys.

Rebuilds every OEM BackupData key blob from a raw `DRF1:` NOR capture (`nor_drf1.bin`,
12,582,912 B = 192 x 64 KiB erase sectors) using ONLY structure that is discovered inside
the raw image.  It never reads the capture's `nor_bak_a*.bin` blobs unless you explicitly
ask for a cross-check with `--capture`.  Nothing from the blobs is ever printed.

DISCOVERED AT-REST MODEL  (all items PROVEN against capture QX; see
docs/analysis_backup_keys_format_20261226.md for the evidence)

  1. Erase-sector descriptor - last 32 bytes of each 64 KiB sector (at sector_end-0x20):
         +0x00 u8  sector index (mod 256)                                    PROVEN 170/170
         +0x01 u8  area id (0..65)                                           PROVEN 170/170
         +0x02 u8  number of sectors belonging to that area                  PROVEN 170/170
         +0x03 u8[5] = FF, +0x08 u8[12] = 00                                 PROVEN 170/170
         +0x14 u32 LE  reserved bytes R per sector = (area_slots + 1) * 0x80 PROVEN 64/64 areas
         +0x18 char[6] "Flash\\0"                                             PROVEN 170/170
         +0x1e u8  descriptor checksum = (-sum(+0x00..+0x1d)) & 0xFF         PROVEN 170/170
         +0x1f u8  0xC0 = 192, the device's erase-sector count               PROVEN 170/170
     Sectors with an all-FF tail are erased (QX: 170 used, 0xAA..0xBF erased).

  2. Area logical space - per sector the usable window is [0, 0x10000 - R); the windows of
     an area's sectors, in ascending sector order, concatenate to that area's logical
     space.  Usable blocks are numbered from 0 in that space, block size R.

  3. Key table - in the area's FIRST sector, signature "SPA+_BKUPTBL" at +0x20 (66/66 areas), entries at
     +0x80 + slot*0x80 (slot order == the library's per-area key index):
         entry +0x00 char name[32]  ASCII, NUL terminated / NUL padded       PROVEN 66/66
         entry +0x20 u8 blocklist   physical block numbers, 0x00 terminated  PROVEN 66/66
         entry +0x7F u8  checksum   = sum(blocklist) & 0xFF                  PROVEN 66/66
     A key occupies ceil(size / R) consecutive blocks (PROVEN 40/40 sized keys, contiguous 66/66), so
         logical offset = logical(blocklist[0])                              PROVEN 37/37 locatable keys
     and the payload is read through the area's sector windows - a key that crosses a sector boundary is
     stored in several physical runs (see the report's "spans").

  4. Payload framing - the key blob starts at its logical offset; the storage layer adds no
     record header.  Keys of the `UI_BACKUP_DATA` family carry their own envelope:
     char[16] magic, u32 +0x10 = 0x20, UTF-16LE path at +0x14, then payload.

  5. Erased keys read back as an all-0xFF or all-0x00 constant blob; the raw device and the
     library agree there (those keys verify byte-for-byte too).

COVERAGE NOTE: the image holds 66 named key entries, not the 40 the carrier captured - the on-carrier
walk is capped (BK_BLOB_MAX 40 / BK_MAX_AREAS 64 in src/nor.c) and stops at the 40th key, so 26 keys
(user profiles, WLAN, CarPlay / Android Auto pairing, navi route data) sit at rest unread.  This tool
discovers and exports all of them.

HONEST LIMITS
  * `DRF1:` is dumped BEFORE the library key-walk runs (src/nor.c), and the vendor library
    flushes live keys lazily, so the image can be older than the read for hot keys.  Those
    keys are reported STALE with the number of differing bytes - they cannot be rebuilt
    byte-exactly from that image by any tool.
  * Sizes are not stored in the entry; they come from the embedded manifest below.  A key
    found in the image but missing from the manifest is still exported (whole extent) and
    flagged UNVERIFIED.

Privacy: reads the image, writes key blobs into <outdir> only, and prints offsets / sizes /
CRCs / magic classes only - never payload bytes.  Captures are stick-private OEM material
that also contains PII: never commit them, never copy blobs into the repository.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import sys
import zlib

SEC = 0x10000                  # NOR erase sector
DESC_OFF = SEC - 0x20          # descriptor offset inside the sector
DESC_TAG = b"Flash\x00"
TABLE_SIG = b"SPA+_BKUPTBL"
ENTRY_STRIDE = 0x80
ENTRY_FIRST = 0x80
NAME_LEN = 0x20
IMG_SIZE = 12_582_912

# ---------------------------------------------------------------- embedded manifest
# (area, slot, name, size, expected_crc32) - metadata mirrored from
# capture/sensusprobe-20261227-003726-QX/inventory.json (sections.nor:
# ce_nor_k<area*100000+slot>_{name,size,crc}).  Sizes are identical in the QV/QW/QX
# sessions; CRCs are QX's.  Key names are library metadata, not blob content.
MANIFEST = [
    (0, 0, "VCPUEventLog_000", 200704, 0x4ead13bb),
    (2, 0, "UI_Diag_000", 1024, 0x239e7c96),
    (4, 0, "TEL_MSG_SET", 399360, 0x05ca08c1),
    (5, 0, "UI_COM_SECURE_USERDATA", 81920, 0xd1af3615),
    (5, 1, "UI_COM_SECURE_SYSTEMDATA", 4096, 0xcaf3e8e4),
    (7, 0, "TEL_SCALL_DIAG_PARAM", 10240, 0x73d2da5a),
    (8, 0, "UI_HMI_UDATA", 96256, 0x6dd358bc),
    (9, 0, "UI_HMI", 16384, 0xd05a56a8),
    (10, 0, "UI_HMI_SECURE", 53248, 0xc2256066),
    (11, 0, "UI_HMI_LOCAL_CONFIG", 262144, 0x304a7a5f),
    (12, 0, "RadioSirius", 48128, 0xff5867fe),
    (13, 0, "UI_BT_SECURE", 32768, 0xce639259),
    (14, 0, "TEL_CALLLIST", 49152, 0xb0d5ca73),
    (15, 0, "TEL_SystemParam", 1024, 0x2296c7a0),
    (15, 1, "TEL_SCALL_PARAM", 1024, 0xf83cfcf2),
    (15, 2, "TEL_ECALL_PARAM", 1024, 0x44553ead),
    (16, 0, "UI_Radio", 126976, 0xd8189757),
    (17, 0, "RadioDB1", 61440, 0x9db3baa3),
    (18, 0, "RadioDB2", 100352, 0x4bfeade7),
    (20, 0, "ADB_SYS", 4096, 0xa8f26fcb),
    (21, 0, "UI_HMI_CPM", 4096, 0x909350cb),
    (22, 0, "UI_NAVI_SECURE", 22528, 0x45ea02ea),
    (22, 1, "RTG_DAT", 4096, 0xd45fdf12),
    (22, 2, "RTG_RERT", 4096, 0x6291fc46),
    (22, 3, "RTP_RCD", 4096, 0xdf6c1cd1),
    (22, 4, "RTP_RWI", 65536, 0x3748efab),
    (22, 5, "TDM_MEM", 294912, 0x03c0672e),
    (22, 6, "LOC_DAT", 16384, 0xa0293f3b),
    (22, 7, "PDM_DAT", 4096, 0xb9cd5fb5),
    (22, 8, "LOC_DAT2", 1024, 0xe553a4aa),
    (22, 9, "REM_AREA", 102400, 0xb99e5578),
    (22, 10, "LDM_DAT", 163840, 0x417359ac),
    (22, 11, "HWM_DAT", 1024, 0xb83afff4),
    (23, 0, "MAPUPDATE_DAT", 2048, 0xce6bf84c),
    (24, 0, "UI_TV", 37888, 0x571df73d),
    (25, 0, "TVDB1", 36864, 0x09481993),
    (26, 0, "TVDB2", 12288, 0xf1f68679),
    (27, 0, "UI_DTS_PARAM", 2048, 0xdbd2bff2),
    (28, 0, "RadioUDCtrl", 1024, 0x94334e21),
    (29, 0, "AVP_ResumeInfo", 13312, 0x1fb26611),
]

# PII gate: same token the on-carrier probe uses (src/logsieve.h ls_id_hit) - a
# case-insensitive "vin" in ASCII, UTF-16LE or UTF-16BE.  Only offsets are reported.
VIN_TOKS = (re.compile(rb"vin", re.I), re.compile(rb"v\x00i\x00n\x00", re.I),
            re.compile(rb"\x00v\x00i\x00n", re.I))


# ---------------------------------------------------------------- raw-image structure
def parse_image(img: bytes):
    """Sector descriptors -> per-area geometry.  Everything here is read from the image."""
    sectors, areas = {}, {}
    for s in range(len(img) // SEC):
        tail = img[s * SEC + DESC_OFF:s * SEC + SEC]
        if tail == b"\xff" * 0x20:
            continue
        if tail[0x18:0x1e] != DESC_TAG:
            continue
        r = int.from_bytes(tail[0x14:0x18], "little")
        if not r or r & 0x7F or r > 0x8000:
            continue
        sectors[s] = {"idx": tail[0], "area": tail[1], "nsect": tail[2], "r": r,
                      "left": tail[0x1E]}
        areas.setdefault(tail[1], []).append(s)
    for a, sl in areas.items():
        sl.sort()
    return sectors, areas


def find_table(img: bytes, area, sectors, areas):
    """Locate 'SPA+_BKUPTBL' inside an area's first sector.

    PROVEN: the signature is at sector_base+0x20 of every area's first sector (66/66 areas
    in QX) and the key entries follow at sector_base+0x80 + slot*0x80.  Returns the sector
    base, or None when the signature is missing.
    """
    s0 = areas[area][0]
    w = SEC - sectors[s0]["r"]
    if img[s0 * SEC + 0x20:s0 * SEC + 0x20 + len(TABLE_SIG)] == TABLE_SIG:
        return s0 * SEC
    if img[s0 * SEC:s0 * SEC + w].find(TABLE_SIG) >= 0:
        return s0 * SEC          # signature present but not at +0x20: entries still start +0x80
    return None


def read_entries(img: bytes, sector_base):
    """name -> {slot, blocks, entry, cks, cks_ok}; entries are 0x80 apart from +0x80."""
    out = {}
    if sector_base is None:
        return out
    base = sector_base + ENTRY_FIRST
    slot = 0
    while True:
        eo = base + slot * ENTRY_STRIDE
        raw = img[eo:eo + ENTRY_STRIDE]
        if len(raw) < ENTRY_STRIDE:
            break
        z = raw[:NAME_LEN].find(b"\x00")
        if z <= 0 or not all(32 <= c < 127 for c in raw[:z]):
            break
        blocks = []
        for b in raw[NAME_LEN:0x7F]:
            if b == 0:
                break
            blocks.append(b)
        name = raw[:z].decode("ascii")
        out[name] = {"slot": slot, "entry": eo, "blocks": blocks,
                     "cks": raw[0x7F], "cks_ok": raw[0x7F] == (sum(blocks) & 0xFF)}
        slot += 1
    return out


def gather(img: bytes, sect_list, r: int, logical: int, n: int):
    """Read n bytes from an area's logical space; returns (bytes, [(phys_off, len), ...])."""
    buf, spans = bytearray(), []
    off = logical
    for s in sect_list:
        if n <= 0:
            break
        win = SEC - r
        if off >= win:
            off -= win
            continue
        take = min(win - off, n)
        p = s * SEC + off
        buf += img[p:p + take]
        spans.append((p, take))
        off = 0
        n -= take
    return bytes(buf), spans


# ---------------------------------------------------------------- payload inspection
def header_class(blob: bytes) -> str:
    """Structural class + safe magic tag.  Never returns payload-derived PII."""
    if not blob:
        return "empty"
    if blob == b"\xff" * len(blob):
        return "blank(FF)"
    if blob == b"\x00" * len(blob):
        return "blank(00)"
    if blob[:14] == b"UI_BACKUP_DATA":
        return "envelope(UI_BACKUP_DATA)"
    m = re.match(rb"[A-Za-z][A-Za-z0-9_.\-]{2,15}", blob)
    if m and not re.search(rb"\d{6}", m.group()) and blob[m.end():m.end() + 1] == b"\x00":
        return "tag(%s)" % m.group().decode("ascii")
    if len(blob) > 16 and blob[1] == 0 and blob[3] == 0 and blob[5] == 0:
        return "utf16-header"
    return "binary"


def entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    cnt = [0] * 256
    for b in blob:
        cnt[b] += 1
    n = len(blob)
    return -sum(v / n * math.log2(v / n) for v in cnt if v)


def pii_offsets(blob: bytes):
    """First offsets where the PII token appears (offsets only, content never shown)."""
    hits = []
    for pat in VIN_TOKS:
        m = pat.search(blob)
        if m:
            hits.append(m.start())
    return sorted(hits)


def first_diff(a: bytes, b: bytes) -> int:
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n


def count_diff(a: bytes, b: bytes) -> int:
    return sum(1 for x, y in zip(a, b) if x != y) + abs(len(a) - len(b))


# ---------------------------------------------------------------- extraction
def manifest_from_inventory(path):
    """Build [(area, slot, name, size, crc)] from a capture's inventory.json (sections.nor)."""
    inv = json.load(open(path, encoding="utf-8", errors="replace"))["sections"]["nor"]
    out = []
    for k, v in inv.items():
        if k.startswith("ce_nor_k") and k.endswith("_name"):
            num = int(k[len("ce_nor_k"):-len("_name")])
            out.append((num // 100000, num % 100000, v,
                        inv["ce_nor_k%d_size" % num], int(inv["ce_nor_k%d_crc" % num], 16)))
    return out


def extract(img: bytes, only=None, manifest=None):
    sectors, areas = parse_image(img)
    rows = []
    man = {(a, s): (n, z, c) for a, s, n, z, c in (manifest or MANIFEST)}

    seen = set()
    for area in sorted(areas):
        sl = areas[area]
        r = sectors[sl[0]]["r"]
        table = find_table(img, area, sectors, areas)
        entries = read_entries(img, table)
        for name, e in sorted(entries.items(), key=lambda kv: kv[1]["slot"]):
            m = man.get((area, e["slot"]))
            size = m[1] if m else (len(e["blocks"]) * r)
            crc_want = m[2] if m else None
            seen.add((area, e["slot"]))
            logical = e["blocks"][0] * r if e["blocks"] else None
            blob, spans = (b"", []) if logical is None else gather(img, sl, r, logical, size)
            crc = zlib.crc32(blob) & 0xFFFFFFFF
            if logical is None or not e["blocks"]:
                status = "NO_BLOCKS"
            elif crc_want is None:
                status = "UNVERIFIED"
            elif crc == crc_want:
                status = "EXACT"
            else:
                status = "STALE"
            need = (size + r - 1) // r
            rows.append({
                "name": name, "area": area, "slot": e["slot"], "size": size,
                "block_size": r, "blocks": len(e["blocks"]), "blocks_needed": need,
                "blocks_ok": len(e["blocks"]) == need, "contiguous":
                    e["blocks"] == list(range(e["blocks"][0], e["blocks"][0] + len(e["blocks"]))),
                "entry": e["entry"], "cks_ok": e["cks_ok"], "logical_off": logical,
                "phys_off": spans[0][0] if spans else None,
                "n_spans": len(spans), "spans": [(hex(p), n2) for p, n2 in spans],
                "crc": "0x%08x" % crc, "crc_expected": ("0x%08x" % crc_want) if crc_want else None,
                "size_source": "manifest" if m else "extent-upper-bound",
                "status": status, "header": header_class(blob),
                "entropy": round(entropy(blob), 2),
                "pii_token_offsets": [hex(o) for o in pii_offsets(blob)],
                "_blob": blob,
            })
    for (area, slot), (name, size, crc_want) in sorted(man.items()):
        if (area, slot) not in seen:
            rows.append({"name": name, "area": area, "slot": slot, "size": size,
                         "status": "NO_TABLE_ENTRY", "crc_expected": "0x%08x" % crc_want,
                         "size_source": "manifest", "crc": None, "_blob": None})
    rows.sort(key=lambda x: (x["area"], x["slot"]))
    if only:
        rows = [r for r in rows if r["name"] in only]
    return rows, sectors, areas


def crosscheck_capture(rows, cdir):
    """Optional: compare against a capture's recorded CRCs and its own blob files.

    Blob-file matching is by exact name first, then by (area, size, crc) - QV's blob names
    were garbled by the old bk_san naming bug, so names alone are not a reliable join.
    """
    inv_p = os.path.join(cdir, "inventory.json")
    inv = json.load(open(inv_p, encoding="utf-8", errors="replace"))["sections"]["nor"]
    listing = [f for f in sorted(os.listdir(cdir)) if f.startswith("nor_bak_")]
    for row in rows:
        num = row["area"] * 100000 + row["slot"]
        rec_crc = inv.get("ce_nor_k%d_crc" % num)
        row["inv_crc"] = rec_crc
        blob = row.get("_blob")
        if rec_crc and blob is not None:
            row["inv_crc_ok"] = (int(rec_crc, 16) == (zlib.crc32(blob) & 0xFFFFFFFF))
        exact = os.path.join(cdir, "nor_bak_a%02d_%s.bin" % (row["area"], row["name"]))
        cand, how = (exact, "name") if os.path.exists(exact) else (None, None)
        if cand is None and blob is not None:
            crc = zlib.crc32(blob) & 0xFFFFFFFF
            for f in listing:
                # QV wrote the area number unpadded (bk_san-era bug): accept a5_ and a05_
                m = re.match(r"nor_bak_a0*(\d+)_", f)
                if not m or int(m.group(1)) != row["area"]:
                    continue
                p = os.path.join(cdir, f)
                if os.path.getsize(p) != row["size"]:
                    continue
                if (zlib.crc32(open(p, "rb").read()) & 0xFFFFFFFF) == crc:
                    cand, how = p, "area+size+crc"
                    break
        if cand and blob is not None:
            ref = open(cand, "rb").read()
            row["blob_file"] = os.path.basename(cand)
            row["blob_matched_by"] = how
            row["blob_crc"] = "0x%08x" % (zlib.crc32(ref) & 0xFFFFFFFF)
            row["byte_identical"] = (ref == blob)
            if not row["byte_identical"]:
                row["diff_bytes"] = count_diff(ref, blob)
                row["first_divergence"] = hex(first_diff(ref, blob))


# ---------------------------------------------------------------- cli
EPILOG = """
notes
  Discovery is 100% content-driven: areas/geometry come from the 32-byte erase-sector
  descriptors and key locations from the in-image 'SPA+_BKUPTBL' key entries.  The embedded
  manifest only supplies expected sizes and CRCs for self-verification.

  The tool is TABLE-DRIVEN: areas, geometry, key names, block lists and the checksum all come from the
  image itself (erase-sector descriptors + 'SPA+_BKUPTBL' rows), so no content search is needed to locate
  a key.  Track A's decoder (tools/nor_table_decode.py) landed independently and agrees on the geometry
  and on 37-38/40; this tool deliberately does NOT import it, so the empirical key map stays separate
  evidence.  Sizes are not stored on the media, so they come from the manifest / --manifest-from.

  STALE means the image is older than the library read for that key (lazy flash flush +
  dump-before-keywalk ordering); the differing-byte count is reported instead of pretending
  a byte-exact match.
"""


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Rebuild Volvo SPA Sensus BackupData keys from a raw DRF1: NOR image.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", help="path to nor_drf1.bin (raw DRF1: dump)")
    ap.add_argument("outdir", help="directory for extracted <area>_<slot>_<name>.bin")
    ap.add_argument("--list", dest="keylist", metavar="FILE",
                    help="only these key names (one per line)")
    ap.add_argument("--capture", metavar="DIR",
                    help="cross-check against a capture dir (inventory CRCs + its blob files)")
    ap.add_argument("--manifest-from", metavar="INVENTORY_JSON", dest="manifest_from",
                    help="take expected sizes/CRCs from that capture's inventory.json instead of "
                         "the embedded (QX) manifest - use to verify another capture session")
    ap.add_argument("--report", metavar="FILE", help="write a JSON report (default: <outdir>/extract_report.json)")
    ap.add_argument("--no-write", action="store_true", help="map/verify only, do not write blobs")
    ap.add_argument("--sectormap", action="store_true", help="also print the per-sector area map")
    ap.add_argument("--mutate-at", dest="mutate_at", metavar="HEXOFF",
                    help="negative control: flip one bit at this image offset before extraction; "
                         "the affected key must stop verifying (proves the crc gate is real)")
    ap.add_argument("--quiet", action="store_true", help="summary lines only")
    args = ap.parse_args(argv)

    img = open(args.image, "rb").read()
    if len(img) != IMG_SIZE:
        print("warning: image is %d bytes, expected %d" % (len(img), IMG_SIZE), file=sys.stderr)
    if args.mutate_at is not None:
        b = bytearray(img)
        mo = int(args.mutate_at, 16)
        b[mo] ^= 0x01
        img = bytes(b)
        print("MUTATION CONTROL: bit flipped at image offset 0x%x" % mo, file=sys.stderr)

    manifest = MANIFEST
    if args.manifest_from:
        manifest = manifest_from_inventory(args.manifest_from)

    cap_abs = os.path.abspath(args.capture) if args.capture else None
    out_abs = os.path.abspath(args.outdir)
    if not args.no_write and cap_abs and out_abs.startswith(cap_abs + os.sep):
        print("refusing to write extracted blobs inside the capture dir (stick-private material "
              "must not be duplicated there)", file=sys.stderr)
        return 2

    only = None
    if args.keylist:
        only = {ln.strip() for ln in open(args.keylist, encoding="utf-8") if ln.strip()}
    rows, sectors, areas = extract(img, only=only, manifest=manifest)
    if args.capture:
        crosscheck_capture(rows, args.capture)

    if not args.no_write:
        os.makedirs(args.outdir, exist_ok=True)
    for row in rows:
        blob = row.pop("_blob", None)
        if blob is not None and not args.no_write:
            with open(os.path.join(args.outdir, "%02d_%d_%s.bin" % (row["area"], row["slot"], row["name"])), "wb") as f:
                f.write(blob)

    if not args.quiet:
        print("%-4s %-24s %-8s %-6s %-9s %-9s %-9s %-22s %s" % (
            "area", "key", "size", "blk", "R", "log_off", "phys_off", "crc/exp", "status"))
        for r in rows:
            print("%-4d %-24s %-8d %-6s 0x%-7x %-9s %-9s %-22s %s" % (
                r["area"], r["name"][:24], r["size"],
                "%d/%d" % (r.get("blocks", 0), r.get("blocks_needed", 0)), r.get("block_size"),
                ("0x%x" % r["logical_off"]) if r.get("logical_off") is not None else "-",
                ("0x%x" % r["phys_off"]) if r.get("phys_off") is not None else "-",
                "%s/%s" % (r.get("crc", "-"), r.get("crc_expected", "-")), r["status"]))
    n = len(rows)
    ref = [r for r in rows if r.get("crc_expected")]
    nex = sum(1 for r in ref if r["status"] == "EXACT")
    stale = [r for r in rows if r["status"] == "STALE"]
    print("\nnamed key entries in scope      : %d" % n)
    sized = [r for r in rows if r.get("size_source") == "manifest"]
    print("  table-entry checksum valid      : %d/%d  (entry+0x7F == sum(blocklist) & 0xFF)" % (
        sum(1 for r in rows if r.get("cks_ok")), n))
    print("  blocklist length == ceil(size/R): %d/%d (sized keys only)" % (
        sum(1 for r in sized if r.get("blocks_ok")), len(sized)))
    print("  extent contiguous               : %d/%d" % (
        sum(1 for r in rows if r.get("contiguous")), n))
    print("  matched to the manifest         : %d" % len(ref))
    print("    EXACT (crc32 == recorded crc) : %d/%d" % (nex, len(ref)))
    print("    STALE (image older than read) : %d%s" % (
        len(stale), ("  -> " + ", ".join(
            "%s%s" % (r["name"], " %d B" % r["diff_bytes"] if r.get("diff_bytes") is not None else "")
            for r in stale)) if stale else ""))
    print("  key entries with no manifest ref: %d (UNVERIFIED - no recorded crc%s)" % (
        n - len(ref), ", written to outdir" if not args.no_write else ", not written (--no-write)"))
    if args.capture:
        nblob = sum(1 for r in rows if r.get("blob_file"))
        print("inventory crc cross-check OK    : %d" % sum(1 for r in rows if r.get("inv_crc_ok")))
        print("byte-identical to capture blobs : %d/%d" % (
            sum(1 for r in rows if r.get("byte_identical")), nblob))
        for r in stale:
            print("  STALE %-22s %s" % (
                r["name"],
                ("%d byte(s) differ, first @%s" % (r["diff_bytes"], r["first_divergence"]))
                if r.get("diff_bytes") is not None else
                ("image crc differs (%s vs %s); no matching blob file in this capture"
                 % (r.get("crc"), r.get("crc_expected")))))
    if args.sectormap:
        print("\nsector  area  nsect  R      used_bytes  blocks/sect")
        for s in sorted(sectors):
            m = sectors[s]
            print("0x%04x  %-5d %-6d 0x%-6x %-11d %d" % (
                s, m["area"], m["nsect"], m["r"], SEC - m["r"], (SEC - m["r"]) // m["r"]))

    rep = args.report or (os.path.join(args.outdir, "extract_report.json") if not args.no_write else None)
    if rep:
        with open(rep, "w", encoding="utf-8") as f:
            json.dump({"image": os.path.basename(args.image), "image_crc": "0x%08x" % (zlib.crc32(img) & 0xFFFFFFFF),
                       "areas": len(areas), "sectors_live": len(sectors), "rows": rows}, f, indent=1)
        if not args.quiet:
            print("report: %s" % rep)
    return 0 if ref and nex == len(ref) else 1


if __name__ == "__main__":
    sys.exit(main())
