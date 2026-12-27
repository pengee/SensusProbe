#!/usr/bin/env python3
"""Offline decoder for the Sensus NOR "BackupData" store (BKUP03 / SPA+_BKUPTBL).

Reads a raw DRF1 NOR image (``nor_drf1.bin``) as produced by SensusProbe and
decodes, without touching the car:

  * the per-64 KiB-sector tail descriptor (area id / geometry / identity tag)
  * the ``BKUP03`` area header at the base of every backup area
  * the ``SPA+_BKUPTBL`` key table: name -> list of data blocks -> at-rest offset
  * the area -> key -> {offset, size, blocks} map, i.e. the authoritative map for
    pulling any backup key straight out of the dump

With ``--verify <inventory.json>`` the decoder additionally extracts every key
that the on-car reader dumped and compares name / size / ``zlib.crc32`` against
the ``ce_nor_k<KEYNUM>_*`` fields recorded in the capture inventory.

Nothing is written: the decoder only reports offsets, sizes and CRCs.

    python nor_table_decode.py nor_drf1.bin
    python nor_table_decode.py nor_drf1.bin --verify inventory.json
    python nor_table_decode.py nor_drf1.bin --area 22
    python nor_table_decode.py nor_drf1.bin --json

Every rule below is also asserted while parsing, so a capture that breaks one of them shows up under
"structure checks" instead of being decoded quietly.

Format details and the evidence behind every rule are documented in
``docs/analysis_nor_bkuptbl_20261226.md``.
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import re
import struct
import sys
import zlib

SECTOR = 0x10000                      # NOR is managed in 64 KiB sectors
DESC_SIZE = 32                        # descriptor at the end of every sector
ENTRY_STRIDE = 0x80                   # key table entry size
NAME_FIELD = 0x20                     # entry name field size
MAX_BLOCKS = 0x7F - 0x20              # 95 block numbers fit in one entry
BLOCK_LIST_OFF = 0x20
CHECKSUM_OFF = 0x7F
KEYNUM_BASE = 100000                  # KEYNUM = area * 100000 + slot
HEADER_MAGIC = b"BKUP03"
TABLE_MAGIC = b"SPA+_BKUPTBL"
IDENT_TAG = b"Flash\x00"
ERASED = 0xFFFFFFFF


# --------------------------------------------------------------------------- #
# parsing
# --------------------------------------------------------------------------- #
class Descriptor:
    """32-byte record at the very end of each 64 KiB sector (PROVEN)."""

    __slots__ = ("sector", "sector_index", "area", "nsec", "bs", "counter", "raw")

    def __init__(self, raw, sector):
        self.raw = raw
        self.sector = sector
        self.sector_index = raw[0]
        self.area = raw[1]
        self.nsec = raw[2]
        self.bs = struct.unpack_from("<I", raw, 0x14)[0]
        self.counter = raw[0x1E]

    @property
    def erased(self):
        return self.raw == b"\xff" * DESC_SIZE

    def problems(self):
        raw = self.raw
        out = []
        if raw[3:8] != b"\xff" * 5:
            out.append("bytes 0x03..0x07 are not erased")
        if raw[8:0x14] != b"\x00" * 12:
            out.append("bytes 0x08..0x13 are not zero")
        if raw[0x18:0x1E] != IDENT_TAG:
            out.append("identity tag at 0x18 is not %r" % IDENT_TAG)
        if raw[0x1F] != 0xC0:
            out.append("byte 0x1F is 0x%02X, expected 0xC0" % raw[0x1F])
        if (-sum(raw[:30])) & 0xFF != raw[30]:
            out.append("byte 0x1E = 0x%02X, checksum of 0x00..0x1D says 0x%02X"
                       % (raw[30], (-sum(raw[:30])) & 0xFF))
        if self.sector_index != self.sector:
            out.append("sector index %d != physical sector %d" % (self.sector_index, self.sector))
        return out


def _looks_like_entry(raw):
    """A slot counts as a row only if name, block list and checksum all agree."""
    name = raw[:NAME_FIELD]
    if not name or not re.match(rb"^[\x20-\x7e]", name[:1]):
        return False
    field = name.split(b"\x00")[0]
    if not field or not re.fullmatch(rb"[\x20-\x7e]{1,%d}" % NAME_FIELD, field):
        return False
    body = list(raw[BLOCK_LIST_OFF:CHECKSUM_OFF])
    stop = body.index(0) if 0 in body else len(body)
    if stop == 0:
        return False
    if any(b == 0 or b == 0xFF for b in body[:stop]):
        return False
    return sum(body[:stop]) & 0xFF == raw[CHECKSUM_OFF]


class Entry:
    """One ``SPA+_BKUPTBL`` row: name + ordered list of 1-based block numbers."""

    __slots__ = ("slot", "name", "blocks", "checksum", "raw")

    def __init__(self, raw, slot):
        self.raw = raw
        self.slot = slot
        self.name = raw[:NAME_FIELD].split(b"\x00")[0].decode("ascii", "replace")
        body = list(raw[BLOCK_LIST_OFF:CHECKSUM_OFF])
        stop = body.index(0) if 0 in body else len(body)
        self.blocks = body[:stop]
        self.checksum = raw[CHECKSUM_OFF]

    @property
    def checksum_ok(self):
        return sum(self.blocks) & 0xFF == self.checksum

    @property
    def contiguous(self):
        return all(b == i + 1 for i, b in enumerate(self.blocks))

    @property
    def layout(self):
        b = self.blocks
        if self.contiguous:
            return "from block 1"
        if b == list(range(b[0], b[0] + len(b))):
            return "run at block %d" % b[0]
        return "non-contiguous"

    def problem(self, area):
        if not re.fullmatch(rb"[\x20-\x7e]{1,%d}" % NAME_FIELD, self.raw[:NAME_FIELD].split(b"\x00")[0] or b""):
            return "area %d slot %d: name field is not printable ascii" % (area, self.slot)
        if not self.blocks:
            return "area %d slot %d (%s): empty block list" % (area, self.slot, self.name)
        if not self.checksum_ok:
            return ("area %d slot %d (%s): byte 0x7F = 0x%02X, sum(blocks)&0xFF = 0x%02X"
                    % (area, self.slot, self.name, self.checksum, sum(self.blocks) & 0xFF))
        return None


class Area:
    """A backup area: a run of whole 64 KiB sectors plus its header and table."""

    __slots__ = ("id", "base", "sectors", "nsec", "bs", "desc_bs", "nblk", "header",
                 "header_magic", "entries", "orphans")

    def __init__(self, area_id, sectors, image):
        self.id = area_id
        self.sectors = sorted(sectors)
        self.base = self.sectors[0] * SECTOR
        self.nsec = len(self.sectors)
        self.header = image[self.base:self.base + ENTRY_STRIDE]
        self.header_magic = self.header[:6] == HEADER_MAGIC
        bs, nblk = struct.unpack_from("<2I", self.header, 0x10)
        self.desc_bs = struct.unpack_from("<I", image, self.base + SECTOR - DESC_SIZE + 0x14)[0]
        self.bs = bs if bs != ERASED else self.desc_bs
        self.nblk = nblk if nblk != ERASED else self.nsec * SECTOR // self.bs
        self.entries = []
        self.orphans = []
        if self.header_magic:
            capacity = self.bs // ENTRY_STRIDE - 1
            slot = 0
            while slot < capacity:
                raw = image[self.base + ENTRY_STRIDE + slot * ENTRY_STRIDE:
                            self.base + ENTRY_STRIDE + (slot + 1) * ENTRY_STRIDE]
                if len(raw) < ENTRY_STRIDE or not _looks_like_entry(raw):
                    break
                self.entries.append(Entry(raw, slot))
                slot += 1
            # a blanked/corrupted name in the middle would silently truncate the table above:
            # keep looking, and remember anything that is clearly still a valid row
            for slot in range(slot, capacity):
                raw = image[self.base + ENTRY_STRIDE + slot * ENTRY_STRIDE:
                            self.base + ENTRY_STRIDE + (slot + 1) * ENTRY_STRIDE]
                if len(raw) == ENTRY_STRIDE and _looks_like_entry(raw):
                    self.orphans.append(Entry(raw, slot))

    # -- geometry ---------------------------------------------------------- #
    @property
    def keynum_base(self):
        return self.id * KEYNUM_BASE

    @property
    def usable(self):
        """Absolute address of every usable data block, indexed by (block number - 1).

        Block 0 is the header block.  The last ``bs``-sized block of every 64 KiB
        sector holds the sector descriptor and is not addressable (PROVEN).
        """
        out = []
        for p in range(1, self.nblk):
            addr = self.base + p * self.bs
            if addr % SECTOR == SECTOR - self.bs:
                continue
            out.append(addr)
        return out

    def extent(self, entry):
        """Absolute blocks + start offset + on-media extent of one key."""
        blocks = [self.usable[b - 1] for b in entry.blocks if 0 < b <= len(self.usable)]
        return blocks, (blocks[0] if blocks else None), len(blocks) * self.bs

    def fetch(self, image, entry, size=None):
        blocks, _start, _extent = self.extent(entry)
        data = b"".join(image[a:a + self.bs] for a in blocks)
        return data[:size] if size else data

    def slot_of(self, name):
        for e in self.entries:
            if e.name == name:
                return e
        return None


def parse(image):
    """Decode a whole NOR image -> (areas, descriptors, problems)."""
    problems = []
    descs = []
    for sector in range(len(image) // SECTOR):
        raw = image[sector * SECTOR + SECTOR - DESC_SIZE: sector * SECTOR + SECTOR]
        d = Descriptor(raw, sector)
        if not d.erased:
            for p in d.problems():
                problems.append("sector 0x%X (%d): %s" % (sector * SECTOR, sector, p))
        descs.append(d)

    by_area = collections.defaultdict(list)
    for d in descs:
        if not d.erased:
            by_area[d.area].append(d.sector)

    areas = {}
    for area_id, sectors in by_area.items():
        a = Area(area_id, sectors, image)
        areas[area_id] = a
        if sectors != list(range(sectors[0], sectors[0] + len(sectors))):
            problems.append("area %d: sector run is not contiguous: %s" % (area_id, sectors))
        nsec_field = descs[sectors[0]].nsec
        if nsec_field != len(sectors):
            problems.append("area %d: descriptor nsec=%d but %d sectors found"
                            % (area_id, nsec_field, len(sectors)))
        if a.header_magic:
            pred = (((0x7E + a.bs // 0x100) & 0xFF) << 8) | ((0x70 + a.nblk) & 0xFF)
            act = struct.unpack_from("<H", a.header, 0x70)[0]
            if act != pred:
                problems.append("area %d: header u16@0x70 = 0x%04X, rule predicts 0x%04X"
                                % (area_id, act, pred))
            if a.bs * a.nblk != a.nsec * SECTOR:
                problems.append("area %d: bs 0x%X * nblk 0x%X != nsec %d * 0x%X"
                                % (area_id, a.bs, a.nblk, a.nsec, SECTOR))
            for e in a.entries:
                p = e.problem(area_id)
                if p:
                    problems.append(p)
                if e.blocks and max(e.blocks) > len(a.usable):
                    problems.append("area %d slot %d (%s): block %d is beyond the area's %d data blocks"
                                    % (area_id, e.slot, e.name, max(e.blocks), len(a.usable)))
            capacity = a.bs // ENTRY_STRIDE - 1
            if len(a.entries) > capacity:
                problems.append("area %d: %d key slots exceed the block-0 capacity %d"
                                % (area_id, len(a.entries), capacity))
            if a.orphans:
                problems.append("area %d: table stops at slot %d but %d valid row(s) follow it "
                                "(corrupt/blanked name?) -> %s"
                                % (area_id, len(a.entries), len(a.orphans),
                                   ", ".join("%s@%d" % (o.name, o.slot) for o in a.orphans[:8])))
    return areas, descs, problems


# --------------------------------------------------------------------------- #
# reporting
# --------------------------------------------------------------------------- #
def key_wanted(name, want):
    """--key filter: exact name or prefix, case insensitive."""
    if not want:
        return True
    low = name.lower()
    return low == want.lower() or low.startswith(want.lower())


def block_ranges(blocks):
    """[1,2,3,7] -> '1-3,7' (block numbers, 1-based, as stored)."""
    out, start, prev = [], None, None
    for b in blocks + [None]:
        if start is None:
            start = prev = b
        elif b is not None and b == prev + 1:
            prev = b
        else:
            out.append("%d" % start if start == prev else "%d-%d" % (start, prev))
            start = prev = b
    return ",".join(out)


def table_text(image, areas, descs, problems, want_area=None, want_key=None):
    lines = []
    nsector = len(image) // SECTOR
    assigned = sum(1 for d in descs if not d.erased)
    total_keys = sum(len(a.entries) for a in areas.values())
    lines.append("image            : %d bytes, %d x 64 KiB sectors "
                 "(%d assigned / %d erased), crc32 0x%08x"
                 % (len(image), nsector, assigned, nsector - assigned, zlib.crc32(image)))
    lines.append("areas            : %d (%d with BKUP03 header), key entries: %d"
                 % (len(areas), sum(1 for a in areas.values() if a.header_magic), total_keys))
    lines.append("structure checks : %d violations" % len(problems))
    for p in problems[:10]:
        lines.append("    ! " + p)
    if len(problems) > 10:
        lines.append("    ... %d more" % (len(problems) - 10))

    lines.append("")
    lines.append("AREAS")
    lines.append("  %-4s %-10s %-10s %-4s %-8s %-7s %-7s %-6s %s"
                 % ("id", "base", "size", "nsec", "bs", "nblk", "data", "keys", "header"))
    for area_id in sorted(areas):
        a = areas[area_id]
        if want_area is not None and area_id != want_area:
            continue
        lines.append("  %-4d 0x%08X 0x%06X %-4d %-8s 0x%-5X %-7d %-6d %s"
                     % (a.id, a.base, a.nsec * SECTOR, a.nsec, "0x%X" % a.bs, a.nblk,
                        len(a.usable), len(a.entries),
                        "BKUP03" if a.header_magic else "empty skeleton (no key table)"))

    lines.append("")
    lines.append("KEYS  (SPA+_BKUPTBL: keynum = area*100000 + slot; the table stores blocks, not a byte size)")
    lines.append("  %-9s %-26s %-4s %-4s %-10s %-6s %-9s %-10s %s"
                 % ("keynum", "name", "area", "slot", "offset", "blocks", "blk size", "on media", "layout"))
    for area_id in sorted(areas):
        a = areas[area_id]
        if want_area is not None and area_id != want_area:
            continue
        for e in a.entries:
            if not key_wanted(e.name, want_key):
                continue
            blocks, start, extent = a.extent(e)
            lines.append("  %-9d %-26s %-4d %-4d 0x%08X  %-6s %-9d 0x%-8X %s"
                         % (a.keynum_base + e.slot, e.name, a.id, e.slot, start or 0,
                            block_ranges(e.blocks), a.bs, extent,
                            e.layout))
    return lines


def areas_of_sector(areas, sector):
    for a in areas.values():
        if sector in a.sectors:
            return a
    return None


# --------------------------------------------------------------------------- #
# verification against a capture inventory
# --------------------------------------------------------------------------- #
def _as_int(value):
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def load_inventory_keys(inventory):
    """{keynum: {name,size,crc,head}} from inventory['sections']['nor']."""
    nor = inventory.get("sections", {}).get("nor", {})
    keys = {}
    for k, v in nor.items():
        m = re.match(r"^ce_nor_k(\d+)_([a-z]+)$", k)
        if not m:
            continue
        keys.setdefault(int(m.group(1)), {})[m.group(2)] = v
    return keys


def find_blob(capture_dir, keynum, name, size):
    """Locate the on-car dump of a key.  Returns (path, pairing) or (None, None).

    Newer captures use ``nor_bak_a<area>_<KEY>.bin``.  Some captures were written
    with a mangled name buffer (``nor_bak_a22_LOC_DAT2SECUREMNFIGMDATA.bin.bi``),
    so fall back to "name appears in the file name and the size matches exactly".
    A wrong pairing can only ever produce a CRC miss, never a false pass, and the
    pairing used is always reported.
    """
    area = keynum // KEYNUM_BASE
    prefix = "nor_bak_a%02d_" % area
    exact = os.path.join(capture_dir, prefix + name + ".bin")
    if os.path.exists(exact):
        return exact, "name"
    cands = []
    for fn in os.listdir(capture_dir):
        if not fn.startswith(prefix):
            continue
        try:
            sz = os.path.getsize(os.path.join(capture_dir, fn))
        except OSError:
            continue
        if sz == size:
            cands.append(fn)
    named = [f for f in cands if name in f]
    if len(named) == 1:
        return os.path.join(capture_dir, named[0]), "mangled name"
    if len(cands) == 1:
        return os.path.join(capture_dir, cands[0]), "size only"
    return None, None


def verify(image, areas, inventory_path, verbose=True):
    with open(inventory_path, "r", encoding="utf-8", errors="replace") as fh:
        inventory = json.load(fh)
    capture_dir = os.path.dirname(os.path.abspath(inventory_path))
    keys = load_inventory_keys(inventory)
    by_keynum = {}
    for a in areas.values():
        for e in a.entries:
            by_keynum[a.keynum_base + e.slot] = (a, e)

    if verbose:
        print("VERIFY against %s" % os.path.basename(inventory_path))
        print("  %-9s %-26s %-6s %-10s %-12s %-12s %s"
              % ("keynum", "name", "state", "size", "crc32(table)", "crc32(on-car)", "note"))
    res = collections.Counter()
    details = []
    for keynum in sorted(keys):
        rec = keys[keynum]
        name, size = rec.get("name"), _as_int(rec.get("size", 0))
        want = _as_int(rec.get("crc", 0))
        head = str(rec.get("head", ""))
        got = by_keynum.get(keynum)
        if got is None:
            res["no-table-entry"] += 1
            details.append(dict(keynum=keynum, name=name, state="NO-TABLE-ENTRY", size=size,
                                media_crc=None, want_crc=want, note="key not present in any BKUP03 table"))
            if verbose:
                print("  %-9d %-26s %-6s %-10d %-12s %-12s %s"
                      % (keynum, name, "NO-TABLE", size, "-", "0x%08x" % want,
                         "not present in any BKUP03 table"))
            continue
        area, entry = got
        media = area.fetch(image, entry, size)
        media_crc = zlib.crc32(media)
        note = "%d blocks x 0x%X at 0x%X" % (len(entry.blocks), area.bs, area.extent(entry)[1] or 0)
        if entry.name != name:
            state = "NAME"
            note += "; table says %r" % entry.name
            blob_crc = None
        else:
            blob_path, pairing = find_blob(capture_dir, keynum, name, size)
            if blob_path is None:
                state = "NO-BLOB"
                blob_crc = None
                note += "; no unambiguous nor_bak_a%02d_%s.bin in capture" % (keynum // KEYNUM_BASE, name)
            else:
                if pairing != "name":
                    note += "; blob paired by %s" % pairing
                with open(blob_path, "rb") as fh:
                    blob = fh.read()
                blob_crc = zlib.crc32(blob)
                if len(blob) != size:
                    state = "SIZE"
                    note += "; blob is %d bytes, inventory says %d" % (len(blob), size)
                elif blob_crc == want == media_crc:
                    state = "OK"
                elif blob_crc != want:
                    state = "BLOB-CRC"
                    note += "; on-car blob crc32 != ce_nor_k*_crc 0x%08x (blob rewritten after it was reported)" % want
                else:
                    state = "STALE"
                    note += ("; blob matches ce_nor_k*_crc 0x%08x but the blocks named by the table hold "
                             "different bytes (media is ahead of / behind the API read)" % want)
                head_ok = (not head) or head.lower() == "redacted" or not re.fullmatch(r"[0-9a-fA-F]+", head)
                if not head_ok and blob[:len(head) // 2].hex() != head.lower():
                    note += "; ce_nor_k*_head mismatch"
        res[state] += 1
        details.append(dict(keynum=keynum, name=name, state=state, size=size, media_crc=media_crc,
                            want_crc=want, blob_crc=blob_crc, note=note))
        if verbose:
            print("  %-9d %-26s %-6s %-10d %-12s %-12s %s"
                  % (keynum, name, state, size, "0x%08x" % media_crc, "0x%08x" % want, note))
    total = len(keys)
    ok = res["OK"]
    # cross-check the decoded geometry against what NBackupAreaMng reported on the car:
    # ce_nor_area<idx>_slots is GetMaxKeyNum(), which is the capacity of the slot table
    # that lives in the header block -> (block size / 0x80) - 1.
    nor = inventory.get("sections", {}).get("nor", {})
    api = {}
    for k, v in nor.items():
        m = re.match(r"^ce_nor_area(\d+)_(id|slots)$", k)
        if m:
            api.setdefault(int(m.group(1)), {})[m.group(2)] = _as_int(v)
    slot_ok = slot_bad = 0
    for a in sorted(areas.values(), key=lambda ar: ar.id):
        rec = api.get(a.id)
        if not rec or "slots" not in rec:
            continue
        if rec["slots"] == a.bs // ENTRY_STRIDE - 1 and rec.get("id", a.id) == a.id:
            slot_ok += 1
        else:
            slot_bad += 1
            if verbose:
                print("  area %d: GetMaxKeyNum=%d, decoded bs 0x%X predicts %d"
                      % (a.id, rec["slots"], a.bs, a.bs // ENTRY_STRIDE - 1))
    unvisited = sorted(set(areas) - set(api))
    if verbose:
        print("\n  geometry cross-check vs GetMaxKeyNum(): %d areas agree, %d disagree" % (slot_ok, slot_bad))
        if unvisited:
            print("  areas on media the on-car loop (BK_MAX_AREAS=%d) never enumerated: %s"
                  % (max(api) + 1 if api else 0, unvisited))
        print("  key entries decoded on media: %d, keys the car dumped: %d, offline-only: %d"
              % (sum(len(a.entries) for a in areas.values()), total,
                 sum(len(a.entries) for a in areas.values())
                 - sum(1 for k, r in by_keynum.items() if k in keys)))
    if verbose:
        print("\n  exact name + size + zlib.crc32(table blocks) == ce_nor_k*_crc: %d/%d" % (ok, total))
        for k, v in sorted(res.items(), key=lambda kv: -kv[1]):
            if k != "OK":
                print("    %-16s %d" % (k, v))
    return dict(total=total, ok=ok, counts=dict(res), rows=details)


# --------------------------------------------------------------------------- #
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Decode the Sensus NOR BKUP03 / SPA+_BKUPTBL backup table from a DRF1 dump.")
    ap.add_argument("image", help="raw NOR image (nor_drf1.bin)")
    ap.add_argument("--verify", metavar="INVENTORY",
                    help="capture inventory.json: check name/size/zlib.crc32 of every ce_nor_k* blob")
    ap.add_argument("--area", type=int, help="only show this area id")
    ap.add_argument("--key", help="only show keys whose name starts with this string")
    ap.add_argument("--json", action="store_true", help="emit the decoded map as JSON")
    args = ap.parse_args(argv)

    with open(args.image, "rb") as fh:
        image = fh.read()
    areas, descs, problems = parse(image)

    if args.json:
        out = dict(image=os.path.basename(args.image), size=len(image), crc32="0x%08x" % zlib.crc32(image),
                   sector_size=SECTOR, problems=problems, areas=[], keys=[])
        for area_id in sorted(areas):
            a = areas[area_id]
            if args.area is not None and area_id != args.area:
                continue
            out["areas"].append(dict(id=a.id, base=a.base, nsec=a.nsec, bs=a.bs, nblk=a.nblk,
                                     data_blocks=len(a.usable), header=a.header_magic,
                                     sectors=[d.sector for d in descs if d.area == area_id],
                                     nkeys=len(a.entries)))
            for e in a.entries:
                if not key_wanted(e.name, args.key):
                    continue
                blocks, start, extent = a.extent(e)
                out["keys"].append(dict(keynum=a.keynum_base + e.slot, name=e.name, area=a.id,
                                        slot=e.slot, offset=start, blocks=e.blocks, bs=a.bs,
                                        extent=extent, contiguous=e.contiguous,
                                        checksum="0x%02x" % e.checksum))
        if args.verify:
            out["verify"] = verify(image, areas, args.verify, verbose=not args.json)
        print(json.dumps(out, indent=2))
        return 0

    lines = table_text(image, areas, descs, problems, args.area, args.key)
    print("\n".join(lines))
    rc = 0
    if args.verify:
        print("")
        v = verify(image, areas, args.verify)
        rc = 0 if v["ok"] == v["total"] else 2
    return rc


if __name__ == "__main__":
    sys.exit(main())
