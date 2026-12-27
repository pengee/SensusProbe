#!/usr/bin/env python3
"""Decode and validate Volvo SPA Sensus IHU "SWDL frame-table" slots in an eMMC image.

Target format (see docs/analysis_swdl_frames_20261226.md for the evidence trail):

    slot (0x400000 B, fixed) at a 4 MiB-aligned LBA
      +0x00  u32 le  sum32   additive checksum of the slot's LE words AFTER this field
      +0x04  u32 le  usize   size the LZ4 block decodes to
      +0x08  u32 le  fsize   bytes of the slot that are actually used: 12-byte header +
                             LZ4 block, i.e. the block occupies [+0x0C, fsize)
      +0x0C  ...     raw LZ4 block (no frame magic, no block-size fields)
      fsize..0x400000  padding, still covered by sum32

    Concatenating each slot's decoded output in LBA order yields a flat Windows CE 7
    ROM image (nk.bin): word 0 is an ARM branch to the OAL entry at +0x1000.

There is no magic word, so a reader must gate on: field sanity -> LZ4 self-parse ->
decoded length -> sum32 over the whole slot.  This tool runs every gate it can with the
bytes you give it and tells you exactly what range is still missing.

Usage
    python tools/swdl_frame_validate.py <header-or-image> [--lba N] [--sector-size 512]
                                        [--offset N] [--assume-lba N] [--slot 0x400000]
                                        [--json] [-v]
    python tools/swdl_frame_validate.py DSK0.img --lba 10747904 --scan --count 12

Exit codes: 0 valid | 1 inconclusive (need more bytes) | 2 invalid | 3 usage/IO error.

Read-only. Only stdlib.
"""

import argparse
import json
import mmap
import os
import struct
import sys
import zlib

SECTOR = 512
SLOT_DEFAULT = 0x400000          # frame slot = 8192 sectors
HEADER_SIZE = 12                 # {sum32, usize, fsize}
PAYLOAD_OFF = 0x0C               # raw LZ4 block starts here
MAX_USIZE_DEFAULT = 64 * 1024 * 1024

# ---------------------------------------------------------------- checksum

def sum32(buf):
    """32-bit sum of the little-endian u32 words of buf; tail padded with zero bytes.

    This is the rule the frame table uses (docs/analysis_swdl_frames_20261226.md, sec. 4).
    It is word-granular, NOT byte-granular, and NOT a CRC."""
    buf = bytes(buf)
    if len(buf) & 3:
        buf = buf + b"\x00" * (4 - (len(buf) & 3))
    total = 0
    step = 1 << 20                       # 1 MiB of words at a time: keeps peak memory flat
    for off in range(0, len(buf), step):
        chunk = buf[off:off + step]
        total += sum(struct.unpack("<%dI" % (len(chunk) // 4), chunk))
    return total & 0xFFFFFFFF


# ---------------------------------------------------------------- lz4

class LZ4Error(Exception):
    pass


def is_truncation(err):
    """True when the LZ4 parse only stopped because the buffer ran out (the stream may be
    perfectly fine, we simply do not hold the rest of it).  Anything else - above all a
    match offset that points outside the history window - is real corruption."""
    if not err:
        return False
    return any(k in err for k in ("past end", "truncated", "extension"))


def lz4_decode(block, start=0, end=None, tolerant=False):
    """Decode a raw LZ4 block.

    Strict (default) raises LZ4Error on a corrupt match or on running past `end`, which is
    what you want when the whole block is available.  tolerant=True stops at the first
    problem and returns what was produced so far - used to probe partial captures.

    Returns bytes (strict) or (decoded, consumed, error) with tolerant=True.
    """
    if end is None:
        end = len(block)
    out = bytearray()
    i = start
    try:
        while i < end:
            tok = block[i]
            i += 1
            lit = tok >> 4
            if lit == 15:
                while True:
                    if i >= end:
                        raise IndexError("literal-length extension")
                    x = block[i]
                    i += 1
                    lit += x
                    if x != 255:
                        break
            if i + lit > end:
                raise IndexError("literals past end")
            out += block[i:i + lit]
            i += lit
            if i >= end:
                break                                   # last sequence: literals only
            if i + 2 > end:
                raise IndexError("match offset truncated")
            off = block[i] | (block[i + 1] << 8)
            i += 2
            mat = (tok & 15) + 4
            if (tok & 15) == 15:
                while True:
                    if i >= end:
                        raise IndexError("match-length extension")
                    x = block[i]
                    i += 1
                    mat += x
                    if x != 255:
                        break
            if off == 0 or off > len(out):
                raise LZ4Error("match offset %d beyond history (%d) at block offset %#x"
                               % (off, len(out), i - 2))
            src = len(out) - off
            if off >= mat:
                out += out[src:src + mat]
            else:
                for k in range(mat):
                    out.append(out[src + k])
    except (IndexError, LZ4Error) as exc:
        if not tolerant:
            raise LZ4Error(str(exc)) from None
        return bytes(out), i - start, str(exc)
    return (bytes(out), i - start, None) if tolerant else bytes(out)


# ---------------------------------------------------------------- content hint

def image_hint(decoded):
    """Classify a decoded prefix.  A CE ROM starts with an ARM branch to the OAL entry.
    Advisory only - it never decides the verdict on its own."""
    if len(decoded) < 4:
        return "too-short", {}
    w = struct.unpack_from("<I", decoded, 0)[0]
    kind = (w >> 24) & 0xFF
    if kind in (0xEA, 0xEB):                     # B / BL
        target = 8 + ((w & 0x00FFFFFF) << 2)
        if target and target % 0x1000 == 0:
            return "ce-rom (entry branch to %#x)" % target, {"entry": target}
        return "arm-branch (target %#x)" % target, {"entry": target}
    return "no-arm-entry-branch", {}


# ---------------------------------------------------------------- validation

def validate(data, base=0, slot=SLOT_DEFAULT, max_usize=MAX_USIZE_DEFAULT):
    """Validate one frame slot.

    data : bytes at the slot start (a 4 KiB header capture, or a whole slot, or a slice of
           an image).  base : absolute byte offset of data[0] in its source image (0 for a
           standalone capture); used only for reporting ranges.
    """
    r = {
        "base_offset": base,
        "bytes_available": len(data),
        "slot": slot,
        "verdict": None,
        "reasons": [],
        "checks": {},
        "need": {},
    }
    if len(data) < HEADER_SIZE:
        r["verdict"] = "INVALID"
        r["reasons"].append("shorter than the %d-byte header" % HEADER_SIZE)
        return r

    csum, usize, fsize = struct.unpack_from("<3I", data, 0)
    r.update(sum32_field="0x%08x" % csum, usize=usize, fsize=fsize)
    r["header_fields"] = {
        "sum32": "0x%08x" % csum,
        "usize": usize,
        "fsize": fsize,
        "lz4_block": "0x%x..0x%x (slot-relative)" % (PAYLOAD_OFF, fsize),
        "padding": (slot - fsize) if fsize <= slot else 0,
    }

    # gate 1 - field sanity -------------------------------------------------
    ok_size = 12 < fsize <= slot
    ok_usize = 0 < usize <= max_usize
    r["checks"]["fields"] = {
        "pass": ok_size and ok_usize,
        "fsize_in_slot": ok_size,
        "usize_in_range": ok_usize,
        "compression_ratio": round(usize / fsize, 4) if fsize else None,
    }
    if not (ok_size and ok_usize):
        r["verdict"] = "INVALID"
        r["reasons"].append("field sanity: fsize=%#x usize=%#x outside bounds" % (fsize, usize))
        return r

    # gate 2 - LZ4 self-parse over the available part of the block ----------
    # A raw LZ4 block is self-validating: a match may only point back into the bytes already
    # produced, so a wrong payload start or a corrupt stream trips within a few sequences
    # while a real block parses cleanly to the edge of whatever window we hold.  This is the
    # gate that separates the four real frames from the tailscan false positives.
    end = min(fsize, len(data))
    avail_payload = max(0, end - PAYLOAD_OFF)
    need_full_payload = fsize > len(data)
    pending = []                      # checks we could not conclude
    if avail_payload >= 16:
        dec, consumed, err = lz4_decode(data, PAYLOAD_OFF, end, tolerant=True)
        structural = bool(err) and not is_truncation(err)
        r["checks"]["lz4_parse"] = {
            "pass": None if (err and not structural) else (not structural),
            "window_bytes": avail_payload,
            "consumed": consumed,
            "decoded": len(dec),
            "window_ratio": round(len(dec) / consumed, 3) if consumed else None,
            "stopped_at": ("block-end" if consumed >= avail_payload and not err else
                           "%s @ block offset %#x" % (err, consumed)),
            "full_block_available": not need_full_payload,
        }
        r["decoded_prefix"] = len(dec)
        if structural:
            r["verdict"] = "INVALID"
            r["reasons"].append("LZ4 block does not parse: %s" % err)
            return r
        if err:
            pending.append("LZ4 parse covered only %d of %d block bytes"
                           % (consumed, avail_payload))
            r["need"]["lz4_window"] = {
                "bytes": fsize - PAYLOAD_OFF - consumed,
                "range": "slot-relative 0x%x..0x%x" % (PAYLOAD_OFF + consumed, fsize),
            }
        # gate 3 - strict decode + length equality, only when we hold it all
        if not need_full_payload:
            try:
                full = lz4_decode(data, PAYLOAD_OFF, fsize)
            except LZ4Error as exc:
                r["checks"]["lz4_full"] = {"pass": False, "error": str(exc)}
                r["verdict"] = "INVALID"
                r["reasons"].append("full LZ4 block failed: %s" % exc)
                return r
            r["checks"]["lz4_full"] = {
                "pass": len(full) == usize,
                "decoded": len(full),
                "usize": usize,
                "delta": len(full) - usize,
            }
            kind, extra = image_hint(full)
            r["checks"]["decoded_content"] = {"kind": kind, **extra}
            if len(full) != usize:
                r["verdict"] = "INVALID"
                r["reasons"].append("decoded size %d != usize %d" % (len(full), usize))
                return r
        else:
            kind, extra = image_hint(dec)
            r["checks"]["decoded_content"] = {"kind": kind, **extra}
            pending.append("decoded size not yet comparable with usize")
            r["need"]["full_payload"] = {
                "bytes": fsize - len(data),
                "range": "slot-relative 0x%x..0x%x" % (len(data), fsize),
            }
    else:
        pending.append("window too small to parse the LZ4 block")

    # gate 4 - sum32 over slot[4:slot] --------------------------------------
    if len(data) >= slot:
        computed = sum32(data[4:slot])
        ok = computed == csum
        r["checks"]["checksum"] = {
            "pass": ok,
            "range": "slot[0x4:0x%x]" % slot,
            "range_bytes": slot - 4,
            "computed": "0x%08x" % computed,
            "stored": "0x%08x" % csum,
        }
        if not ok:                      # settle the exact rule on a full read
            variants = {
                "sum32 slot[4:slot]": sum32(data[4:slot]),
                "sum32 slot[4:fsize]": sum32(data[4:fsize]),
                "sum32 slot[0:slot] excl field": (sum32(data[0:slot]) - csum) & 0xFFFFFFFF,
                "crc32 slot[4:slot]": zlib.crc32(data[4:slot]) & 0xFFFFFFFF,
                "crc32 slot[4:fsize]": zlib.crc32(data[4:fsize]) & 0xFFFFFFFF,
            }
            hit = [k for k, v in variants.items() if v == csum]
            r["checksum_variants"] = {k: "0x%08x" % v for k, v in variants.items()}
            r["checksum_variant_match"] = hit
        r["verdict"] = "VALID" if ok else "INVALID"
        if not ok:
            r["reasons"].append("sum32 mismatch over slot[4:0x%x]" % slot)
        return r

    r["verdict"] = "INCONCLUSIVE"
    r["reasons"].append("every check that can run on %d bytes passed (%s)"
                        % (len(data), "; ".join(pending) if pending else "none pending"))
    r["need"]["full_slot"] = {
        "bytes": slot - len(data),
        "range": "slot-relative 0x%x..0x%x" % (len(data), slot),
    }
    return r


def report(r, sector=SECTOR, verbose=False):
    o = []
    base = r["base_offset"]
    lba = base // sector if base % sector == 0 else None
    o.append("frame @ byte %#x%s  (%d bytes available)"
             % (base, ("  LBA %d" % lba) if lba is not None else "  (not sector-aligned)",
                r["bytes_available"]))
    if "header_fields" not in r:
        o.append("  verdict  : %s  %s" % (r["verdict"], "; ".join(r["reasons"])))
        return "\n".join(o)
    h = r["header_fields"]
    o.append("  sum32    : %s" % h["sum32"])
    o.append("  usize    : %d  (%.2f MiB decoded)" % (r["usize"], r["usize"] / 1048576))
    o.append("  fsize    : %d  (%.2f MiB stored, LZ4 block %#x..%#x, %d B padding)"
             % (r["fsize"], r["fsize"] / 1048576, PAYLOAD_OFF, r["fsize"], h["padding"]))
    for name in ("fields", "lz4_parse", "lz4_full", "decoded_content", "checksum"):
        c = r["checks"].get(name)
        if not c:
            continue
        p = c.get("pass")
        mark = {True: "PASS", False: "FAIL", None: "n/a"}.get(p, "info")
        if "pass" not in c:
            mark = "info"
        detail = {k: v for k, v in c.items() if k != "pass"}
        o.append("  %-13s: %s  %s" % (name, mark, json.dumps(detail, default=str)))
    if r["verdict"] == "VALID":
        o.append("  VERDICT    : VALID FRAME")
    elif r["verdict"] == "INVALID":
        o.append("  VERDICT    : NOT A FRAME (%s)" % "; ".join(r["reasons"]))
    else:
        o.append("  VERDICT    : PLAUSIBLE, CHECKSUM NOT VERIFIABLE (%s)"
                 % "; ".join(r["reasons"]))
        o.append("  to verify  : read the WHOLE slot - sum32 covers slot[0x4:0x%x]"
                 % r["slot"])
        if lba is not None:
            n = r["slot"] // sector
            o.append("               LBA %d .. %d  (%d sectors, %d bytes from LBA %d)"
                     % (lba, lba + n - 1, n, r["slot"], lba))
        else:
            o.append("               bytes %#x .. %#x" % (base, base + r["slot"] - 1))
        for k, v in r["need"].items():
            o.append("               %-12s +%d bytes (%s)" % (k, v["bytes"], v["range"]))
    if verbose and r.get("checksum_variants"):
        for k, v in r["checksum_variants"].items():
            hit = "  <== matches stored sum32" if k in r.get("checksum_variant_match", []) else ""
            o.append("    variant %-30s %s%s" % (k, v, hit))
    return "\n".join(o)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Decode/validate IHU SWDL frame-table slots (header + raw LZ4).")
    ap.add_argument("image", help="frame capture or full eMMC image")
    ap.add_argument("--lba", type=lambda x: int(x, 0), help="LBA of the slot start in image")
    ap.add_argument("--offset", type=lambda x: int(x, 0), default=0,
                    help="extra byte offset on top of --lba")
    ap.add_argument("--sector-size", type=lambda x: int(x, 0), default=SECTOR)
    ap.add_argument("--assume-lba", type=lambda x: int(x, 0),
                    help="label a standalone header capture with the LBA it was read from "
                         "(reporting only; use --lba for a real image offset)")
    ap.add_argument("--slot", type=lambda x: int(x, 0), default=SLOT_DEFAULT,
                    help="slot size in bytes (default 0x400000 = 8192 sectors)")
    ap.add_argument("--max-usize", type=lambda x: int(x, 0), default=MAX_USIZE_DEFAULT)
    ap.add_argument("--scan", action="store_true",
                    help="walk consecutive slots from --lba and validate each")
    ap.add_argument("--count", type=int, default=64,
                    help="max slots to walk with --scan (default 64)")
    ap.add_argument("--allow-gaps", action="store_true",
                    help="with --scan, keep walking past an invalid slot")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    try:
        size = os.path.getsize(a.image)
        fh = open(a.image, "rb")
        buf = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
    except OSError as exc:
        print("error: %s: %s" % (a.image, exc), file=sys.stderr)
        return 3

    start = (a.lba * a.sector_size if a.lba is not None else 0) + a.offset
    if start >= size:
        print("error: start %#x is past end of %s (%#x)" % (start, a.image, size),
              file=sys.stderr)
        return 3
    # a standalone capture lives at file offset 0; --assume-lba only labels it in the report
    base0 = start if start else (a.assume_lba * a.sector_size if a.assume_lba else 0)

    results = []
    if a.scan:
        pos, n = start, 0
        while pos + 12 < size and n < a.count:
            data = buf[pos:min(pos + a.slot, size)]
            r = validate(data, base=pos - start + base0, slot=a.slot, max_usize=a.max_usize)
            results.append(r)
            n += 1
            if r["verdict"] == "INVALID" and not a.allow_gaps:
                break
            pos += a.slot
    else:
        results.append(validate(buf[start:min(start + a.slot, size)], base=base0,
                                slot=a.slot, max_usize=a.max_usize))

    if a.json:
        print(json.dumps({"file": os.path.abspath(a.image), "sector_size": a.sector_size,
                          "frames": results}, indent=2, default=str))
    else:
        for r in results:
            print(report(r, sector=a.sector_size, verbose=a.verbose))
            print()

    verdicts = {r["verdict"] for r in results}
    if "INVALID" in verdicts:
        return 2
    if "INCONCLUSIVE" in verdicts:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
