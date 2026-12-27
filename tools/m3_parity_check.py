#!/usr/bin/env python3
"""m3_parity_check.py - host validator for capture-export layouts.

  python tools/m3_parity_check.py <capture-dir> [--profile sls13n|sensusprobe|auto]
                                [--no-hash] [--sectors N] [--part-mib N]

Profiles
  sls13n       : validate the community "sensus-capture" IHU-3.0 set
                 (capture.txt catalog + nor-full.bin + emmc-NNN.bin + emmc.txt).
                 Rules transcribed from sensus-capture src (MIT):
                 src/Catalog.h::Catalog.parse/managedFile,
                 src/worker/Ihu30Format.h::complete,
                 src/worker/Job.h::Inventory.record,
                 src/worker/Export.h::UsbExport.readInventory.
  sensusprobe  : validate our own export (manifest.json + inventory.txt/json
                 + DONE.txt), per src/exporter.c and src/report.c.
  auto         : sls13n if capture.txt exists, else sensusprobe.

CRC is standard CRC-32 (reflected poly 0xEDB88320, init/xorout 0xFFFFFFFF)
== zlib.crc32 == their updateCRC/crc32 (init 0xffffffff, final ~crc in
Export.h::transfer) == our crc32_update (buf.c). Their own
tests/check_capture.py compares against zlib.crc32.

Exit codes: 0 = pass (warnings allowed), 1 = failures, 2 = usage/IO error.
This tool is strictly read-only on the capture directory.
"""

import argparse
import json
import re
import sys
import zlib
from pathlib import Path

# ---- sensus-capture constants (Catalog.h / Ihu30Format.h) -------------------
MANIFEST = "capture.txt"
MAX_FILES = 64          # Catalog.h MaxFiles (incl. bookkeeping margin)
MAX_LEAF = 48           # Catalog.h MaxLeaf; leaf length < 48
DEVICE_MAX = 31         # Catalog.h char device[32]
CATALOG_MAX_BYTES = 8192  # Export.h readInventory: single read, n < 8192
NOR_BYTES = 8 * 1024 * 1024  # Ihu30Format.h norBytes
IHU30_SECTORS = 13533184     # Ihu30Format.h sectors (x512 = 6928990208 B)
IHU30_PART_MIB = 256         # Ihu30Format.h partMiB; CLI --part-mib 8..2048

# capture.txt lines: "%08lX %lu %ls\r\n" (Job.h Inventory.record)
ROW_RE = re.compile(r"^([0-9A-F]{8}) ([1-9][0-9]*) ([!-~]{1,47})\r\n$")
HDR_RE = re.compile(r"^SENSUS-CAPTURE-1 ([!-~]{1,31})\r\n$")

# done marker (exporter.c): "SensusProbe export done files=N of M bytes=B utc=...\r\n"
DONE_RE = re.compile(
    r"^SensusProbe export done files=(\d+) of (\d+) bytes=(\d+) utc=(\S+)\r\n$")

ok_n = warn_n = fail_n = 0


def ok(msg):
    global ok_n
    ok_n += 1
    print(f"[ok]   {msg}")


def warn(msg):
    global warn_n
    warn_n += 1
    print(f"[warn] {msg}")


def fail(msg):
    global fail_n
    fail_n += 1
    print(f"[FAIL] {msg}")


def crc32_of(path, chunk=1 << 20):
    crc = 0
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            crc = zlib.crc32(b, crc)
    return crc & 0xFFFFFFFF


def managed_file(name):
    """sensus-capture Catalog.h::managedFile (leaf must be ASCII here)."""
    n = len(name)
    if n >= MAX_LEAF:
        return False
    if n >= 8 and name.endswith(".partial"):
        name = name[:-8]
        n -= 8
    return ((n == 11 and name == MANIFEST)
            or (n == 8 and name == "emmc.txt")
            or (n == 12 and name == "nor-full.bin")
            or (n == 12 and name.startswith("emmc-")
                and name[5:8].isdigit() and name[8:] == ".bin"))


# ----------------------------------------------------------------------------- 
def parse_catalog(data):
    """Mirror of Catalog.h::Catalog.parse. Returns (device, entries) or raises."""
    if not data.startswith(b"SENSUS-CAPTURE-1 "):
        raise ValueError("missing header 'SENSUS-CAPTURE-1 '")
    head, sep, rest = data.partition(b"\r\n")
    if not sep:
        raise ValueError("header not terminated by CRLF")
    dev = head[len(b"SENSUS-CAPTURE-1 "):]
    if not (1 <= len(dev) <= DEVICE_MAX) or any(
            c < 0x21 or c > 0x7E for c in dev):
        raise ValueError("bad device token in header")
    if not rest:
        raise ValueError("catalog has no entries (count != 0 required)")
    entries = []
    for raw in rest.splitlines(keepends=True):
        rm = ROW_RE.match(raw.decode("latin1"))
        if not rm:
            raise ValueError(
                f"malformed record {raw[:72]!r} (need CRC8SPACEDecimalSPACEleaf CRLF, "
                "uppercase hex, no leading zeros in size)")
        crc, size, leaf = rm.groups()
        if len(leaf) + 8 + 1 + len(size) + 1 + 2 > 144:
            raise ValueError(f"record line too long for {leaf}")
        if int(size) > 0xFFFFFFFF:
            raise ValueError(f"size exceeds 32-bit for {leaf}")
        entries.append((int(crc, 16), int(size), leaf))
    if len(entries) > MAX_FILES - 1:
        raise ValueError(f"{len(entries)} entries exceeds their parse limit "
                         f"(MaxFiles-1 = {MAX_FILES - 1})")
    return dev.decode("ascii"), entries


def check_sls13n(d, args):
    cat_p = d / MANIFEST
    if not cat_p.is_file():
        fail(f"{MANIFEST} not found - this is not a sensus-capture set")
        return
    data = cat_p.read_bytes()
    if not (0 < len(data) < CATALOG_MAX_BYTES):
        fail(f"capture.txt is {len(data)} B; their export reads one <{CATALOG_MAX_BYTES} "
             "B block and refuses 0 or >=8192 (Export.h::readInventory)")
        if not data:
            return
    try:
        device, entries = parse_catalog(data)
    except ValueError as e:
        fail(f"capture.txt parse: {e}")
        return
    ok(f"capture.txt parses: device={device!r}, {len(entries)} records")

    # directory hygiene: every file must be a managedFile() name
    on_disk = sorted(p.name for p in d.iterdir())
    for name in on_disk:
        p = d / name
        if p.is_dir():
            fail(f"subdirectory {name!r} (their folder holds files only)")
        elif not managed_file(name):
            fail(f"unmanaged filename {name!r} (Catalog.h::managedFile would "
                 "refuse this folder)")
        elif name.endswith(".partial"):
            fail(f"unpublished temp file {name!r} present")
    if MANIFEST not in on_disk:
        fail("capture.txt missing from listing")
    # their LocalSet.scan + readInventory require folder files == entries + manifest
    if len([n for n in on_disk if (d / n).is_file()]) != len(entries) + 1:
        fail(f"file count mismatch: {len(on_disk)} on disk vs {len(entries)} "
             "catalog entries + capture.txt")
    else:
        ok(f"file set closed: {len(entries)} data files + {MANIFEST}")

    leaves = [e[2] for e in entries]
    if len(set(leaves)) != len(leaves):
        fail("duplicate leaf names in capture.txt")
    if MANIFEST in leaves:
        fail("capture.txt must not list itself (Catalog.h rejects it)")

    # IHU-3.0 completeness (Ihu30Format.h::complete) -- geometry parameterized
    # NOTE 2026-12-27: nor-full.bin is DEVICE-sized (3.0: 8 MiB; 3.2 DRF1:
    # 12,582,912 B). Pass --nor-bytes on non-3.0 sets or you get a warn.
    nor, parts = (args.nor_bytes or NOR_BYTES), []
    if device != "ihu-3.0" and not args.nor_bytes:
        warn(f"nor-full.bin expected size defaults to IHU-3.0 8 MiB; device tag "
             f"'{device}' -> pass --nor-bytes (3.2 DRF1 = 12582912)")
    if device == "ihu-3.0" or args.sectors or args.part_mib != IHU30_PART_MIB:
        sectors = args.sectors or IHU30_SECTORS
        part_mib = args.part_mib
        size_mib = sectors // 2048
        n_parts = (size_mib + part_mib - 1) // part_mib
        parts = [(f"emmc-{i:03d}.bin",
                  min(size_mib - i * part_mib, part_mib) * 1024 * 1024)
                 for i in range(n_parts)]
        expected = [("nor-full.bin", nor)] + parts + [("emmc.txt", None)]
        if device != "ihu-3.0":
            warn(f"device tag {device!r} != 'ihu-3.0': their check_capture.py "
                 "hard-rejects other headers; geometry check applied per "
                 "--sectors/--part-mib instead of the IHU-3.0 constants")
        if [(l, s) for l, s in expected][:-1] and [
                (l, s) for _, s, l in entries[:-1]] != [(l, s) for l, s in expected][:-1]:
            fail(f"entry list != NOR + consecutive {n_parts} parts "
                 f"(expected nor-full.bin {nor} B + "
                 f"{parts[0][0]}..{parts[-1][0]}, tail {parts[-1][1]} B)")
        else:
            ok(f"coverage order OK: nor-full.bin + {n_parts} consecutive parts")
        if not entries or entries[-1][2] != "emmc.txt":
            fail("last entry must be emmc.txt (publication order)")
        elif not (0 < entries[-1][1] < CATALOG_MAX_BYTES):
            fail(f"emmc.txt size {entries[-1][1]} violates <8192 (Ihu30Format.h)")
        else:
            ok(f"emmc.txt listed last, {entries[-1][1]} B < 8192")
        total = sum(s for _, s in parts)
        if parts and total != sectors * 512:
            fail(f"parts cover {total} B, expected {sectors * 512}")

    # per-file size + CRC
    for crc, size, leaf in entries:
        p = d / leaf
        if not p.is_file():
            fail(f"{leaf}: missing ({size} B expected)")
            continue
        real = p.stat().st_size
        if real != size:
            fail(f"{leaf}: size {real} != catalog {size}")
            continue
        if args.hash:
            got = crc32_of(p)
            if got != crc:
                fail(f"{leaf}: crc32 {got:08X} != catalog {crc:08X}")
            else:
                ok(f"{leaf}: {size} B crc32 {crc:08X}")
        else:
            ok(f"{leaf}: {size} B (crc not verified, --no-hash)")
    # derived-only sidecar expectation (UNVERIFIED: restore.py not on disk)
    if (d / "emmc.txt").is_file():
        with open(d / "emmc.txt", "rb") as f:
            head = f.read(32)
        if head.startswith(b"SENSUS-EMMC-1"):
            ok("emmc.txt magic SENSUS-EMMC-1 (derived from CaptureWorker strings)")
        else:
            warn("emmc.txt lacks SENSUS-EMMC-1 magic - derived expectation "
                 "only (CaptureWorker.exe string 'SENSUS-EMMC-1 %s %lu 512 %lu "
                 "%08lX'); restore.py not available to confirm")


def check_sensusprobe(d, args):
    mp = d / "manifest.json"
    if not mp.is_file():
        fail("manifest.json not found")
        return
    try:
        man = json.loads(mp.read_text("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        fail(f"manifest.json unparseable: {e}")
        return
    if man.get("schema") != 1 or not isinstance(man.get("files"), list):
        fail("manifest.json must be {\"schema\":1,\"files\":[...]}")
        return
    files = man["files"]
    names = [f.get("name") for f in files]
    if len(set(names)) != len(names):
        fail("duplicate names in manifest.json")
    ok(f"manifest.json: schema 1, {len(files)} entries")

    total = 0
    for e in files:
        name, size = e.get("name"), e.get("bytes")
        crc = e.get("crc32")
        p = d / str(name)
        if not isinstance(crc, str) or not re.fullmatch(r"0x[0-9a-f]{8}", crc):
            fail(f"{name}: crc32 field {crc!r} is not \"0x%08x\"")
            continue
        if not p.is_file():
            fail(f"{name}: listed but missing")
            continue
        real = p.stat().st_size
        if real != size:
            fail(f"{name}: size {real} != manifest {size}")
            continue
        total += size
        if args.hash:
            got = crc32_of(p)
            if got != int(crc, 16):
                fail(f"{name}: crc32 {got:08X} != manifest {crc}")
            else:
                ok(f"{name}: {size} B crc32 {crc}")
        else:
            ok(f"{name}: {size} B (crc not verified, --no-hash)")

    # files on disk outside the manifest
    allow = {"manifest.json", "DONE.txt", "SensusProbe-run.txt",
             "SensusProbe-state.txt"}
    for p in sorted(d.iterdir()):
        if p.is_file() and p.name not in names:
            if p.name in allow:
                warn(f"{p.name}: not manifest-listed (by design in exporter.c)")
            else:
                fail(f"{p.name}: on disk but not in manifest.json")

    for req in ("inventory.json", "inventory.txt"):
        if not (d / req).is_file():
            fail(f"{req} missing (rep_finish_files always registers it)")
    if (d / "inventory.json").is_file():
        try:
            inv = json.loads((d / "inventory.json").read_text("utf-8"))
            need = {"schema", "app", "run_id", "sections"}
            if need.issubset(inv.keys()) and inv["schema"] == 1:
                ok(f"inventory.json ok (app={inv.get('app')!r}, "
                   f"{len(inv.get('sections', {}))} sections)")
            else:
                fail(f"inventory.json missing keys {need - set(inv)}")
        except Exception as e:
            fail(f"inventory.json unparseable: {e}")
    if (d / "inventory.txt").is_file():
        head = (d / "inventory.txt").read_text("utf-8", "replace").splitlines()
        if len(head) >= 2 and head[0] == "SensusProbe inventory" \
                and head[1] == "schema: 1":
            ok("inventory.txt header ok")
        else:
            fail("inventory.txt header lines wrong")

    dp = d / "DONE.txt"
    if not dp.is_file():
        fail("DONE.txt missing - export not finalized")
    else:
        raw = dp.read_bytes().decode("latin1")
        m = DONE_RE.match(raw)
        if not m:
            fail(f"DONE.txt line malformed: {raw[:80]!r}")
        else:
            done_cnt, of_cnt, _bytes, _utc = m.groups()
            # exporter sums manifest bytes into DONE but counts itself copied
            if int(_bytes) != total:
                warn(f"DONE.txt bytes={_bytes} != manifest sum {total}")
            if int(of_cnt) == len(files) + 1 and int(done_cnt) <= int(of_cnt):
                ok(f"DONE.txt: {done_cnt}/{of_cnt} verified "
                   f"(files+manifest.json), utc={_utc}")
            else:
                fail(f"DONE.txt files={done_cnt} of {of_cnt} vs manifest "
                     f"{len(files)} (+1 manifest.json itself)")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("capture_dir", type=Path)
    ap.add_argument("--profile", choices=("sls13n", "sensusprobe", "auto"),
                    default="auto")
    ap.add_argument("--no-hash", dest="hash", action="store_false",
                    help="skip content CRC32 (layout/metadata audit only)")
    ap.add_argument("--sectors", type=int, default=0,
                    help="override eMMC sector count for the sls13n geometry "
                         f"check (default {IHU30_SECTORS} for IHU-3.0)")
    ap.add_argument("--part-mib", type=int, default=IHU30_PART_MIB,
                    help="part size for the sls13n geometry check (8..2048)")
    ap.add_argument("--nor-bytes", type=int, default=0,
                    help="expected nor-full.bin size - DEVICE-sized, not a format "
                         f"constant (3.0 = {8 * 1024 * 1024}, 3.2 DRF1 = 12582912; "
                         "default 0 = IHU-3.0 value + warn on other tags)")
    args = ap.parse_args()

    d = args.capture_dir
    if not d.is_dir():
        print(f"[FAIL] not a directory: {d}", file=sys.stderr)
        return 2
    if not 8 <= args.part_mib <= 2048:
        print("[FAIL] --part-mib must be 8..2048 (their CLI gate)", file=sys.stderr)
        return 2

    profile = args.profile
    if profile == "auto":
        profile = "sls13n" if (d / MANIFEST).is_file() else "sensusprobe"
    print(f"== m3_parity_check: {d}  profile={profile}  "
          f"hash={'on' if args.hash else 'off'} ==")
    if profile == "sls13n":
        check_sls13n(d, args)
    else:
        check_sensusprobe(d, args)
    print(f"== verdict: {ok_n} ok, {warn_n} warn, {fail_n} fail -> "
          f"{'PASS' if fail_n == 0 else 'FAIL'} ==")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
