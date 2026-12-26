# build_vbf.py — package pkg/ into a USB-installable DATA/CDDB VBF via vbf-usb-pack.
# Usage:  python tools/build_vbf.py <sw_version> [spec.json]   (default spec: SensusProbe.vbf.json)
# Writes deploy/SensusProbe-<ver>.vbf + .sha256, after inspecting.
import hashlib
import json
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
PACKER = REPO.parent / "vbf-usb-pack" / "vbf_pack.py"
LEDGER = REPO / "VERSIONS.md"
DEPLOY = REPO / "deploy"

if len(sys.argv) < 2 or len(sys.argv) > 3 or len(sys.argv[1]) != 2:
    sys.exit("usage: build_vbf.py <2-char sw_version> [spec.json]")
SPEC = (pathlib.Path(sys.argv[2]) if len(sys.argv) == 3
        else REPO / "SensusProbe.vbf.json").resolve()

ver = sys.argv[1].upper()

# version ledger rule: never reuse
if LEDGER.exists() and f"| {ver} |" in LEDGER.read_text():
    sys.exit(f"sw_version {ver} already used — see VERSIONS.md (install would be silently skipped)")

spec = json.loads(SPEC.read_text())
spec["version"] = ver
SPEC.write_text(json.dumps(spec, indent=2) + "\n")  # paths in spec are relative to repo root

DEPLOY.mkdir(exist_ok=True)
# output stem follows the spec name: SensusProbe.vbf.json -> SensusProbe-QH.vbf,
# SensusProbe83.vbf.json -> SensusProbe83-QH.vbf (field-distinguishable sticks)
stem = SPEC.name[:-len(".vbf.json")] if SPEC.name.endswith(".vbf.json") else SPEC.stem
out = DEPLOY / f"{stem}-{ver}.vbf"
subprocess.run([sys.executable, str(PACKER), "pack", "-c", str(SPEC), "-o", str(out)], check=True)
subprocess.run([sys.executable, str(PACKER), "inspect", str(out)], check=True)
digest = hashlib.sha256(out.read_bytes()).hexdigest()
out.with_suffix(".vbf.sha256").write_text(f"{digest}  {out.name}\n")

with LEDGER.open("a", encoding="utf-8") as f:
    # defensive: never glue our row onto a file lacking a final newline
    # (root cause of the QK merged-row mess, 2026-12-26)
    if LEDGER.stat().st_size and LEDGER.read_bytes()[-1:] != b"\n":
        f.write("\n")
    f.write(f"| {ver} | {out.name} | {digest} | (fill: date, contents) |\n")
print(f"\nOK: {out.name}  sha256={digest}\nNext: copy single VBF to FAT32 stick root, flush/eject/re-insert, re-hash vs source.")
