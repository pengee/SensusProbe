"""make_control.py QG: rebuild a VBF using the EXACT exe from a proven-good VBF
(controls for any content-side trigger: extracts QD's exe, repacks as new ver).
Usage: python tools/make_control.py <source_ver> <new_ver>   e.g. QD QG"""
import pathlib
import struct
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent

src_ver, new_ver = sys.argv[1].upper(), sys.argv[2].upper()
vbf = REPO / "deploy" / f"SensusProbe-{src_ver}.vbf"
raw = vbf.read_bytes()

# walk blocks; the largest one is the exe
hdr_end = raw.index(b"}") + 1
pos, blocks = hdr_end, []
while pos < len(raw):
    start, length = struct.unpack(">II", raw[pos:pos + 8])
    blocks.append((pos + 8, length))
    pos = pos + 8 + length + 2
off, ln = max(blocks, key=lambda b: b[1])
exe = raw[off:off + ln]
assert exe[:2] == b"MZ", "largest block is not a PE"
assert ln > 4096

pkg_exe = REPO / "pkg" / "SensusProbe.exe"
pkg_exe.write_bytes(exe)
print(f"staged {src_ver} exe from VBF -> pkg/SensusProbe.exe ({ln} bytes)")

subprocess.run([sys.executable, str(REPO / "tools" / "build_vbf.py"), new_ver], check=True)

# verify the control artifact carries the same exe bytes
new_raw = (REPO / "deploy" / f"SensusProbe-{new_ver}.vbf").read_bytes()
h2 = new_raw.index(b"}") + 1
pos2, blocks2 = h2, []
while pos2 < len(new_raw):
    s2, l2 = struct.unpack(">II", new_raw[pos2:pos2 + 8])
    blocks2.append((pos2 + 8, l2))
    pos2 = pos2 + 8 + l2 + 2
off2, ln2 = max(blocks2, key=lambda b: b[1])
print("control exe identical to source:", new_raw[off2:off2 + ln2] == exe)
