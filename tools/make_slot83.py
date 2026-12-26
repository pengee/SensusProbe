"""make_slot83.py - build QH: SAME probe software as a FRESH package identity
(0x00000083, new install folder -> can never collide with a locked/dead 0x82
state). Restores pkg exe from the proven QF VBF, derives the 0x83 manifest from
the 0x82 one (UTF-16, no length fields -> safe edits), writes SensusProbe83.vbf
.json and invokes build_vbf.py QH."""
import json
import pathlib
import struct
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent


def extract_exe(vbf_path):
    raw = vbf_path.read_bytes()
    hdr_end = raw.index(b"}") + 1
    pos, blocks = hdr_end, []
    while pos < len(raw):
        start, length = struct.unpack(">II", raw[pos:pos + 8])
        blocks.append((pos + 8, length))
        pos = pos + 8 + length + 2
    off, ln = max(blocks, key=lambda b: b[1])
    exe = raw[off:off + ln]
    assert exe[:2] == b"MZ" and ln > 4096
    return exe


# 1) real software (from QF container, independent of pkg/ control state)
exe = extract_exe(REPO / "deploy" / "SensusProbe-QF.vbf")
(REPO / "pkg" / "SensusProbe.exe").write_bytes(exe)
print(f"staged QF exe -> pkg/SensusProbe.exe ({len(exe)} bytes)")

# 2) manifest for slot 83, distinct visible name
man = (REPO / "pkg" / "ManifestFile.ini").read_bytes().decode("utf-16")
assert "0x00000082" in man and man.count('"SensusProbe"') >= 1
t = man.replace("PackageID = 0x00000082", "PackageID = 0x00000083")
t = t.replace('"00000082AA"', '"00000083AA"')
t = t.replace('"SensusProbe"', '"SensusProbe B"')
(REPO / "pkg" / "ManifestFile-083.ini").write_bytes(b"\xff\xfe" + t.encode("utf-16-le"))
print("pkg/ManifestFile-083.ini: PackageID 0x83, PartNumber 00000083AA, name 'SensusProbe B'")

# 3) spec for slot 83
spec = json.loads((REPO / "SensusProbe.vbf.json").read_text())
spec["_comment"] = ("CONTROL/FALLBACK package: identical SensusProbe software under fresh identity "
                    "0x00000083 (new folder -> immune to any 0x82 slot corruption or exe-image lock). "
                    "Tile shows 'SensusProbe B'.")
spec["dest"] = "HDD4\\z\\..\\..\\HDD3\\Qt\\0x00000083\\app\\"
spec["files"][0]["path"] = "pkg/ManifestFile-083.ini"
spec_path = REPO / "SensusProbe83.vbf.json"
spec_path.write_text(json.dumps(spec, indent=2) + "\n")
print("wrote SensusProbe83.vbf.json")

# 4) package as QH
subprocess.run([sys.executable, str(REPO / "tools" / "build_vbf.py"), "QH", str(spec_path)], check=True)
