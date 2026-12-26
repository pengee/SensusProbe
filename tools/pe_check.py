"""PE sanity check for CE7 ARM artifacts: machine, subsystem, imported DLLs."""
import pathlib
import struct
import sys

path = pathlib.Path(sys.argv[1])
b = path.read_bytes()
pe = struct.unpack_from("<I", b, 0x3C)[0]
mach, nsec = struct.unpack_from("<HH", b, pe + 4)
opt = pe + 24
magic, = struct.unpack_from("<H", b, opt)
subsys, = struct.unpack_from("<H", b, opt + 68)
size_of_opt, = struct.unpack_from("<H", b, pe + 20)
sec_base = opt + size_of_opt

secs = []
for i in range(nsec):
    o = sec_base + i * 40
    vsize, va, rawsz, praw = struct.unpack_from("<4I", b, o + 8)
    secs.append((va, vsize, praw, rawsz))


def r2o(rva):
    for va, vsize, praw, rawsz in secs:
        if va <= rva < va + max(vsize, rawsz):
            return praw + (rva - va)
    raise ValueError(f"rva {rva:#x} not mapped")


desc = 16 if magic == 0x10B else 16
dir_rva, dir_sz = struct.unpack_from("<2I", b, opt + 104 if magic == 0x10B else opt + 120)
o = r2o(dir_rva)
dlls = []
while o is not None:
    name_rva, = struct.unpack_from("<I", b, o)
    if not name_rva:
        break
    s = b[r2o(name_rva):]
    dlls.append(s[: s.index(0)].decode(errors="replace"))
    o += 20

mach_name = {0x01C2: "THUMB", 0x01C0: "ARM", 0x8664: "AMD64", 0x14C: "I386"}.get(mach, "?")
print(f"{path.name}: machine 0x{mach:04X} ({mach_name}) | subsystem {subsys} "
      f"({'WINDOWS_CE_GUI ok' if subsys == 9 else 'EXPECTED 9'}) | PE{'32+' if magic == 0x20B else '32'} "
      f"| {len(b)} bytes")
print("imports:", ", ".join(dlls))
ok = mach == 0x1C2 and subsys == 9
print("VERDICT:", "CE7 Thumb-2 GUI exe ok" if ok else "UNEXPECTED")
sys.exit(0 if ok else 1)
