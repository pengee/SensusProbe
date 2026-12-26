"""C1 mechanical conversion: every append-site that passed FULL buffer capacity as
lstrcpyn cch (which zero-filled/overflowed past dst+used) -> wcatW/catA, which take
the total size and clamp to remaining internally. The CAP expressions at these sites
were already the buffers' declared sizes, so the conversion is 1:1 mechanical."""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent / "src"

wide = re.compile(r"lstrcpynW\((\w+) \+ lstrlenW\(\1\), (.*?), ([^,)]+)\)")
narrow = re.compile(r"lstrcpynA\((\w+) \+ strlen\(\1\), (.*?), (\(int\)\(sizeof\(\1\)\)|sizeof\(\1\)|\d+)\)")

total = 0
for f in sorted(ROOT.glob("*.c")):
    t = f.read_text()
    t2, n1 = wide.subn(lambda m: "wcatW(%s, %s, %s)" % (m.group(1), m.group(3), m.group(2)), t)
    t2, n2 = narrow.subn(lambda m: "catA(%s, %s, %s)" % (m.group(1), m.group(3).replace("(int)", ""), m.group(2)), t2)
    if n1 + n2:
        f.write_text(t2)
        total += n1 + n2
        print(f"{f.name}: {n1} wide + {n2} narrow converted")

print("total:", total)

# residual check: any remaining append-with-offset at all in src/*.c
res = 0
for f in sorted(ROOT.glob("*.c")):
    t = f.read_text()
    for m in re.finditer(r"lstrcpyn[AW]\((\w+) \+ (?:lstrlenW|strlen)\(\1\)[^;]*;", t):
        print("RESIDUAL:", f.name, m.group(0)[:100])
        res += 1
sys.exit(1 if res else 0)
