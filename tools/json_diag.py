"""Diagnose why an exported inventory.json is invalid; check escaping coverage."""
import re
import sys
from collections import Counter

path = sys.argv[1] if len(sys.argv) > 1 else "inventory.json"
t = open(path, encoding="utf-8", errors="replace").read()

print("around char 1027:")
print(repr(t[960:1140]))

bad = re.findall(r"\\(?![\"\\/bfnrtu])", t)
print("invalid escapes:", Counter(bad).most_common(12))
print("total bad:", len(bad))

# control chars inside the JSON text (raw, unescaped)
ctrl = re.findall(r"[\x00-\x1f]", t)
print("raw control chars:", Counter(ctrl).most_common(8))
