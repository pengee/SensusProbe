import pathlib
import re

p = pathlib.Path(__file__).resolve().parent.parent / "src" / "main.cpp"
t = p.read_text()
for name in ["glGetString", "eglGetCurrentDisplay", "eglQueryString"]:
    t = t.replace('GetProcAddress(mod, "' + name + '")', 'GetProcAddress(mod, L"' + name + '")')
    t = t.replace('GetProcAddress(egl, "' + name + '")', 'GetProcAddress(egl, L"' + name + '")')
t = re.sub(r"(?<![A-Za-z_])lstrcpynW\(", "ncpyw(", t)
t = re.sub(r"(?<![A-Za-z_])lstrcpynA\(", "ncpy(", t)
p.write_text(t)
print("remaining lstrcpyn refs:", t.count("lstrcpyn"),
      "| narrow GetProcAddress:", len(re.findall(r'GetProcAddress\(\w+, [^L"]*"', t)))
