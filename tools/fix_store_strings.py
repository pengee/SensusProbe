"""one-shot: store.c -> local string helpers (trimmed CE coredll lacks lstrcpyA/lstrcatA/lstrcmpA)"""
import pathlib
import re

p = pathlib.Path("src/store.c")
t = p.read_text(encoding="utf-8")

helper = """
/* CE7 trimmed coredll.lib lacks lstrcpyA/lstrcatA/lstrcmpA - local helpers
 * with the C1-safe contract (cch = remaining capacity at dst) */
static void sappW(WCHAR *d, int cap, const WCHAR *s)
{
    int l = (int)lstrlenW(d), k = 0;
    while (s[k] && l < cap - 1) d[l++] = s[k++];
    d[l] = 0;
}
static void scpy(char *d, int n, const char *s) { lstrcpynA(d, s, n); }
static void sapp(char *d, int n, const char *s)
{
    int l = (int)strlen(d);
    if (l < n - 1) lstrcpynA(d + l, s, n - l);
}
static int seq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

static void *sres(HMODULE hApi"""
t = t.replace("\nstatic void *sres(HMODULE hApi", helper, 1)

t = t.replace('lstrcmpA(eq, "level") == 0', 'seq(eq, "level") == 0')
t = t.replace('lstrcmpA(eq, "nostore") == 0', 'seq(eq, "nostore") == 0')
t = re.sub(r'lstrcatA\(msg, (".*?")\);', r'sapp(msg, (int)sizeof(msg), \1);', t)
t = re.sub(r'lstrcpyA\((msg|b), (".*?")\);', r'scpy(\1, (int)sizeof(\1), \2);', t)
t = t.replace("lstrcpyW(wpath, path);", "lstrcpynW(wpath, path, (int)(sizeof(wpath) / sizeof(WCHAR)));")
t = re.sub(r"lstrcatW\(wpath, (num|L\"[^\"]*\"|path)\);", r"sappW(wpath, (int)(sizeof(wpath) / sizeof(WCHAR)), \1);", t)

p.write_text(t, encoding="utf-8")
bad = [ln for ln in t.splitlines() if re.search(r"\bl(strcpyA|strcatA|strcmpA)\b", ln)]
print("leftover A-string refs:", len(bad))
for b in bad:
    print("  ", b.strip())
