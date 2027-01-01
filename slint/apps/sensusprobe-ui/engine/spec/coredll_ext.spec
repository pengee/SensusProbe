@dll COREDLL.dll
# App-local coredll extension for the vendored capture engine. The kit's own
# coredll.spec (submodule - never edited from this repo) carries the base set;
# ihu-genimports.py (kit tool) runs on THIS file into build/ext, producing
# imports_coredll_ext.h + coredll_ext.lib + libihu_coredll_ext.a with the same
# ihu_x_ thunk lane the SDK uses (no dlltool def-stubs on the IAT path).
# Each entry is a real COREDLL.dll export on WinCE 7 (the production app links
# the same set; see SensusProbe/src for the QZ-proven call sites).
# --- publish rename (cap32_pub_stream: .partial -> final leaf) ---
BOOL MoveFileW(LPCWSTR existing, LPCWSTR newname);
# --- free-space gate (cap32_space_ok) ---
BOOL GetDiskFreeSpaceExW(LPCWSTR path, ULARGE_INTEGER *freeavail, ULARGE_INTEGER *total, ULARGE_INTEGER *freeuser);
# --- UTF-8 narrow conversion (buf.c w2u; CP_UTF8 defined in port/windows.h) ---
int WideCharToMultiByte(UINT cp, DWORD flags, LPCWSTR wstr, int cwch, LPSTR str, int cch, LPCSTR def, BOOL *used);
# --- store/partition identity for the volume id (cap32_glue_vol_id, CE branch;
#     cap32.c hand-declares this too - the #define rewrites that decl to match) ---
BOOL CeGetVolumeInfoW(LPCWSTR root, int level, void *info);
# --- local-time rendering of file timestamps (buf.c fmt_filetime_str) ---
BOOL FileTimeToLocalFileTime(const FILETIME *ft, FILETIME *lft);
BOOL FileTimeToSystemTime(const FILETIME *ft, SYSTEMTIME *st);
# --- heap realloc support (port/engine_libc.c) + session clock (E2 glue) ---
UINT LocalSize(void *h);
void GetLocalTime(SYSTEMTIME *st);
