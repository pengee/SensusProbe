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

# --- E2 lane batch: census + raw lanes + export (production links the same) ---
# blockdev.c / store.c: geometry + SG raw reads + scratch buffers
BOOL DeviceIoControl(HANDLE dev, DWORD code, void *in, DWORD incb, void *out, DWORD outcb, DWORD *got, void *ovl);
void *VirtualAlloc(void *addr, SIZE_T size, DWORD alloc, DWORD protect);
BOOL VirtualFree(void *addr, SIZE_T size, DWORD free_type);
# flash.c: survey a memory region's state
SIZE_T VirtualQuery(LPCVOID addr, MEMORY_BASIC_INFORMATION *mbi, SIZE_T len);
# osinfo.c
void GetSystemInfo(SYSTEM_INFO *si);
BOOL GetVersionExW(OSVERSIONINFOW *osvi);
void GlobalMemoryStatus(MEMORYSTATUS *ms);
# volumes.c / capture.c: UTC stamp folders, free space (cap32 gate above too)
void GetSystemTime(SYSTEMTIME *st);
# apisurface.c / store.c / nor.c: resolve the dynamic-API DLLs
HMODULE GetModuleHandleW(LPCWSTR name);
HANDLE LoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags);
# registry.c / forensics.c
LSTATUS RegEnumKeyExW(HKEY key, DWORD idx, LPWSTR name, DWORD *nch, DWORD *res, LPWSTR cls, DWORD *clsch, FILETIME *ft);
LSTATUS RegEnumValueW(HKEY key, DWORD idx, LPWSTR name, DWORD *nch, DWORD *res, DWORD *type, BYTE *data, DWORD *cb);
BOOL RemoveDirectoryW(LPCWSTR path);
# worker/UI sharing (probe.c doctrine)
LONG InterlockedExchange(volatile LONG *target, LONG value);
LONG InterlockedCompareExchange(volatile LONG *target, LONG value, LONG cmp);
LONG InterlockedIncrement(volatile LONG *target);
