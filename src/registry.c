/* registry.c - spec 4.6: read-only RegEnum* of Drivers\BuiltIn, Drivers\BlockDevice,
 * Drivers\Active - config-side truth for which driver backs what (N2/N3/E2/E5 context). */
#include "sp.h"
#include <string.h>

static const WCHAR *kRoots[] = {
    L"Drivers\\BuiltIn", L"Drivers\\BlockDevice", L"Drivers\\Active"
};

static void dump_value(HKEY hk, LPCWSTR value, LPBYTE data, DWORD cb, DWORD type, char *keybase)
{
    char key[220];
    lstrcpynA(key, keybase, (int)sizeof(key));
    { char u[80]; w2u(value, u, (int)sizeof(u));
      lstrcpynA(key + strlen(key), ".", (int)(sizeof(key) - strlen(key)));
      lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key))); }

    if ((type == REG_SZ || type == REG_EXPAND_SZ) && data && cb >= 2) {
        rep_w(key, (const WCHAR *)data);
    } else if (type == REG_MULTI_SZ && data && cb >= 2) {
        const WCHAR *p = (const WCHAR *)data;
        Buf b;
        int n = 0;
        buf_init(&b);
        while ((const BYTE *)p < data + cb && *p && n < 6) {
            char u[160];
            w2u(p, u, (int)sizeof(u));
            buf_s(&b, u);
            buf_s(&b, "|");
            p += lstrlenW(p) + 1;
            n++;
        }
        if (b.p) rep_s(key, b.p);
        buf_free(&b);
    } else if (type == REG_DWORD && data && cb >= 4) {
        rep_hex(key, *(const DWORD *)data);
    } else if (data && cb) {
        Buf b; buf_init(&b);
        buf_hex(&b, (const unsigned char *)data, cb > 24 ? 24 : (int)cb);
        if (b.p) rep_s(key, b.p);
        buf_free(&b);
    }
}

static void dump_subkey(const WCHAR *rootpath, const WCHAR *sub)
{
    WCHAR full[2 * MAX_PATH];
    HKEY hk;
    DWORD i;

    lstrcpynW(full, rootpath, 2 * MAX_PATH);
    wcatW(full, 2 * MAX_PATH, L"\\");
    wcatW(full, 2 * MAX_PATH, sub);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, full, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        char key[256], u[220];
        w2u(full, u, (int)sizeof(u));
        lstrcpynA(key, "open_fail ", (int)sizeof(key));
        lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
        rep_note(key);
        return;
    }

    for (i = 0; i < 48; i++) {
        WCHAR name[256];
        BYTE data[1024];
        DWORD nlen = 256, tlen = (DWORD)sizeof(data), type = 0;
        LONG r;
        char base[256], u[220];

        nlen = 256;
        tlen = sizeof(data);
        r = RegEnumValueW(hk, i, name, &nlen, NULL, &type, data, &tlen);
        if (r == ERROR_NO_MORE_ITEMS || r == ERROR_INVALID_INDEX) break;
        if (r != ERROR_SUCCESS) continue;

        w2u(full, u, (int)sizeof(u));
        lstrcpynA(base, u, (int)sizeof(base));
        dump_value(hk, name, data, tlen, type, base);
    }
    RegCloseKey(hk);
}

static void dump_key(const WCHAR *rootpath)
{
    HKEY hk;
    DWORD i;
    int subs = 0;
    char rkey[64], ru[80];

    w2u(rootpath, ru, (int)sizeof(ru));
    lstrcpynA(rkey, "reg_", (int)sizeof(rkey));
    lstrcpynA(rkey + strlen(rkey), ru, (int)(sizeof(rkey) - strlen(rkey)));
    rep_section(rkey);

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, rootpath, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        char key[96];
        lstrcpynA(key, "open_", (int)sizeof(key));
        lstrcpynA(key + strlen(key), ru, (int)(sizeof(key) - strlen(key)));
        rep_err(key, GetLastError());
        return;
    }
    for (i = 0; i < 96; i++) {
        WCHAR sub[256];
        DWORD slen = 256;
        if (RegEnumKeyExW(hk, i, sub, &slen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS)
            break;
        dump_subkey(rootpath, sub);
        subs++;
    }
    RegCloseKey(hk);
    {
        char key[96];
        lstrcpynA(key, "subkey_count_", (int)sizeof(key));
        lstrcpynA(key + strlen(key), ru, (int)(sizeof(key) - strlen(key)));
        rep_i(key, subs);
    }
}

void step_registry(void)
{
    int i;
    log_msg("registry: BuiltIn + BlockDevice + Active");
    for (i = 0; i < (int)(sizeof(kRoots) / sizeof(kRoots[0])); i++) {
        if (InterlockedCompareExchange(&g_cancel, 0, 0)) return;
        dump_key(kRoots[i]);
    }
}
