/* graphics.c - spec 4.3a: GPU generation census + live EGL/GL strings
 * (captured by the GUI thread via probe_set_gl before the worker runs)
 * + projection-stack file census (future fullscreen-AA evidence). */
#include "sp.h"
#include <string.h>

static char g_gl[4][2048];   /* vendor, renderer, version, extensions */
static char g_egl[3][2048];  /* version, client_apis, extensions */

void probe_set_gl(const char *gl[4], const char *egl[3])
{
    int i;
    for (i = 0; i < 4; i++) lstrcpynA(g_gl[i], gl[i] ? gl[i] : "", 2048);
    for (i = 0; i < 3; i++) lstrcpynA(g_egl[i], egl[i] ? egl[i] : "", 2048);
}

static const WCHAR *kGenDlls[] = { L"DDI_SGX.dll", L"DDI_RGX.dll" };
static const WCHAR *kProjFiles[] = {
    L"DiPO.exe", L"DipoClient.dll", L"AndroidAuto.exe", L"DipoSourceFilter.dll",
    L"DecoderFilterH264.dll", L"DTDVideoRenderer.dll", L"HMIManager.exe",
    L"layoutCreators.dat"
};
static const WCHAR *kDirs[] = { L"\\Windows", L"\\SD2\\APL" };

void step_graphics(void)
{
    int i, d;

    rep_section("gpu_live");
    rep_s("gl_vendor", g_gl[0]);
    rep_s("gl_renderer", g_gl[1]);
    rep_s("gl_version", g_gl[2]);
    /* extensions can be long: truncate, presence is the finding */
    rep_s("gl_extensions", g_gl[3]);
    rep_s("egl_version", g_egl[0]);
    rep_s("egl_client_apis", g_egl[1]);
    rep_s("egl_extensions", g_egl[2]);

    rep_section("gpu_generation_census");
    for (i = 0; i < 2; i++) {
        for (d = 0; d < 2; d++) {
            WCHAR path[MAX_PATH];
            DWORD a;
            char key[96], u[64], du[40];
            lstrcpynW(path, kDirs[d], MAX_PATH);
            wcatW(path, MAX_PATH, L"\\");
            wcatW(path, MAX_PATH, kGenDlls[i]);
            a = GetFileAttributesW(path);
            if (a == INVALID_FILE_ATTRIBUTES) continue;
            w2u(kGenDlls[i], u, (int)sizeof(u));
            w2u(kDirs[d], du, (int)sizeof(du));
            lstrcpynA(key, "present_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), du, (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), "/", (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
            rep_ok(key, 1);
        }
    }

    rep_section("projection_census");
    for (i = 0; i < (int)(sizeof(kProjFiles) / sizeof(kProjFiles[0])); i++) {
        for (d = 0; d < 2; d++) {
            WCHAR path[MAX_PATH];
            WIN32_FIND_DATAW fd;
            HANDLE h;
            char key[140], u[80], du[40];
            lstrcpynW(path, kDirs[d], MAX_PATH);
            wcatW(path, MAX_PATH, L"\\");
            wcatW(path, MAX_PATH, kProjFiles[i]);
            h = FindFirstFileW(path, &fd);
            if (h == INVALID_HANDLE_VALUE) continue;
            FindClose(h);
            w2u(kProjFiles[i], u, (int)sizeof(u));
            w2u(kDirs[d], du, (int)sizeof(du));
            lstrcpynA(key, "found_", (int)sizeof(key));
            lstrcpynA(key + strlen(key), du, (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), "/", (int)(sizeof(key) - strlen(key)));
            lstrcpynA(key + strlen(key), u, (int)(sizeof(key) - strlen(key)));
            {
                char t[24];
                fmt_filetime_str(&fd.ftLastWriteTime, t, (int)sizeof(t));
                rep_s(key, t);
            }
            {
                char k2[160];
                lstrcpynA(k2, "bytes_", (int)sizeof(k2));
                lstrcpynA(k2 + strlen(k2), du, (int)(sizeof(k2) - strlen(k2)));
                lstrcpynA(k2 + strlen(k2), "/", (int)(sizeof(k2) - strlen(k2)));
                lstrcpynA(k2 + strlen(k2), u, (int)(sizeof(k2) - strlen(k2)));
                rep_ll(k2, (LONGLONG)fd.nFileSizeLow | ((LONGLONG)fd.nFileSizeHigh << 32));
            }
        }
    }
}
