/* SPDX-License-Identifier: GPL-3.0-only
 * log_msg for the vendored engine, on the PROTOTYPE's truth lane: the app's
 * own host_log (host.cpp -> ihu_log -> tile log, and from there the stick's
 * SensusprobeUi-view.log copy Rust maintains). Production's log.c wrote
 * \Temp\SensusProbe.log + production's SensusProbe-run.txt; the prototype
 * must not impersonate those files (both apps can sit on one stick), and the
 * view-log loop already gives the field the same reconstructability.
 * Engine lines are ASCII (u32s/hex8 renders), so the narrow->wide widening
 * below is exact. */
#include <windows.h>

void host_log(const wchar_t *s);          /* host.cpp, extern "C" */

#define ENG_LOG_MAX 1200

void log_msg(const char *s)
{
    static wchar_t w[ENG_LOG_MAX + 1];    /* worker thread only (cap32 doctrine) */
    int i = 0;
    if (!s) return;
    for (; i < ENG_LOG_MAX && s[i]; i++) w[i] = (wchar_t)(unsigned char)s[i];
    w[i] = 0;
    host_log(w);
}
