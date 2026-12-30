/* SPDX-License-Identifier: MIT
 * log.c: the log, in the folder that the homebrew apps of a unit share. The same for every app here. */
#pragma once
#include <ihu/ihu.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Once, at the start. base: "\HDD3\Qt\0x00000086\"; app: letters and digits, never to be changed; program: view, or held for guard.h */
void log_start(const wchar_t *base, const wchar_t *app, const wchar_t *program);
/* One line, from any thread; %d %u %x %s %%. Nothing private: other apps can read it and may send it on. */
void app_log(const wchar_t *format, ...);
void log_to_sticks(void);                                /* now, all of it */
void log_news(void);                                     /* every ten seconds: all of it to a new stick, then only what the log has grown by */
void log_drop_held(void);
void log_urgent(const wchar_t *line);                    /* for crash.c: a whole line with its end, even if another thread never ends its own */
/* Which unit this is, by the display driver in its Windows: an IHU 3.0 has an R-Car H1 with SGX graphics, a 3.2 an R-Car H2 with RGX
 * (the way Homebrew tells them, from its docs). A 3.1 is taken to be of the 3.2's kind; nobody has looked at one. log_start writes it down. */
enum { UNIT_UNKNOWN = 0, UNIT_30 = 30, UNIT_32 = 32 };
int unit_kind(void);                                     /* from any thread, after log_start */
/* May the app call what was only read in the firmware of a 3.2 (car signals, the sound's owner, the night setting)? Yes on a unit of that
 * kind, and elsewhere once the user has said so: unit_allow keeps that word in data\car-calls, and takes it back with 0. */
int unit_car_calls(void);
int unit_allow(int on);                                  /* 0: the word could not be kept */
void crash_watch(const wchar_t *version);                /* crash.c, once, after log_start: from then on an error of the program is written down */
#ifdef __cplusplus
}
#endif
#define ihu_log app_log                                  /* the SDK's own knows neither runs nor a largest size */
