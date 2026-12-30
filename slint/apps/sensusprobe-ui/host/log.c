/* SPDX-License-Identifier: MIT
 * The log. Where it goes and what it looks like is a convention of aaayd's apps (docs/logging.md in SPAppstore), so that one app can show or send the
 * logs of all; this code is written anew.
 *
 *   \HDD3\homebrew\logs\<App>\view.log      this run, or the end of it: after 512 KB a new file is begun
 *   \HDD3\homebrew\logs\<App>\view.1.log    the one before, and so on to view.9.log
 *
 * If that folder cannot be used, the same files are in the app's own data folder. Without a disk there is no log, and the app goes on.
 * There is no console in a car: a USB stick, which the unit shows as a folder \UH<number>, gets a copy of the last two files, and from then on what
 * is new in this run's. */
#include "log.h"
enum { OLD = 9, MOST = 512 * 1024 };

static HANDLE file = INVALID_HANDLE_VALUE;
static DWORD size;
static wchar_t folder[300], stem[320];                   /* with "\" at the end; and with the program's name after it */
static const wchar_t *name;
static int busy, runs;                                  /* runs: files begun */

static void *core(const wchar_t *what)                   /* OpenIHU's import list lacks these */
{
  HANDLE dll = LoadLibraryW(L"coredll.dll");
  return dll ? (void *)GetProcAddressW(dll, what) : 0;
}

/* Bytes begin to end of one file into another, which is made anew, or has them put at its end if it holds just the `begin` bytes before them. How far it got */
static DWORD copy_part(const wchar_t *from, const wchar_t *to, DWORD begin, DWORD end)
{
  BYTE buf[2048];                                        /* not static: a panic may come from a second thread */
  DWORD n = 0, put = 0, at = begin;
  HANDLE out = INVALID_HANDLE_VALUE;
  HANDLE in = CreateFileW(from, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (in == INVALID_HANDLE_VALUE) return 0;
  if (begin) {
    out = CreateFileW(to, GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
    if (out != INVALID_HANDLE_VALUE && GetFileSize(out, 0) != begin) { CloseHandle(out); out = INVALID_HANDLE_VALUE; }   /* another stick in its place, or a write that failed */
    if (out == INVALID_HANDLE_VALUE) at = 0;
  }
  if (out == INVALID_HANDLE_VALUE) out = CreateFileW(to, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if (out != INVALID_HANDLE_VALUE) {
    SetFilePointer(in, (LONG)at, 0, 0 /* FILE_BEGIN */);
    SetFilePointer(out, 0, 0, 2 /* FILE_END */);
    while (at < end && ReadFile(in, buf, end - at < sizeof buf ? end - at : sizeof buf, &n, 0) && n && WriteFile(out, buf, n, &put, 0)) at += n;
    CloseHandle(out);
  }
  CloseHandle(in);
  return at;
}

static void path_of(wchar_t *to, int old) { if (old) wsprintfW(to, L"%s.%d.log", stem, old); else wsprintfW(to, L"%s.log", stem); }

/* Moves each file one number up and begins a new one. One that somebody reads at this moment cannot be moved: then this run goes to its end. */
static int begin(void)
{
  wchar_t from[340], to[340];
  path_of(from, 0);
  HANDLE f = CreateFileW(from, GENERIC_WRITE, 0, 0, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, 0);
  if (f != INVALID_HANDLE_VALUE) {                       /* it is there, and nobody else has it open */
    CloseHandle(f);
    int (*move)(const wchar_t *, const wchar_t *) = (int (*)(const wchar_t *, const wchar_t *))core(L"MoveFileW");
    path_of(to, OLD);
    if (move) DeleteFileW(to);
    for (int i = OLD; move && i > 0; i--) {
      path_of(from, i - 1);
      path_of(to, i);
      move(from, to);
    }
  }
  path_of(to, 0);
  file = CreateFileW(to, GENERIC_WRITE, FILE_SHARE_READ, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
  if (file == INVALID_HANDLE_VALUE) return 0;
  SetFilePointer(file, 0, 0, 2 /* FILE_END */);
  runs++;
  size = 0;                                              /* what this program has written: a file that cannot be moved is not tried again at every line */
  return 1;
}

static void put_line(const wchar_t *w, int n)
{
  char a[560];
  DWORD put = 0;
  for (int i = 0; i < n; i++) a[i] = w[i] < 128 ? (char)w[i] : '?';
  while (__atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE)) Sleep(1);
  if (file != INVALID_HANDLE_VALUE && size > MOST) { CloseHandle(file); file = INVALID_HANDLE_VALUE; begin(); }
  if (file != INVALID_HANDLE_VALUE) {
    WriteFile(file, a, (DWORD)n, &put, 0);
    FlushFileBuffers(file);                              /* the unit may lose its power at any time */
    size += put;
  }
  __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
}

void log_urgent(const wchar_t *w)
{
  static char a[560];                                    /* the stack may be full. One caller at a time */
  DWORD put = 0;
  int n = 0, ours = 0;
  OutputDebugStringW(w);
  for (; w[n] && n < 559; n++) a[n] = w[n] < 128 ? (char)w[n] : '?';
  for (int i = 0; i < 500 && !(ours = !__atomic_exchange_n(&busy, 1, __ATOMIC_ACQUIRE)); i++) Sleep(1);       /* the thread that has it may be the one that failed */
  HANDLE f = file;
  if (f != INVALID_HANDLE_VALUE && WriteFile(f, a, (DWORD)n, &put, 0)) { FlushFileBuffers(f); size += put; }
  if (!put && stem[0]) {                                 /* the other thread is between two files, or stuck there */
    static wchar_t path[340];
    path_of(path, 0);
    f = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f != INVALID_HANDLE_VALUE) { SetFilePointer(f, 0, 0, 2 /* FILE_END */); WriteFile(f, a, (DWORD)n, &put, 0); FlushFileBuffers(f); CloseHandle(f); }
  }
  if (ours) __atomic_store_n(&busy, 0, __ATOMIC_RELEASE);
}

/* CE may begin its clock up to three minutes before zero */
static DWORD uptime(void) { DWORD t = GetTickCount(); return t >= (DWORD)-180000 ? 0 : t; }

void app_log(const wchar_t *format, ...)
{
  wchar_t w[540];
  int n = 0, text, most = 520;
  __builtin_va_list ap;
  wsprintfW(w, L"[%u] ", uptime() / 1000);
  while (w[n]) n++;
  text = n;                                              /* the debugger gets the line without the seconds */
  __builtin_va_start(ap, format);
  for (const wchar_t *f = format; *f && n < most; f++) {
    if (*f != L'%') { w[n++] = *f; continue; }
    if (!*++f) break;
    if (*f == L's') {
      const wchar_t *s = __builtin_va_arg(ap, const wchar_t *);
      for (s = s ? s : L"(null)"; *s && n < most; s++) w[n++] = *s;
    } else if (*f == L'd' || *f == L'u' || *f == L'x') {
      wchar_t digits[16];
      int v = __builtin_va_arg(ap, int);
      wsprintfW(digits, *f == L'd' ? L"%d" : *f == L'u' ? L"%u" : L"%x", v);
      for (int i = 0; digits[i] && n < most; i++) w[n++] = digits[i];
    } else w[n++] = *f;
  }
  __builtin_va_end(ap);
  w[n++] = L'\r'; w[n++] = L'\n'; w[n] = 0;
  OutputDebugStringW(w + text);
  put_line(w, n);
}

/* "==== Weather view, 2026-12-26 09:05:07 UTC by the unit's clock, 71 s after the unit started" */
static void first_line(const wchar_t *program)
{
  WORD t[8] = { 0 };                                     /* SYSTEMTIME: year, month, day of the week, day, hour, minute, second */
  wchar_t w[240];
  int n = 0;
  void (*get)(void *) = (void (*)(void *))core(L"GetSystemTime");
  if (get) get(t);
  wsprintfW(w, L"==== %s %s, %04d-%02d-%02d %02d:%02d:%02d UTC by the unit's clock, %u s after the unit started\r\n", name, program,
            t[0], t[1], t[3], t[4], t[5], t[6], uptime() / 1000);
  while (w[n]) n++;
  put_line(w, n);
}

static void unit_look(const wchar_t *base);
void log_start(const wchar_t *base, const wchar_t *app, const wchar_t *program)
{
  name = app;
  if (GetFileAttributesW(L"\\HDD3") != 0xffffffff) {     /* never made: then the drive is not there */
    CreateDirectoryW(L"\\HDD3\\homebrew", 0);
    CreateDirectoryW(L"\\HDD3\\homebrew\\logs", 0);
    wsprintfW(folder, L"\\HDD3\\homebrew\\logs\\%s", app);
    CreateDirectoryW(folder, 0);
    wsprintfW(folder, L"\\HDD3\\homebrew\\logs\\%s\\", app);
    wsprintfW(stem, L"%s%s", folder, program);
    if (begin()) { first_line(program); unit_look(base); return; }
  }
  wsprintfW(folder, L"%sdata\\", base);
  wsprintfW(stem, L"%s%s", folder, program);
  if (begin()) first_line(program);
  unit_look(base);
}

/* ---- which unit ---- */

static int kind, allowed;
static wchar_t word[300];                                /* data\car-calls: the user's word that the calls of a 3.2 may be tried here */
static void unit_look(const wchar_t *base)
{
  int sgx = GetFileAttributesW(L"\\Windows\\DDI_SGX.dll") != 0xffffffff, rgx = GetFileAttributesW(L"\\Windows\\DDI_RGX.dll") != 0xffffffff;
  kind = sgx == rgx ? UNIT_UNKNOWN : sgx ? UNIT_30 : UNIT_32;
  wsprintfW(word, L"%sdata\\car-calls", base);
  allowed = GetFileAttributesW(word) != 0xffffffff;
  app_log(L"[unit] %s (display driver SGX %d, RGX %d)%s", kind == UNIT_30 ? L"IHU 3.0" : kind == UNIT_32 ? L"IHU 3.2, or 3.1" : L"not known", sgx, rgx,
          kind == UNIT_32 ? L"" : allowed ? L"; the user lets it try what was read in a 3.2" : L"; what was only read in a 3.2 is left out");
}
int unit_kind(void) { return kind; }
int unit_car_calls(void) { return kind == UNIT_32 || allowed; }
int unit_allow(int on)
{
  if (!word[0]) return 0;
  if (on) {
    HANDLE f = CreateFileW(word, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0);
    if (f == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(f);
  } else if (!DeleteFileW(word) && GetFileAttributesW(word) != 0xffffffff) return 0;
  allowed = on != 0;
  app_log(L"[unit] the user %s what was read in a 3.2", on ? L"lets it try" : L"leaves out");
  return 1;
}

void log_drop_held(void)
{
  wchar_t path[340];
  wsprintfW(path, L"%sheld.log", folder);
  DeleteFileW(path);
}

/* ---- USB sticks ---- */

/* The stick gets each byte of this run's log once: writing all of it again every ten seconds held the thread that draws for as long as that took.
 * whole: the files of the runs before too, and this run's from its first byte */
static DWORD sent;                                       /* how much of view.log the sticks have */
static int sent_run;
static void to_sticks(int whole)
{
  static const wchar_t *const FILES[][2] = { { L"view", L"" }, { L"view.1", L"-before" }, { L"held", L"-held" } };   /* held: only there after guard.h has held the app back */
  WIN32_FIND_DATAW fd;
  wchar_t from[340], to[340];
  DWORD most = 0;
  int run = runs;                                        /* before the copy: a file begun meanwhile is seen at the next */
  HANDLE h = FindFirstFileW(L"\\UH*", &fd);
  if (h == INVALID_HANDLE_VALUE) return;
  do for (int i = 0; i < (whole ? 3 : 1); i++) {
    wsprintfW(from, L"%s%s.log", folder, FILES[i][0]);
    wsprintfW(to, L"\\%s\\%s%s.log", fd.cFileName, name, FILES[i][1]);
    DWORD got = copy_part(from, to, whole || i ? 0 : sent, 0xffffffff);
    if (!i && got > most) most = got;
  } while (FindNextFileW(h, &fd));
  FindClose(h);
  sent = most; sent_run = run;
}

void log_to_sticks(void) { to_sticks(1); }

void log_news(void)                                      /* the stick may come late */
{
  static DWORD last_size, last_sticks;
  WIN32_FIND_DATAW fd;
  DWORD sticks = 0, now = 0;
  HANDLE h = FindFirstFileW(L"\\UH*", &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do for (const wchar_t *c = fd.cFileName; *c; c++) sticks = sticks * 31 + *c; while (FindNextFileW(h, &fd));
    FindClose(h);
  }
  if (sticks) now = size;
  if (sticks && (sticks != last_sticks || runs != sent_run)) to_sticks(1);
  else if (sticks && now != last_size) to_sticks(0);
  last_sticks = sticks; last_size = now;
}
