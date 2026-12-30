/* SPDX-License-Identifier: MIT
 * Writes down why the program fails: a wrong address, a wrong instruction. Without this the log just stops.
 *
 *   [crash] error c0000005: reads 00000024, at 00012f4e, called from 40001235, stack 03fffe10; ihu_main at 00011a01; memory in use 61 %; version 0.1.10-beta
 *   [crash] at sensusprobeui.exe+2f4e, called from Qt5Core.dll+1234
 *   [crash] perhaps through sensusprobeui.exe+3a11, Qt5Gui.dll+5500
 *
 * coredll calls failed() before anybody else sees the error, also for one that the unit's own code expects and mends, so a [crash] line need not be
 * the end. It changes nothing: the error goes its way. The first line is on the disk before anything else is tried. Which DLLs there are is asked only
 * then: no app calls toolhelp.dll at a normal start. The values in the registers are left out: they could be private.
 * build/<app>.map tells which function an address in our own program is: base 10000 + the number behind the "+". */
#include "log.h"
typedef struct { DWORD code, flags; void *next, *address; DWORD count, info[15]; } record;                    /* EXCEPTION_RECORD */
typedef struct { DWORD flags, r[13], sp, lr, pc, psr; } context;                                              /* the first part of CONTEXT on ARM */
typedef struct { DWORD size, id, process, used, used_here, base, bytes; HANDLE module; wchar_t name[260], path[260]; DWORD flags; } entry;       /* MODULEENTRY32 */
typedef char entry_size[sizeof(entry) == 1076 ? 1 : -1];
enum { MOST_MODULES = 160, STACK_OVERFLOW = (int)0xC00000FD };

static struct { DWORD base, bytes; wchar_t name[28]; } module[MOST_MODULES];
static int modules, inside;
static const wchar_t *version;
static DWORD stack_top;                                  /* of the thread of the window */
static HANDLE (*snapshot)(DWORD, DWORD);
static int (*first)(HANDLE, entry *), (*next)(HANDLE, entry *), (*done)(HANDLE);
static void (*memory)(DWORD *);

static void ask_modules(void)
{
  static entry e;                                        /* nothing large on a stack that may be full */
  if (!snapshot || !first || !next) return;
  HANDLE h = snapshot(8 /* TH32CS_SNAPMODULE */, 0);
  if (!h || h == INVALID_HANDLE_VALUE) return;
  e.size = sizeof e;
  modules = 0;
  if (first(h, &e)) do {
    int i = 0;
    for (; e.name[i] && i < 27; i++) module[modules].name[i] = e.name[i];
    module[modules].name[i] = 0;
    module[modules].base = e.base;
    module[modules].bytes = e.bytes;
    e.size = sizeof e;
  } while (++modules < MOST_MODULES && next(h, &e));
  if (done) done(h);
}

static int place(wchar_t *to, DWORD a)                   /* 1: in one of the modules */
{
  for (int i = 0; i < modules; i++) if (a - module[i].base < module[i].bytes) { wsprintfW(to, L"%s+%x", module[i].name, a - module[i].base); return 1; }
  wsprintfW(to, L"%08x", a);
  return 0;
}

static wchar_t w[512];                                   /* not on a stack that may be full */

static void first_line(const record *e, const context *c)
{
  DWORD m[8] = { sizeof m };
  const wchar_t *what = L"stopped";
  if (e->code == 0xC0000005 && e->count > 1) what = e->info[1] == c->pc ? L"runs" : e->info[0] ? L"writes" : L"reads";
  if (memory) memory(m);
  wsprintfW(w, L"[crash] error %08x: %s %08x, at %08x, called from %08x, stack %08x; ihu_main at %08x; memory in use %u %%; version %s\r\n",
            e->code, what, e->count > 1 ? e->info[1] : 0, c->pc, c->lr, c->sp, (DWORD)ihu_main & ~1u, m[1], version);
  log_urgent(w);
}

static int details(const record *e, const context *c)    /* 1: there are some */
{
  static wchar_t a[48], b[48];
  DWORD self = (DWORD)ihu_main & ~1u;
  ask_modules();
  if (!modules) return 0;
  place(a, c->pc);
  place(b, c->lr);
  wsprintfW(w, L"[crash] at %s, called from %s\r\n", a, b);
  log_urgent(w);
  if (e->code == (DWORD)STACK_OVERFLOW || !c->sp || c->sp & 3) return 1;
  /* What looks like a way back into code. The window's own stack is there up to its top; of another one only this page is sure to be. */
  DWORD end = stack_top - c->sp < 0x10000 ? stack_top : (c->sp | 0xFFF) + 1;
  int n = 0, o;
  wsprintfW(w, L"[crash] perhaps through");
  for (o = 0; w[o]; o++) {}
  for (const DWORD *p = (const DWORD *)c->sp; (DWORD)p < end && n < 12; p++) {
    if (*p - (self & ~0xFFFFu) < 0x1000000 && !(*p & 1)) continue;      /* our program is Thumb code, whose ways back are odd */
    if (*p == c->lr || !place(a, *p)) continue;
    wsprintfW(w + o, L"%s %s", n++ ? L"," : L"", a);
    while (w[o]) o++;
  }
  w[o++] = L'\r'; w[o++] = L'\n'; w[o] = 0;
  if (n) log_urgent(w);
  return 1;
}

/* The unit's own code may try a wrong address again and again and mend it. Each place is written down once: many of them must neither fill the log nor
 * hide the error that ends the app. */
static int seen(DWORD pc, DWORD lr)
{
  static struct { DWORD pc, lr; } known[32];
  static unsigned count;
  for (unsigned i = 0; i < 32 && i < count; i++) if (known[i].pc == pc && known[i].lr == lr) return 1;
  known[count % 32].pc = pc;
  known[count++ % 32].lr = lr;
  return 0;
}

static LONG failed(void **what)
{
  static volatile DWORD reporting;                       /* where the stack of the thread is that has `inside` */
  const record *e = what[0];
  const context *c = what[1];
  DWORD here = (DWORD)__builtin_frame_address(0);
  if (e->code >> 31 == 0 || e->code & 0x20000000) return 0;              /* no error; or a program's own signal, as C++ uses */
  for (int i = 0; __atomic_exchange_n(&inside, 1, __ATOMIC_ACQUIRE); i++) {
    if (reporting - here < 0x8000) return 0;             /* further down the same stack: the report itself has failed */
    if (i == 300) return 0;
    Sleep(10);                                           /* another thread reports. Going on would end the program under its hands */
  }
  reporting = here;
  if (!seen(c->pc, c->lr)) {
    int room = e->code != (DWORD)STACK_OVERFLOW;         /* the copy needs some of the stack */
    first_line(e, c);
    if (room) log_to_sticks();                           /* at once: what follows may fail or never end */
    if (details(e, c) && room) log_to_sticks();
  }
  reporting = 0;
  __atomic_store_n(&inside, 0, __ATOMIC_RELEASE);
  return 0;                                              /* EXCEPTION_CONTINUE_SEARCH */
}

void crash_watch(const wchar_t *app_version)
{
  version = app_version;
  HANDLE core = LoadLibraryW(L"coredll.dll"), tool = LoadLibraryW(L"toolhelp.dll");
  void *(*add)(DWORD, void *) = core ? (void *(*)(DWORD, void *))GetProcAddressW(core, L"AddVectoredExceptionHandler") : 0;
  stack_top = ((DWORD)__builtin_frame_address(0) | 0xFFF) + 1;             /* that page is sure to be there */
  if (core) memory = (void (*)(DWORD *))GetProcAddressW(core, L"GlobalMemoryStatus");
  if (tool) {
    snapshot = (HANDLE (*)(DWORD, DWORD))GetProcAddressW(tool, L"CreateToolhelp32Snapshot");
    first = (int (*)(HANDLE, entry *))GetProcAddressW(tool, L"Module32First");
    next = (int (*)(HANDLE, entry *))GetProcAddressW(tool, L"Module32Next");
    done = (int (*)(HANDLE))GetProcAddressW(tool, L"CloseToolhelp32Snapshot");
  }
  if (!add || !add(1, (void *)failed)) ihu_log(L"[crash] this unit does not tell of errors");
}
