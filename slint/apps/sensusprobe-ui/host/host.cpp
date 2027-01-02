/* SPDX-License-Identifier: MIT
 * The view program of a tile app on the unit: QtArbiter starts it, it opens a see-through Qt window over the whole
 * screen, answers the HMI, and shows the app's own drawing (src/lib.rs) in the place the HMI gives it.
 *
 * What the HMI expects was learnt from sls13n's sensus-sdk and sensus-capture and from aaayd's SensusDoom; this code is
 * written anew. No Volvo files and no Qt headers are needed to build it. */
#include "qt51.h"
#include "host.h"

void operator delete(void *) noexcept {}                 /* Qt objects here live as long as the process */
void operator delete(void *, unsigned int) noexcept {}

static wchar_t g_dir[260], g_base[260];                  /* "\HDD3\Qt\0x00000086\app\" and the folder above it */
#define LOG_NAME L"SensusprobeUi"                         /* the folder of its logs, and their name on a USB stick */
#include "log.h"
#include "guard.h"
static QString text(const wchar_t *s) { return QString::fromWCharArray((const ushort_t *)s, (int)ihu_wcslen(s)); }

/* ---- IVIExtension.dll, the app's side of the HMI. Loaded while running: where it is missing, the log says so. ---- */

static struct {
  void (*construct)(void *);
  void (*will_done)(const void *, int);
  void (*did_done)(const void *, int);
  void (*full_screen)(const void *);
  void (*describe)(void *, void *name, void *spoken, void *icon, int slider, unsigned, unsigned, unsigned, int);
} ivi;
class SystemUi { public: Layout layout() const; };       /* only to get a method call that returns a struct */
typedef Layout (SystemUi::*LayoutFn)() const;
static LayoutFn ivi_layout;
static void *sysui;
static QQuickView *g_view;                                /* the app's own window (set by ihu_main) */

/* QtVictoriaIF.dll: the SystemUI singleton Volvo's own apps use. The SC car run proved the shell ignores
 * QIVIBuiltInSystemUI::requestFullScreenView on our hand-constructed instance (the sensus-sdk parity report
 * confirmed the shape: that wrapper checks a sender pointer - an unregistered object vanishes silently).
 * GetInstance hands out the session-registered one, and its RequestFullScreenView answers yes/no. */
class CifUi { public: void Initialize(); bool RequestFullScreenView() const; };
typedef void (CifUi::*CifInitFn)();
typedef bool (CifUi::*CifFullFn)() const;
static CifUi *cif;
static CifFullFn cif_full;
static bool cif_ready, cif_tried;
static unsigned full_ask_at;                            /* GetTickCount of the last ask; 0: none pending */
static unsigned quit_at;                                /* Close tapped (host_quit); 0: no ask */

static bool load_cif()
{
  HANDLE dll = LoadLibraryW(L"QtVictoriaIF.dll");
  if (!dll) { ihu_log(L"[host] QtVictoriaIF.dll absent: the CIF full screen path stays off"); return false; }
  void *get_instance = GetProcAddressW(dll, L"?GetInstance@QVICIFBuiltInSystemUI@@SAPAV1@XZ");
  void *initialize = GetProcAddressW(dll, L"?Initialize@QVICIFBuiltInSystemUI@@QAAXXZ");
  void *full = GetProcAddressW(dll, L"?RequestFullScreenView@QVICIFBuiltInSystemUI@@QBA_NXZ");
  if (!get_instance || !initialize || !full) { ihu_log(L"[host] QtVictoriaIF.dll has no CIF request path"); return false; }
  cif = ((CifUi *(*)()) get_instance)();
  if (!cif) { ihu_log(L"[host] QVICIFBuiltInSystemUI::GetInstance gave 0"); return false; }
  CifInitFn init; memcpy(&init, &initialize, sizeof init);          /* the same plain-method-pointer trick as ivi_layout */
  (cif->*init)();
  memcpy(&cif_full, &full, sizeof cif_full);
  cif_ready = true;
  ihu_log(L"[host] CIF: the registered SystemUI singleton is alive");
  return true;
}

/* The ladder, run from the beat timer: the QIVI ask to an unregistered instance is silently
 * ignored by the unit (SC field run), so half a second without a place answer we ask through
 * the session-registered CIF singleton, which answers yes/no. The simulator grants the QIVI
 * ask at once, so it never walks up to the second rung - and QtVictoriaIF is resolved lazily
 * for the same reason: its stand-in there polices exports the unit has but the stand-in lacks. */
static bool cif_ask_full()
{
  if (!cif_tried) { cif_tried = true; load_cif(); }
  if (!cif_ready) return false;
  bool ok = (cif->*cif_full)();
  ihu_log(L"[host] CIF RequestFullScreenView: %s", ok ? L"accepted" : L"refused");
  return ok;
}

static bool load_ivi()
{
  HANDLE dll = LoadLibraryW(L"IVIExtension.dll");
  if (!dll) { ihu_log(L"[host] IVIExtension.dll: error %u", GetLastError()); return false; }
  void *layout = 0;
  const struct { void **to; const wchar_t *name; } want[] = {
    { (void **)&ivi.construct, L"??0QIVIBuiltInSystemUI@@QAA@XZ" },
    { &layout, L"?getWidgetAttribute@QIVIBuiltInSystemUI@@QBA?AUSystemUI_LayoutInfo@@XZ" },
    { (void **)&ivi.will_done, L"?reportWillSetWidgetStateCompleted@QIVIBuiltInSystemUI@@QBAXW4PausingResult@1@@Z" },
    { (void **)&ivi.did_done, L"?reportDidSetWidgetStateCompleted@QIVIBuiltInSystemUI@@QBAXW4DrawingResult@1@@Z" },
    { (void **)&ivi.full_screen, L"?requestFullScreenView@QIVIBuiltInSystemUI@@QBAXXZ" },
    { (void **)&ivi.describe, L"?registerAppDescriptions@QIVIBuiltInSystemUI@@QAAXVQString@@00W4SliderType@1@III_N@Z" },
  };
  for (unsigned i = 0; i < sizeof want / sizeof *want; i++)
    if (!(*want[i].to = GetProcAddressW(dll, want[i].name))) { ihu_log(L"[host] IVIExtension.dll has no %s", want[i].name); return false; }
  static_assert(sizeof ivi_layout == sizeof layout, "a plain method pointer");
  memcpy(&ivi_layout, &layout, sizeof layout);
  sysui = ihu_alloc(1024);                               /* the real object is far smaller */
  ivi.construct(sysui);
  return true;
}

/* The collapsed tile shows a name and picture that the app gives. The unit would draw them over the open app too, so
 * there they are cleared. The called function takes over the three strings and frees them. */
static void describe(bool collapsed)
{
  wchar_t icon[300];
  void *s[3];
  wsprintfW(icon, L"%stile.png", g_dir);
  new (&s[0]) QString(text(collapsed ? L"SensusProbe UI" : L""));
  new (&s[1]) QString(text(L""));
  new (&s[2]) QString(text(collapsed ? icon : L""));
  ivi.describe(sysui, &s[0], &s[1], &s[2], 0, 0, 0, 0, 0);
}

/* The unit's QtArbiter looks at the same number: from 70 % on it asks apps to free memory, from 90 % to end, from 95 % it ends them (read in
 * the code of a 3.2). Its own message comes through a class that no car has shown to work, so the app looks for itself, with a plain system call.
 * 0, or the percentage when a step has just been reached. */
static int memory_step()
{
  static void (*ask)(void *);
  static int tried, before;
  if (!tried) {
    tried = 1;
    HANDLE core = LoadLibraryW(L"coredll.dll");
    ask = core ? (void (*)(void *))GetProcAddressW(core, L"GlobalMemoryStatus") : 0;
    if (!ask) ihu_log(L"[host] memory use is not known");
  }
  if (!ask) return 0;
  DWORD m[8] = { sizeof m };                             /* MEMORYSTATUS: its size, percent in use, and six sizes in bytes */
  ask(m);
  int now = m[1] >= 90 ? 2 : m[1] >= 70 ? 1 : 0, was = before;
  before = now;
  return now > was ? (int)m[1] : 0;
}

/* ---- the object that gets Qt's signals ---- */

/* What moc would write for the five slots, checked against moc-qt5's output for the same class. */
#define NAMES "TileShell\0onWill\0\0onDid\0onDraw\0onFrame\0onTouch"
#define ENTRY(i, at, n) { -1, n, 0, 7 * 16 - i * 16 + at }
static const struct { QByteArrayData d[7]; char s[sizeof NAMES]; } tile_strings = {
  { ENTRY(0, 0, 9), ENTRY(1, 10, 6), ENTRY(2, 17, 0), ENTRY(3, 18, 5), ENTRY(4, 24, 6), ENTRY(5, 31, 7), ENTRY(6, 39, 7) }, NAMES };
static const unsigned tile_data[] = {
  7, 0, 0, 0, 5, 14, 0, 0, 0, 0, 0, 0, 0, 0,             /* revision, class; 5 methods at 14; nothing else */
  1, 0, 39, 2, 0x0a,  3, 0, 40, 2, 0x0a,  4, 0, 41, 2, 0x0a,  5, 0, 42, 2, 0x0a,  6, 3, 43, 2, 0x0a,
  43, 43, 43, 43, 43, 2, 2, 2, 2, 2, 2,                  /* void; onTouch: void, int, int, int, and unnamed arguments */
  0 };
static void tile_metacall(QObject *o, QMetaObject::Call c, int id, void **a);
extern const QMetaObject *const object_meta __asm__("__imp_?staticMetaObject@QObject@@2UQMetaObject@@B");
static QMetaObject tile_meta = { 0, &tile_strings, tile_data, tile_metacall, 0, 0 };

enum { COLLAPSED = 2, TILE = 3, FULL = 4 };              /* Layout.state */

class TileShell : public QObject {
public:
  explicit TileShell(QQuickView *v) : QObject(0), view(v), last(), shown(false), changing(false), described(0), frames(0), beats(0), settle(0), blank(0), undrawn(0) {}
  const QMetaObject *metaObject() const override { return &tile_meta; }
  int qt_metacall(QMetaObject::Call c, int id, void **a) override
  {
    id = QObject::qt_metacall(c, id, a);
    if (id >= 0 && c == QMetaObject::InvokeMetaMethod) { if (id < 5) tile_metacall(this, c, id, a); id -= 5; }
    return id;
  }

  /* A change of place begins, or only a swipe: agree, and stay visible until it is known how it ends. */
  void onWill() { changing = true; described = 0; settle = SETTLE; ivi.will_done(sysui, 1 /* no capture */); }
  /* It is done. Answer at once: waiting for a new frame leaves the unit's spinner up. */
  void onDid() { changing = false; look(); ivi.did_done(sysui, 0 /* drawn */); settle = SETTLE; }
  void onDraw() { undrawn = 0; screen_draw(); }
  void onFrame()
  {
    if (!frames++) ihu_log(L"[host] first frame");
    /* the Close ask must land: Qt's dispatcher ends the loop on WM_QUIT, but if
     * it is somehow ignored, end the run the way the unit itself would - with
     * the honest bookkeeping first (logs to the stick, guard says no failure). */
    if (quit_at && GetTickCount() - quit_at > 3000) {
      ihu_log(L"[host] Qt did not end the loop on WM_QUIT: closing the process");
      log_to_sticks();
      guard_clear();
      TerminateProcess((HANDLE)66 /* GetCurrentProcess() on CE */, 0);
    }
  }
  /* The unit has closed the app. The window goes nowhere any more; what the app holds is given back. */
  void end() { ihu_log(L"[host] closed"); app_end(shown); shown = false; }
  void onTouch(int kind, int x, int y) { app_touch(kind, x - place.x, y - place.y); }

  void begin()
  {
    if (sysui) look();
    else { Layout all = { 0, 0, SCREEN_W, SCREEN_H, 0, 0, FULL }; put(all); }
    settle = SETTLE;
    startTimer(20, Qt::CoarseTimer);
  }

protected:
  void timerEvent(QTimerEvent *) override
  {
    beats++;
    if (full_ask_at && GetTickCount() - full_ask_at >= 500) {    /* the unit did not answer the QIVI ask */
      full_ask_at = 0;
      if (place.state != FULL && !changing) cif_ask_full();      /* second rung, never mid-transition (SD: requests during a collapse bounced the shell) */
    }
    if (settle > 0) {                                    /* the unit may settle the place a little after its signal */
      settle--;
      if (settle % 12 == 0 && sysui) look();
      if (shown && !frames && ++blank % 100 == 0) {      /* shown for two seconds, nothing drawn: show it again */
        ihu_log(L"[host] nothing drawn yet, showing the window again");
        view->as<QWindow>()->hide();
        view->as<QWindow>()->show();
        if (blank < 500) settle = SETTLE;
      }
    }
    if (beats % 500 == 50) log_news();                  /* every ten seconds */
    if (beats % 50 == 0) {
      guard_beat();
      if (int percent = memory_step()) { ihu_log(L"[host] memory of the unit in use: %d %%", percent); app_short(percent); }
    }
    app_poll();
    if (!shown) return;
    /* The next picture is made only when Qt has shown the last one. Else an app that needs longer than a beat for a
     * picture would keep this thread to itself, and nothing would ever be shown. */
    if (undrawn && undrawn++ < 50) return;
    undrawn = 0;
    app_tick();
    if (screen_refresh()) { undrawn = 1; view->as<QQuickWindow>()->update(); }
  }

private:
  enum { SETTLE = 300 };                                 /* beats: six seconds */

  void look()
  {
    SystemUi *ui = reinterpret_cast<SystemUi *>(sysui);
    Layout l = (ui->*ivi_layout)();
    int now = l.state == COLLAPSED ? 1 : 2;
    if (described != now) { described = now; describe(now == 1); }
    if (changing && l.state != TILE && l.state != FULL) return;
    put(l);
  }

  void put(const Layout &l)
  {
    bool visible = (l.state == TILE || l.state == FULL) && l.w > 0 && l.h > 0;
    if (memcmp(&l, &last, sizeof l)) {
      last = l;
      ihu_log(L"[host] place %d,%d %d x %d, free from %d,%d, state %u", l.x, l.y, l.w, l.h, l.free_x, l.free_y, l.state);
      if (visible) {
        place = l;
        /* over the top of the open tile the unit takes the touches: room for a title, nothing to press */
        int banner = l.state == TILE && l.free_y > l.y && l.free_y < l.y + l.h ? l.free_y - l.y : 0;
        if (place.w > SCREEN_W) place.w = SCREEN_W;
        if (place.h > SCREEN_H) place.h = SCREEN_H;
        app_place(place.x, place.y, place.w, place.h, l.state == FULL, banner);
        screen_place(place.x, place.y, place.w, place.h);
        touch_area();
      }
    }
    if (visible == shown) return;
    shown = visible;
    ihu_log(shown ? L"[host] shown" : L"[host] hidden");
    undrawn = 0;
    if (!shown) { view->as<QWindow>()->hide(); app_hidden(); return; }
    app_tick();
    screen_refresh();
    view->as<QWindow>()->show();
    view->as<QWindow>()->requestActivate();
  }

  void touch_area()
  {
    QObject *root = reinterpret_cast<QObject *>(view->rootObject());
    if (!root) return;
    root->setProperty("placeX", QVariant(place.x));
    root->setProperty("placeY", QVariant(place.y));
    root->setProperty("placeWidth", QVariant(place.w));
    root->setProperty("placeHeight", QVariant(place.h));
  }

  QQuickView *view;
  Layout last, place;
  bool shown, changing;
  int described;                                         /* the tile's text: 0 to be given, 1 given, 2 cleared */
  unsigned frames, beats;
  int settle, blank, undrawn;
};

static void tile_metacall(QObject *o, QMetaObject::Call c, int id, void **a)
{
  TileShell *t = static_cast<TileShell *>(o);
  if (c != QMetaObject::InvokeMetaMethod) return;
  switch (id) {
    case 0: t->onWill(); break;
    case 1: t->onDid(); break;
    case 2: t->onDraw(); break;
    case 3: t->onFrame(); break;
    case 4: t->onTouch(*(int *)a[1], *(int *)a[2], *(int *)a[3]); break;
  }
}

static void link(void *from, const char *signal, TileShell *to, const char *slot, Qt::ConnectionType how = Qt::AutoConnection)
{
  /* "2" and "1" are what Qt's SIGNAL and SLOT macros put in front */
  QMetaObject::Connection c = QObject::connect(reinterpret_cast<QObject *>(from), signal, to, slot, how);
  if (!c.d) {
    wchar_t w[64];
    int i = 0;
    for (; signal[i] && i < 63; i++) w[i] = signal[i];
    w[i] = 0;
    ihu_log(L"[host] NOT connected: %s", w);
  }
}

/* ---- called by the app ---- */

extern "C" void host_log(const wchar_t *s) { ihu_log(L"%s", s); }
extern "C" void host_full_screen(void) { ihu_log(L"[host] asking for full screen"); if (sysui) ivi.full_screen(sysui); full_ask_at = GetTickCount(); }
extern "C" void host_fail(void) { log_to_sticks(); TerminateProcess((HANDLE)66 /* GetCurrentProcess() on CE */, 3); for (;;) Sleep(1000); }

/* Close from the app's own button (the field tool runs ONE capture per open, and
 * the unit offers no per-app close, so the app must - user ask 2027-01-01).
 * The SK car run proved the mechanics (Close tapped -> quit requested -> the SAME
 * second [host] closed: WM_QUIT really ends Qt's loop and the normal epilogue
 * runs) and its one gap: leaving with the full-screen EGL window still MAPPED
 * darkens the region - the HMI never sees the surface go away, and the tester is
 * left staring at a big black window with no sign the app ended. So hide FIRST:
 * the exact call the shell performs on every unit collapse (view->hide above,
 * field-proven), and the screen answers the tap at once - before the stick log
 * flush, which is what read as "clicking does nothing" (the flush took a second
 * with no visible feedback). PostQuitMessage is then the CE way to end itself:
 * the kit's simulator models it exactly (PostQuitMessage -> WM_QUIT -> loop end),
 * and the onFrame watchdog above covers a Qt that would ignore the message. */
extern "C" void host_quit(void)
{
  ihu_log(L"[host] quit requested");
  if (g_view) g_view->as<QWindow>()->hide();               /* the screen recovers now, not after the flush */
  log_to_sticks();
  quit_at = GetTickCount();
  PostQuitMessage(0);
}

static HANDLE data_file(const wchar_t *name, DWORD access, DWORD how)
{
  wchar_t path[320];
  wsprintfW(path, L"%sdata\\%s", g_base, name);
  return CreateFileW(path, access, 0, 0, how, FILE_ATTRIBUTE_NORMAL, 0);
}
extern "C" int host_write(const wchar_t *name, const void *bytes, unsigned n)
{
  DWORD put = 0;
  HANDLE f = data_file(name, GENERIC_WRITE, CREATE_ALWAYS);
  if (f == INVALID_HANDLE_VALUE) { ihu_log(L"[host] %s not written: error %u", name, GetLastError()); return 0; }
  int ok = WriteFile(f, bytes, n, &put, 0) && put == n;
  ok = FlushFileBuffers(f) && ok;
  CloseHandle(f);
  return ok;
}
extern "C" int host_read(const wchar_t *name, void *bytes, unsigned n)
{
  DWORD got = 0;
  HANDLE f = data_file(name, GENERIC_READ, OPEN_EXISTING);
  if (f == INVALID_HANDLE_VALUE) return -1;
  int size = (int)GetFileSize(f, 0);
  if (n && !ReadFile(f, bytes, n, &got, 0)) size = -1;
  CloseHandle(f);
  return size;
}

/* A thread that gives way to the one that draws. */
extern "C" int host_thread(DWORD (*work)(void *), void *arg)
{
  HANDLE t = CreateThread(0, 0x40000, work, arg, 0x10000 /* STACK_SIZE_PARAM_IS_A_RESERVATION */, 0);
  if (!t) { ihu_log(L"[host] no thread: error %u", GetLastError()); return 0; }
  HANDLE core = LoadLibraryW(L"coredll.dll");
  BOOL (*priority)(HANDLE, int) = core ? (BOOL (*)(HANDLE, int))GetProcAddressW(core, L"SetThreadPriority") : 0;
  if (priority) priority(t, 4 /* THREAD_PRIORITY_BELOW_NORMAL on CE */);
  CloseHandle(t);
  return 1;
}

static void on_qt_message(QtMsgType kind, const QMessageLogContext &, const QString &s) { ihu_log(L"[qt %d] %s", (int)kind, (const wchar_t *)s.utf16()); }

/* ---- start ---- */

/* QtArbiter passes the ID of this run and the package ID. Qt reads them to register the process with the unit, so they
 * must reach it; CE leaves the program's name out of the command line, and it is put back in front. */
static char *g_argv[18];
static int g_argc;
static void read_arguments()
{
  static char buf[1200];
  int o = 0;
  bool quoted = false;
  g_argv[g_argc++] = buf;
  const char *name = "sensusprobeui.exe";
  while ((buf[o++] = *name++)) {}
  for (const wchar_t *c = ihu_cmdline; c && *c && g_argc < 17 && o < 1190;) {
    if (*c == ' ' || *c == '\t') { c++; continue; }
    g_argv[g_argc++] = buf + o;
    for (; *c && o < 1190 && (quoted || (*c != ' ' && *c != '\t')); c++) {
      if (*c == '"') quoted = !quoted;
      else buf[o++] = *c < 128 ? (char)*c : '?';
    }
    buf[o++] = 0;
  }
}

extern "C" int ihu_main(void)
{
  wchar_t path[320];
  int n = (int)GetModuleFileNameW(0, g_dir, 260);
  while (n > 0 && g_dir[n - 1] != L'\\') n--;
  g_dir[n] = 0;
  for (n--; n > 0 && g_dir[n - 1] != L'\\'; n--) {}
  for (int i = 0; i < n; i++) g_base[i] = g_dir[i];
  wsprintfW(path, L"%sdata", g_base);
  CreateDirectoryW(path, 0);
  if (guard_holds()) {                                   /* before anything that could fail; the logs of the failure stay */
    log_start(g_base, LOG_NAME, L"held");
    ihu_log(L"[guard] the last %d starts right after the unit's own ended early: staying out of the way until the unit has run for five minutes", (int)GUARD_TRIES);
    log_to_sticks();
    return guard_wait();
  }
  log_start(g_base, LOG_NAME, L"view");
  crash_watch(VERSION);
  ihu_log(L"[host] SensusProbe UI %s in %s, arguments: %s", VERSION, g_dir, ihu_cmdline ? ihu_cmdline : L"");
  read_arguments();

  qInstallMessageHandler(on_qt_message);
  new (ihu_alloc(1024)) QGuiApplication(g_argc, g_argv, 0x050100);
  QQuickView *view = new (ihu_alloc(1024)) QQuickView(0);
  g_view = view;
  view->setResizeMode(QQuickView::SizeRootObjectToView);
  view->as<QWindow>()->resize(SCREEN_W, SCREEN_H);
  view->as<QQuickWindow>()->setColor(QColor(Qt::transparent));

  bool hmi = load_ivi();
  tile_meta.superdata = object_meta;
  app_start();
  TileShell *shell = new (ihu_alloc(sizeof(TileShell) + 64)) TileShell(view);
  if (screen_load()) link(view, "2afterRendering()", shell, "1onDraw()", Qt::DirectConnection);
  link(view, "2frameSwapped()", shell, "1onFrame()");
  if (hmi) {
    link(sysui, "2notifyWillSetWidgetState()", shell, "1onWill()");
    link(sysui, "2notifyDidSetWidgetState()", shell, "1onDid()");
  } else sysui = 0;
  /* the QML pane is the app's only touch pipeline (its MouseArea feeds onTouch): SC shipped without it
     and the unit logged zero touches. The VBF carries it flat as app.qml - the CDDB installer's
     subfolder behaviour is undocumented, so try the kit's nested path first, then the flat one. */
  wsprintfW(path, L"%sqml\\main.qml", g_dir);
  view->setSource(QUrl::fromLocalFile(text(path)));
  if (!view->rootObject()) {
    wsprintfW(path, L"%sapp.qml", g_dir);
    view->setSource(QUrl::fromLocalFile(text(path)));
  }
  if (view->rootObject()) { link(view->rootObject(), "2touched(int,int,int)", shell, "1onTouch(int,int,int)"); ihu_log(L"[host] pane loaded"); }
  else ihu_log(L"[host] main.qml did not load");
  shell->begin();
  ihu_log(L"[host] running");
  int code = QGuiApplication::exec();
  ihu_log(L"[host] the Qt loop ended, code %d", code);   /* who ended it is the first question of every incident */
  /* Hide first, WHATEVER ended the loop. The SL run (2027-01-02) proved the unit
   * can end a FULL app without a single place callback: 2 s after START (a NOR
   * capture mid-write, the user HOME-switched) the platform window closed, Qt's
   * default quitOnLastWindowClosed returned exec() cleanly - no [crash] line, no
   * state 7, no hidden - and the mapped full-screen surface died unhidden, so
   * the HMI kept the black region until the car slept. host_quit hides earlier
   * for instant feedback; this is the net under every other exit. */
  if (g_view) g_view->as<QWindow>()->hide();
  shell->end();
  guard_clear();                                         /* the unit has closed the app, or it has closed itself: no failure */
  return code;
}
