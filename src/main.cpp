/**
 * main.cpp - SensusProbe entry + tile shell.
 *
 * Handshake structure is the SDK-fork SampleQt pattern, proven on this 3.2 unit
 * on 2025-12-25 ("Running" + "DID: drawn"): answer every WILL once, every DID once,
 * draw inside the tile rect only, exit on Suspend. UI never blocks: probing runs
 * in probe_thread; the timer only reads state.
 */

#include <QtGui/QtGui>
#include <windows.h>

#include "QtVictoriaIF.h"

extern "C" {
#include "sp.h"
}

/* Same rule as sp.h's lstrcpynA/W (C1): truncating copy, NUL, never past dst[cch]. */
static void ncpy(char *dst, const char *src, int cch)
{
    int i = 0;
    if (cch <= 0) return;
    for (; i < cch - 1 && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}
static void ncpyw(WCHAR *dst, const WCHAR *src, int cch)
{
    int i = 0;
    if (cch <= 0) return;
    for (; i < cch - 1 && src[i]; i++) dst[i] = src[i];
    dst[i] = 0;
}

#define SCREEN_WIDTH    768
#define SCREEN_HEIGHT   1024
#define HEADER_HEIGHT   144
#define DRAW_TIMEOUT    900

#ifndef SPROBE_SW_VERSION
#define SPROBE_SW_VERSION "dev"
#endif

static void u32_to(unsigned v, char *out) { u32s(v, out); }

/* every touch/button event is logged raw+corrected (field validation of the
 * input model, zero extra cost - m3_ui_design field hooks 1+2) */
static void log_input(const char *kind, int rx, int ry, int cx, int cy)
{
    char m[128], nb[16];
    lstrcpynA(m, "INPUT ", (int)sizeof(m));
    catA(m, (int)sizeof(m), kind);
    catA(m, (int)sizeof(m), " raw=(");
    u32_to(rx < 0 ? 0u : (unsigned)rx, nb); catA(m, (int)sizeof(m), nb);
    catA(m, (int)sizeof(m), ",");
    u32_to(ry < 0 ? 0u : (unsigned)ry, nb); catA(m, (int)sizeof(m), nb);
    catA(m, (int)sizeof(m), ") corr=(");
    u32_to(cx < 0 ? 0u : (unsigned)cx, nb); catA(m, (int)sizeof(m), nb);
    catA(m, (int)sizeof(m), ",");
    u32_to(cy < 0 ? 0u : (unsigned)cy, nb); catA(m, (int)sizeof(m), nb);
    catA(m, (int)sizeof(m), ")");
    log_msg(m);
}

/* ------------------------------------------------------------------ */
/* touch input (M3). Plain virtual event() override - NO Q_OBJECT/moc  */
/* (no-moc rule). Evidence base: sensus-capture CaptureView::event on   */
/* this exact platform: tile-hosted Qt apps get TouchBegin with PHYSICAL */
/* screen coords; the EGL viewport is bottom-aligned in the            */
/* SCREEN_HEIGHT surface, correction y' = screenY - (SCREEN_HEIGHT -    */
/* height()). TouchUpdate/End ignored: tap-on-press semantics.          */
/* ------------------------------------------------------------------ */
class TouchWindow : public QWindow {
public:
    virtual bool event(QEvent *ev) {
        switch (ev->type()) {
        case QEvent::TouchBegin: {
            QTouchEvent *tev = static_cast<QTouchEvent *>(ev);
            const QList<QTouchEvent::TouchPoint> &pts = tev->touchPoints();  /* ref, no copy */
            if (!pts.isEmpty()) {
                QPoint raw = pts.at(0).screenPos().toPoint();
                QPoint corr = raw;
                corr.ry() -= SCREEN_HEIGHT - height();   /* bottom-align remap */
                log_input("touchbegin", raw.x(), raw.y(), corr.x(), corr.y());
                ui_on_tap(corr.x(), corr.y());
            }
            break;
        }
        case QEvent::MouseButtonPress: {   /* belt-and-braces fallback */
            QMouseEvent *me = static_cast<QMouseEvent *>(ev);
            QPoint raw = me->globalPos();
            QPoint corr = me->pos();       /* window-local already surface coords */
            log_input("btnpress", raw.x(), raw.y(), corr.x(), corr.y());
            ui_on_tap(corr.x(), corr.y());
            break;
        }
        default:
            break;
        }
        return QWindow::event(ev);
    }
};

/* ------------------------------------------------------------------ */
/* tile handshake (verbatim structure from Sample.cpp)                  */
/* ------------------------------------------------------------------ */
class SystemUICallback : public AbstractQVICIFBuiltInSystemUICallBack {
public:
    volatile LONG will;
    volatile LONG did;

    SystemUICallback() : will(0), did(0) {}

    virtual void notifyWillSetWidgetState() {
        QVICIFBuiltInSystemUI::GetInstance()->ReportWillSetWidgetStateCompleted(QVICIFBuiltInSystemUI::NoCapture);
        InterlockedIncrement(&will);
    }

    virtual void notifyDidSetWidgetState() {
        InterlockedIncrement(&did);
    }
};

static SystemUICallback *g_callback;
static QWindow *g_window;
static QOpenGLContext *g_context;
static bool g_drawPending;
static bool g_closing;
static DWORD g_drawStart;
static HANDLE g_hWorker;
static bool g_workerStarted;
static bool g_glCaptured;

static void ReportDid(bool drawn) {
    log_msg(drawn ? "DID: drawn" : "DID: not drawn");
    QVICIFBuiltInSystemUI::GetInstance()->ReportDidSetWidgetStateCompleted(
        drawn ? QVICIFBuiltInSystemUI::FirstDrawCompleted : QVICIFBuiltInSystemUI::NoDraw);
}

/* ------------------------------------------------------------------ */
/* GL/EGL census (strings only, dynamic resolution - no static imports) */
/* ------------------------------------------------------------------ */
typedef const unsigned char *(*PFN_GLGETSTRING)(unsigned);
typedef void *(*PFN_EGLGETCURRENTDISPLAY)(void);
typedef const char *(*PFN_EGLQUERYSTRING)(void *, int);

static void CopyStr(char *dst, int cch, const char *src)
{
    if (!src) { dst[0] = 0; return; }
    ncpy(dst, src, cch);
}

static void CaptureGL()
{
    static char glv[2048], glr[2048], glu[2048], gle[2048];
    static char egv[2048], egc[2048], ege[2048];
    const char *glarr[4], *eglarr[3];
    HMODULE mod = GetModuleHandleW(L"libGLESv2.dll");
    PFN_GLGETSTRING pGlStr = NULL;
    PFN_EGLGETCURRENTDISPLAY pEglCur = NULL;
    PFN_EGLQUERYSTRING pEglQs = NULL;

    if (mod) {
        pGlStr = (PFN_GLGETSTRING)GetProcAddress(mod, L"glGetString");
        pEglCur = (PFN_EGLGETCURRENTDISPLAY)GetProcAddress(mod, L"eglGetCurrentDisplay");
        pEglQs = (PFN_EGLQUERYSTRING)GetProcAddress(mod, L"eglQueryString");
    }
    if (!pEglQs) {
        HMODULE egl = GetModuleHandleW(L"libEGL.dll");
        if (egl) {
            if (!pEglCur) pEglCur = (PFN_EGLGETCURRENTDISPLAY)GetProcAddress(egl, L"eglGetCurrentDisplay");
            pEglQs = (PFN_EGLQUERYSTRING)GetProcAddress(egl, L"eglQueryString");
        }
    }

    if (pGlStr) {
        CopyStr(glv, 2048, (const char *)pGlStr(0x1F00)); /* GL_VENDOR */
        CopyStr(glr, 2048, (const char *)pGlStr(0x1F01)); /* GL_RENDERER */
        CopyStr(glu, 2048, (const char *)pGlStr(0x1F02)); /* GL_VERSION */
        CopyStr(gle, 2048, (const char *)pGlStr(0x1F03)); /* GL_EXTENSIONS */
    }
    if (pEglQs) {
        void *dpy = pEglCur ? pEglCur() : NULL;
        CopyStr(egv, 2048, pEglQs(dpy, 0x3054));          /* EGL_VERSION */
        CopyStr(egc, 2048, pEglQs(dpy, 0x308D));          /* EGL_CLIENT_APIS */
        CopyStr(ege, 2048, pEglQs(dpy, 0x3055));          /* EGL_EXTENSIONS */
    }

    glarr[0] = glv; glarr[1] = glr; glarr[2] = glu; glarr[3] = gle;
    eglarr[0] = egv; eglarr[1] = egc; eglarr[2] = ege;
    probe_set_gl(glarr, eglarr);
}

/* ------------------------------------------------------------------ */
/* tile painting                                                       */
/* ------------------------------------------------------------------ */
static void PaintStatus(QPainter &painter, const QRect &tile)
{
    char status[768], result[512];
    int state, step, total;
    ui_snapshot(status, sizeof(status), result, sizeof(result), &state, &step, &total);

    /* start BELOW the title: title baseline is top+HEADER_HEIGHT+18 with a 46px
     * font (QD field bug: status started at +8 and printed over the title) */
    int y = tile.top() + HEADER_HEIGHT + 18 + 46;
    const int lineH = 40;

    /* status lines: split on \n, wrap ~40 chars, max 6 */
    {
        int shown = 0, maxlines = 6;
        char *p = status, *nl;
        while (p && *p && shown < maxlines) {
            char line[64];
            nl = strchr(p, '\n');
            int len = nl ? (int)(nl - p) : (int)strlen(p);
            if (len > 42) len = 42;
            memcpy(line, p, len);
            line[len] = 0;
            painter.drawText(QPoint(24, y), QString::fromUtf8(line));
            y += lineH - 8;
            shown++;
            p = nl ? nl + 1 : NULL;
        }
    }

    /* progress bars (RA): main = session bytes during capture (per-mille,
     * verified-included) else file-count; secondary bar = current file.
     * RD (QC photo): the result block is ANCHORED to the bottom of the bar
     * block (barBottom) - the old fixed advance let the first result
     * baseline (cap-height above it) cut through the file bar. */
    int barBottom;
    {
        int perm;
        if (state == 2) perm = 1000;  /* done = verified complete set -> bar
                                       * FULL (field QZ: done screen showed a
                                       * short stale-count bar; 29/29 lands in
                                       * the same frame as the state flip) */
        else if (state == SP_ST_CAPTURE && g_probe_sperm > 0) perm = (int)g_probe_sperm;
        else perm = total > 0 ? (int)((long long)(step > total ? total : step) * 1000 / total) : 0;
        /* RC (RB field: 4px gap + 10px file bar read as ONE clipped bar):
         * taller fills with a real 18px gap between the two bars. */
        QRect bar(24, y + 6, tile.width() - 48, 20);
        painter.setPen(QColor(70, 100, 130));
        painter.setBrush(Qt::NoBrush);
        painter.drawRect(bar);
        if (perm > 0) {
            long long w = (long long)(bar.width() - 4) * perm / 1000;
            painter.setBrush(state == 2 ? QColor(90, 200, 120)
                              : state == 3 ? QColor(230, 160, 80)
                              : state == SP_ST_CAPTURE ? QColor(150, 120, 250)
                              : QColor(96, 165, 250));
            painter.drawRect(bar.x() + 2, bar.y() + 2, (int)w, bar.height() - 4);
        }
        barBottom = bar.bottom();
        if (state == SP_ST_CAPTURE) {
            /* current-file bar: blue fill, 18px below the purple session bar */
            QRect fb(24, bar.bottom() + 18, tile.width() - 48, 16);
            painter.setPen(QColor(70, 100, 130));
            painter.drawRect(fb);
            if (g_probe_fperm > 0) {
                long long w = (long long)(fb.width() - 4) * (int)g_probe_fperm / 1000;
                painter.setPen(Qt::NoPen);
                painter.setBrush(QColor(96, 165, 250));      /* file = blue, session = purple */
                painter.drawRect(fb.x() + 2, fb.y() + 2, (int)w, fb.height() - 4);
                painter.setPen(Qt::NoPen);                   /* restore for later paint       */
            }
            barBottom = fb.bottom();
        }
    }
    y = barBottom + 30;                                      /* first result baseline */

    /* result block (wrap on spaces; \n = hard break) */
    if (result[0]) {
        const char *p = result;
        int drawn = 0;
        while (*p && drawn < 4) {
            char line[64];
            int len = 0, take = 44, k;
            while (p[len] && len < take && p[len] != '\n') len++;
            if (p[len] && p[len] != '\n') {
                for (k = len; k > 0 && p[k] != ' ' && p[k] != '\n'; k--);
                if (k > 10) len = k;
            }
            memcpy(line, p, len);
            line[len] = 0;
            p += len;
            if (*p == '\n') p++;
            while (*p == ' ') p++;
            painter.setPen(QColor(235, 240, 248));
            painter.drawText(QPoint(24, y), QString::fromUtf8(line));
            y += lineH - 10;
            drawn++;
        }
    }
}

/* M3 picker view: 5 rows [x]/[ ] name+size+note + scroll/START/CANCEL.
 * Geometry MUST match sp.h (spui_hit) - one source of truth. */
static void PaintPicker(QPainter &painter, const QRect &tile)
{
    char rows[SPUI_ROWS][SPUI_TEXTW];
    char status[768], res[512];
    int mask = 0, scroll = 0, state, st2, step, total, i;

    ui_snapshot(status, (int)sizeof(status), res, (int)sizeof(res), &st2, &step, &total);
    state = probe_picker_snapshot(rows, &mask, &scroll);
    (void)state;

    /* instruction/status line */
    {
        char line[64];
        char *nl;
        lstrcpynA(line, status[0] ? status : "tap rows to toggle", (int)sizeof(line));
        nl = strchr(line, '\n');
        if (nl) *nl = 0;
        painter.setPen(QColor(225, 232, 240));
        painter.drawText(QPoint(24, tile.top() + HEADER_HEIGHT + 18 + 38),
                         QString::fromUtf8(line));
    }

    /* rows (scroll window) */
    for (i = 0; i < SPUI_VISIBLE; i++) {
        int r = scroll + i;
        int ry;
        char line[SPUI_TEXTW + 8];
        if (r >= SPUI_ROWS) break;
        ry = tile.top() + SPUI_LIST_TOP + i * SPUI_ROW_H;
        painter.setPen(Qt::NoPen);
        painter.setBrush((mask & SP_ROW_B(r)) ? QColor(24, 60, 34) : QColor(28, 32, 40));
        painter.drawRect(QRect(20, ry, tile.width() - 40, SPUI_ROW_H - 6));
        lstrcpynA(line, (mask & SP_ROW_B(r)) ? "[x] " : "[ ] ", (int)sizeof(line));
        catA(line, (int)sizeof(line), rows[r]);
        painter.setPen((mask & SP_ROW_B(r)) ? QColor(140, 230, 160) : QColor(150, 160, 175));
        painter.drawText(QPoint(32, ry + 30), QString::fromUtf8(line));  /* RA: 30px text in the 38px RA row box */
    }

    /* RC one-control-per-screen: START only (rects = spui_hit). The picker
     * CANCEL is retired - the field showed it could only abort a pending
     * capture, and its presence read as "nothing happened" during harvest.
     * START is accepted -> running view, whose ONLY control is CANCEL. */
    {
        int by = tile.top() + SPUI_BTN_Y;
        QRect st(SPUI_B_ONE_X0, by, SPUI_B_ONE_X1 - SPUI_B_ONE_X0, SPUI_BTN_H);

        painter.setPen(QColor(160, 240, 180));
        painter.setBrush(QColor(40, 110, 60));           /* ok-color like progress bar */
        painter.drawRect(st);
        painter.drawText(st, Qt::AlignCenter, QString::fromUtf8("START"));
    }
}

/* capture-in-progress: CANCEL button (file-boundary abort) on shared geometry */
static void PaintCaptureAbort(QPainter &painter, const QRect &tile)
{
    /* RC: the running view's ONLY control - wide band = spui_hit(running=1).
     * Its presence IS the "it started" feedback the RB run proved missing. */
    int by = tile.top() + SPUI_BTN_Y;
    QRect ca(SPUI_B_ONE_X0, by, SPUI_B_ONE_X1 - SPUI_B_ONE_X0, SPUI_BTN_H);
    painter.setPen(QColor(235, 180, 150));
    painter.setBrush(QColor(70, 40, 34));
    painter.drawRect(ca);
    painter.drawText(ca, Qt::AlignCenter, QString::fromUtf8("CANCEL"));
}

static bool Paint() {
    bool newHmi = GetFileAttributesW(L"\\HDD3\\Qt\\IHU_NEW") != INVALID_FILE_ATTRIBUTES;
    int top = newHmi ? 318 : 334;
    int height = newHmi ? 590 : 587;
    bool drawn;

    if (!g_context->makeCurrent(g_window)) return false;

    /* capture GL/EGL strings here, not in WinMain: QD field bug - capturing on a
     * not-yet-shown window returned empty strings; exposed context is guaranteed
     * at this point and this happens before the worker thread ever starts */
    if (!g_glCaptured) { g_glCaptured = true; CaptureGL(); }

    glViewport(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
    glClearColor(0.0f, 0.0f, 0.0f, 0.0f);
    glClear(GL_COLOR_BUFFER_BIT);

    {
        QOpenGLPaintDevice device(SCREEN_WIDTH, SCREEN_HEIGHT);
        QPainter painter(&device);
        drawn = painter.isActive();
        if (drawn) {
            QRect tile(0, top, SCREEN_WIDTH, height);
            QFont title(QString::fromUtf8("VolvoSansGlobal Medium"));
            title.setPixelSize(46);
            QFont body(QString::fromUtf8("VolvoSansGlobal Medium"));
            body.setPixelSize(30);

            painter.fillRect(tile, QColor(0, 0, 0));

            painter.setFont(title);
            painter.setPen(QColor(96, 165, 250));
            painter.drawText(QPoint(24, top + HEADER_HEIGHT + 18),
                             QString::fromUtf8("SensusProbe"));
            painter.drawText(QRect(0, top + HEADER_HEIGHT - 6, SCREEN_WIDTH - 20, 40),
                             Qt::AlignRight,
                             QString::fromUtf8("v" SPROBE_SW_VERSION));

            painter.setFont(body);
            painter.setPen(QColor(225, 232, 240));
            probe_set_viewport(tile.top(), tile.height());   /* tap hit math */
            {
                int st = 0, a = 0, b = 0, c = 0;
                char s0[8], r0[8];
                ui_snapshot(s0, (int)sizeof(s0), r0, (int)sizeof(r0), &st, &a, &b);
                (void)c;
                if (st == SP_ST_TARGETS)
                    PaintPicker(painter, tile);
                else if (st == SP_ST_CAPTURE) {
                    PaintStatus(painter, tile);
                    PaintCaptureAbort(painter, tile);
                } else {
                    PaintStatus(painter, tile);
                }
            }
        }
    }

    if (drawn) g_context->swapBuffers(g_window);
    g_context->doneCurrent();
    return drawn;
}

static void FinishDraw(bool drawn) {
    if (g_drawPending) ReportDid(drawn);
    g_drawPending = false;
}

static void CALLBACK OnTimer(HWND hwnd, UINT message, UINT_PTR id, DWORD time) {
    LONG did;

    UNREFERENCED_PARAMETER(hwnd);
    UNREFERENCED_PARAMETER(message);
    UNREFERENCED_PARAMETER(id);
    UNREFERENCED_PARAMETER(time);

    if (g_closing) return;

    if (InterlockedExchange(&g_callback->will, 0)) FinishDraw(false);

    did = InterlockedExchange(&g_callback->did, 0);
    if (did) {
        FinishDraw(false);
        while (--did > 0) ReportDid(false);

        switch (QVICIFUserInterface::GetInstance()->GetWidgetState()) {
            case QtVictoriaIF_Common::Maximized:
                g_drawPending = true;
                g_drawStart = GetTickCount();
                break;

            case QtVictoriaIF_Common::Suspend:
                ReportDid(false);
                g_closing = true;
                InterlockedExchange(&g_cancel, 1);
                if (g_hWorker) WaitForSingleObject(g_hWorker, 1500);
                g_window->close();
                QCoreApplication::exit(0);
                return;

            default:
                ReportDid(false);
                break;
        }
    }

    /* Auto-refresh while working (QD field bug: paint only happened on QtArbiter
     * did events, i.e. panel switches - progress looked frozen). Redraw ~2.5/s
     * while the worker runs, plus two final frames so the end state shows. */
    if (g_workerStarted && !g_closing) {
        static DWORD s_lastAuto = 0;
        static int s_finalFrames = 0;
        bool running = g_hWorker && WaitForSingleObject(g_hWorker, 0) == WAIT_TIMEOUT;
        if ((running || s_finalFrames < 2) &&
            GetTickCount() - s_lastAuto >= 400) {
            s_lastAuto = GetTickCount();
            if (!running) s_finalFrames++;
            g_drawPending = true;
        }
    }

    if (g_drawPending) {
        if (g_window->isExposed() && Paint()) {
            FinishDraw(true);
            if (!g_workerStarted) {
                g_workerStarted = true;
                g_hWorker = CreateThread(NULL, 0, probe_thread, NULL, 0, NULL);
                log_msg("worker thread started");
            }
        } else if (GetTickCount() - g_drawStart >= DRAW_TIMEOUT) {
            FinishDraw(false);
        }
    }
}

/* ------------------------------------------------------------------ */
/* paths                                                               */
/* ------------------------------------------------------------------ */
static void DerivePaths(HINSTANCE hInstance)
{
    WCHAR mod[MAX_PATH];
    int i;

    if (!GetModuleFileNameW(hInstance, mod, MAX_PATH)) {
        ncpyw(g_data_dir, L"\\Temp\\SensusProbe\\", MAX_PATH);
        ensure_dirw(g_data_dir);
        return;
    }
    /* app dir with trailing backslash */
    for (i = (int)lstrlenW(mod) - 1; i > 0 && mod[i] != L'\\'; i--);
    if (i > 0) {
        mod[i + 1] = 0;
        ncpyw(g_app_dir, mod, MAX_PATH);
    }

    /* data dir = sibling of "app\" ; fallback \Temp */
    {
        WCHAR *slash = NULL;
        int len = (int)lstrlenW(g_app_dir);
        for (i = len - 2; i >= 0; i--)
            if (g_app_dir[i] == L'\\') { slash = &g_app_dir[i]; break; }
        if (slash) {
            WCHAR tail[16];
            ncpyw(tail, slash + 1, 16);
            if (lstrcmpiW(tail, L"app") == 0) {
                int pre = (int)(slash - g_app_dir);
                WCHAR tmp[MAX_PATH];
                ncpyw(tmp, g_app_dir, pre + 1);
                ncpyw(tmp + pre, L"\\data\\", MAX_PATH - pre);
                if (ensure_dirw(tmp)) {
                    ncpyw(g_data_dir, tmp, MAX_PATH);
                    return;
                }
            }
        }
    }
    ncpyw(g_data_dir, L"\\Temp\\SensusProbe\\", MAX_PATH);
    ensure_dirw(g_data_dir);
}

/* ------------------------------------------------------------------ */
/* startup                                                             */
/* ------------------------------------------------------------------ */
static void AddPluginPath() {
    static const wchar_t *const paths[][2] = {
        { L"\\SD2\\APL\\Qt\\plugins",  L"\\SD2\\APL\\Qt\\plugins\\platforms\\qwindows.dll" },
        { L"\\APL\\Qt\\plugins",       L"\\APL\\Qt\\plugins\\platforms\\qwindows.dll" },
        { L"\\SD\\APL\\Qt\\plugins",   L"\\SD\\APL\\Qt\\plugins\\platforms\\qwindows.dll" },
        { L"\\HDD3\\Qt\\plugins",      L"\\HDD3\\Qt\\plugins\\platforms\\qwindows.dll" },
        { L"\\HDD3\\APL\\Qt\\plugins", L"\\HDD3\\APL\\Qt\\plugins\\platforms\\qwindows.dll" },
    };

    for (int i = 0; i < _countof(paths); i++) {
        if (GetFileAttributesW(paths[i][1]) != INVALID_FILE_ATTRIBUTES) {
            QCoreApplication::addLibraryPath(QString::fromWCharArray(paths[i][0]));
            return;
        }
    }
    log_msg("No Qt platform plugin found");
}

void qWinMain(HINSTANCE, HINSTANCE, LPSTR, int, int &, QVector<char *> &);

static bool ParseCommandLine(HINSTANCE hInstance, LPCWSTR lpCmdLine, int &argc, QVector<char *> &argv) {
    static char commandLine[4096];
    wchar_t module[MAX_PATH];
    int length;

    if (!GetModuleFileNameW(hInstance, module, MAX_PATH)) return false;

    commandLine[0] = '"';
    length = WideCharToMultiByte(CP_ACP, 0, module, -1, commandLine + 1, sizeof(commandLine) - 3, NULL, NULL);
    if (!length) return false;
    commandLine[length++] = '"';
    commandLine[length++] = ' ';
    if (!WideCharToMultiByte(CP_ACP, 0, lpCmdLine, -1, commandLine + length, sizeof(commandLine) - length, NULL, NULL)) return false;

    argc = 0;
    qWinMain(hInstance, NULL, commandLine, SW_SHOWNORMAL, argc, argv);
    return argc > 0;
}

static int RunWindow() {
    SystemUICallback callback;
    QVICIFBuiltInSystemUI *systemUI = QVICIFBuiltInSystemUI::GetInstance();
    int status = 1;

    g_callback = &callback;
    systemUI->Initialize();
    if (!systemUI->AddEventCallback(&callback)) {
        log_msg("AddEventCallback failed");
        return 1;
    }

    {
        QSurfaceFormat format;
        format.setRenderableType(QSurfaceFormat::OpenGLES);
        format.setVersion(2, 0);

        TouchWindow window;    /* plain virtual event() override - no moc */
        window.setSurfaceType(QSurface::OpenGLSurface);
        window.setFormat(format);
        g_window = &window;

        QOpenGLContext context;
        context.setFormat(format);
        g_context = &context;

        if (context.create()) {
            /* GL strings are captured in Paint() once the window is exposed */
            UINT_PTR timer = SetTimer(NULL, 0, 16, OnTimer);
            if (timer) {
                window.resize(SCREEN_WIDTH, SCREEN_HEIGHT);
                window.show();
                log_msg("Running");
                status = QGuiApplication::exec();
                KillTimer(NULL, timer);
            } else {
                log_msg("SetTimer failed");
            }
        } else {
            log_msg("Failed to create the OpenGL context");
        }

        if (!g_closing) window.close();
    }

    FinishDraw(false);
    for (LONG did = InterlockedExchange(&callback.did, 0); did > 0; did--) ReportDid(false);
    systemUI->DeleteEventCallback(&callback);
    return status;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    int argc;
    QVector<char *> argv(8);
    int status;

    UNREFERENCED_PARAMETER(hPrevInstance);
    UNREFERENCED_PARAMETER(nCmdShow);

    InitializeCriticalSection(&g_ui_lock);
    DerivePaths(hInstance);
    log_open(NULL);

    if (!ParseCommandLine(hInstance, lpCmdLine, argc, argv)) {
        log_msg("Failed to parse the command line");
        return 1;
    }

    AddPluginPath();

    {
        QGuiApplication app(argc, argv.data());
        QFontDatabase::addApplicationFont(QString::fromWCharArray(L"\\SD2\\APL\\RES\\VolvoSansGlobalMedium.ttf"));

        if (QVICIFQexecIdManager::GetInstance()->GetQexecId()) {
            status = RunWindow();
        } else {
            log_msg("No execution ID, was this opened from its tile?");
            status = 1;
        }
    }

    InterlockedExchange(&g_cancel, 1);
    if (g_hWorker) WaitForSingleObject(g_hWorker, 3000);
    log_msg("Exiting");
    log_close();
    return status;
}
