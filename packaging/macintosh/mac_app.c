/*
 * mac_app.c - Boardcast for classic Mac OS (System 7, 68k): the leaf app
 * with a window
 *
 * A Mac application has no command line, so this is a small Toolbox app: a
 * status window, File > Connect to Hub... for an address, and otherwise it
 * waits for a hub's beacon and joins it, as "boardcast leaf" does. The
 * window's close box only hides it: Boardcast keeps running in the
 * background and comes back when it is chosen in the Application menu (or
 * from the Control Strip module). "Hide Window at Startup" starts it that way.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mac_core.h"

#define MENU_APPLE    128
#define MENU_FILE     129
#define MENU_EDIT     130
#define DLOG_CONNECT  128
#define ALRT_ABOUT    129
#define ALRT_ERROR    130
#define LOG_LINES     9

/* File menu items */
enum { FI_CONNECT = 1, FI_FIND, FI_DISCONNECT, FI_SEP1, FI_WINDOW, FI_HIDE_START, FI_SEP2, FI_QUIT };

/* Constants the open interfaces lack (Inside Macintosh values) */
#define BC_SUSPEND_RESUME  1                 /* suspendResumeMessage */
#define BC_RESUME_FLAG     1                 /* resumeFlag */
#define BC_FINDER          'MACS'

static WindowPtr g_win;
static MenuHandle g_apple, g_file;
static int g_quit = 0;
static int g_background = 0;
static char g_status[96] = "Starting";
static char g_log[LOG_LINES][72];

/* ---- small helpers ---- */

static void c2p(const char *c, Str255 p)
{
    size_t n = strlen(c);
    if (n > 255) n = 255;
    p[0] = (unsigned char)n;
    memcpy(p + 1, c, n);
}

static void p2c(const unsigned char *p, char *c, size_t size)
{
    size_t n = p[0];
    if (n > size - 1) n = size - 1;
    memcpy(c, p + 1, n);
    c[n] = '\0';
}

static int window_shown(void)
{
    return g_win && ((WindowPeek)g_win)->visible;
}

static void redraw(void)
{
    if (g_win) InvalRect(&g_win->portRect);
}

static void hook_status(const char *s)
{
    strncpy(g_status, s, sizeof(g_status) - 1);
    g_status[sizeof(g_status) - 1] = '\0';
    redraw();
}

static void hook_log(const char *s)
{
    int i;
    for (i = 0; i < LOG_LINES - 1; ++i) strcpy(g_log[i], g_log[i + 1]);
    strncpy(g_log[LOG_LINES - 1], s, sizeof(g_log[0]) - 1);
    g_log[LOG_LINES - 1][sizeof(g_log[0]) - 1] = '\0';
    redraw();
}

static void error_alert(const char *msg)
{
    Str255 p;
    c2p(msg, p);
    ParamText(p, "\p", "\p", "\p");
    InitCursor();
    StopAlert(ALRT_ERROR, NULL);
}

/* ---- showing and hiding ---- */

static void show_window(void)
{
    ProcessSerialNumber me;
    ShowWindow(g_win);
    SelectWindow(g_win);
    if (GetCurrentProcess(&me) == noErr) SetFrontProcess(&me);
}

/* Hands the front to the Finder, so a hidden Boardcast steps aside. */
static void step_aside(void)
{
    ProcessSerialNumber psn;
    ProcessInfoRec info;
    psn.highLongOfPSN = 0;
    psn.lowLongOfPSN = 0;                /* kNoProcess: start of the list */
    while (GetNextProcess(&psn) == noErr) {
        memset(&info, 0, sizeof(info));
        info.processInfoLength = sizeof(info);
        if (GetProcessInformation(&psn, &info) == noErr && info.processSignature == BC_FINDER) {
            SetFrontProcess(&psn);
            return;
        }
    }
}

static void hide_window(void)
{
    HideWindow(g_win);
}

/* ---- window, menus, dialogs ---- */

static void draw_window(void)
{
    int i;
    Rect r = g_win->portRect;
    SetPort(g_win);
    EraseRect(&r);
    TextFont(kFontIDGeneva);
    TextSize(9);
    TextFace(bold);
    MoveTo(8, 14);
    DrawText(g_status, 0, (short)strlen(g_status));
    TextFace(normal);
    MoveTo(0, 20);
    LineTo(r.right, 20);
    for (i = 0; i < LOG_LINES; ++i) {
        MoveTo(8, (short)(34 + i * 12));
        DrawText(g_log[i], 0, (short)strlen(g_log[i]));
    }
}

static void do_connect_dialog(void)
{
    DialogPtr dlg = GetNewDialog(DLOG_CONNECT, NULL, (WindowPtr)-1);
    short item = 0, type;
    Handle h;
    Rect box;
    Str255 text;
    char entered[64];
    if (!dlg) return;
    GetDialogItem(dlg, 4, &type, &h, &box);
    c2p(core_hub, text);
    SetDialogItemText(h, text);
    SelectDialogItemText(dlg, 4, 0, 32767);
    InitCursor();
    for (;;) {
        ModalDialog(NULL, &item);
        if (item == 2) break;
        if (item != 1) continue;
        GetDialogItemText(h, text);
        p2c(text, entered, sizeof(entered));
        if (entered[0] && core_parse_hub(entered) != 0) {
            SysBeep(10);                /* only a.b.c.d:port or empty */
            SelectDialogItemText(dlg, 4, 0, 32767);
            continue;
        }
        break;
    }
    DisposeDialog(dlg);
    if (item == 1) {
        strcpy(core_hub, entered);
        core_save_prefs();
        core_start();
    }
}

static void update_menus(void)
{
    SetMenuItemText(g_file, FI_WINDOW, window_shown() ? "\pHide Status Window" : "\pShow Status Window");
    CheckItem(g_file, FI_HIDE_START, core_hide_at_start != 0);
}

static void do_menu(long choice)
{
    short menu = (short)(choice >> 16), item = (short)(choice & 0xFFFF);
    HiliteMenu(0);                      /* before any dialog opens */
    if (menu == MENU_APPLE) {
        if (item == 1) {
            Str255 v;
            c2p(BC_VERSION, v);
            InitCursor();
            ParamText(v, "\p", "\p", "\p");
            NoteAlert(ALRT_ABOUT, NULL);
        } else {
            Str255 name;
            GetMenuItemText(g_apple, item, name);
            OpenDeskAcc(name);
        }
    } else if (menu == MENU_FILE) {
        switch (item) {
        case FI_CONNECT: do_connect_dialog(); break;
        case FI_FIND: core_find(); break;
        case FI_DISCONNECT: core_disconnect(); break;
        case FI_WINDOW: if (window_shown()) hide_window(); else show_window(); break;
        case FI_HIDE_START: core_hide_at_start = !core_hide_at_start; core_save_prefs(); break;
        case FI_QUIT: g_quit = 1; break;
        }
    } else if (menu == MENU_EDIT) {
        SystemEdit((short)(item - 1));  /* for desk accessories */
    }
}

static void setup_menus(void)
{
    MenuHandle edit;
    g_apple = NewMenu(MENU_APPLE, "\p\x14");
    AppendMenu(g_apple, "\pAbout Boardcast...;(-");
    AppendResMenu(g_apple, 'DRVR');
    g_file = NewMenu(MENU_FILE, "\pFile");
    AppendMenu(g_file, "\pConnect to Hub.../K;Find Hub Automatically/F;Disconnect;(-;"
                       "Hide Status Window/W;Hide Window at Startup;(-;Quit/Q");
    edit = NewMenu(MENU_EDIT, "\pEdit");
    AppendMenu(edit, "\pUndo/Z;(-;Cut/X;Copy/C;Paste/V;Clear");
    InsertMenu(g_apple, 0);
    InsertMenu(g_file, 0);
    InsertMenu(edit, 0);
    DrawMenuBar();
}

/* ---- Apple Events: the Finder quits us at shutdown ---- */

static pascal OSErr ae_ignore(const AppleEvent *ev, AppleEvent *reply, long refcon)
{
    (void)ev; (void)reply; (void)refcon;
    return noErr;
}

static pascal OSErr ae_quit(const AppleEvent *ev, AppleEvent *reply, long refcon)
{
    (void)ev; (void)reply; (void)refcon;
    g_quit = 1;
    return noErr;
}

static void setup_apple_events(void)
{
    AEInstallEventHandler(kCoreEventClass, kAEOpenApplication, NewAEEventHandlerUPP(ae_ignore), 0, false);
    AEInstallEventHandler(kCoreEventClass, 'odoc', NewAEEventHandlerUPP(ae_ignore), 0, false);
    AEInstallEventHandler(kCoreEventClass, 'pdoc', NewAEEventHandlerUPP(ae_ignore), 0, false);
    AEInstallEventHandler(kCoreEventClass, kAEQuitApplication, NewAEEventHandlerUPP(ae_quit), 0, false);
}

static void do_event(EventRecord *ev)
{
    WindowPtr w;
    switch (ev->what) {
    case mouseDown:
        switch (FindWindow(ev->where, &w)) {
        case inMenuBar: update_menus(); do_menu(MenuSelect(ev->where)); break;
        case inSysWindow: SystemClick(ev, w); break;
        case inDrag: DragWindow(w, ev->where, &qd.screenBits.bounds); break;
        case inGoAway: if (TrackGoAway(w, ev->where)) hide_window(); break;
        case inContent: if (w != FrontWindow()) SelectWindow(w); break;
        }
        break;
    case keyDown:
    case autoKey:
        if (ev->modifiers & cmdKey) { update_menus(); do_menu(MenuKey((char)(ev->message & charCodeMask))); }
        break;
    case updateEvt:
        w = (WindowPtr)ev->message;
        BeginUpdate(w);
        if (w == g_win) draw_window();
        EndUpdate(w);
        break;
    case osEvt:
        if (((ev->message >> 24) & 0xFF) == BC_SUSPEND_RESUME) {
            g_background = !(ev->message & BC_RESUME_FLAG);
            if (!g_background && !window_shown()) show_window();   /* chosen in the Application menu */
            InitCursor();
        }
        break;
    case kHighLevelEvent:
        AEProcessAppleEvent(ev);
        break;
    }
}

static void do_command(int cmd)
{
    switch (cmd) {
    case BC_CMD_QUIT: g_quit = 1; break;
    case BC_CMD_FIND: core_find(); break;
    case BC_CMD_RECONNECT: core_start(); break;
    case BC_CMD_SHOW: show_window(); break;
    }
}

int main(void)
{
    Rect r;
    CoreHooks hooks;
    OSErr err;

    MaxApplZone();
    InitGraf(&qd.thePort);
    InitFonts();
    InitWindows();
    InitMenus();
    TEInit();
    InitDialogs(NULL);
    FlushEvents(everyEvent, 0);
    InitCursor();

    setup_menus();
    setup_apple_events();
    SetRect(&r, 40, 60, 400, 60 + 34 + LOG_LINES * 12);
    g_win = NewWindow(NULL, &r, "\pBoardcast", false, noGrowDocProc, (WindowPtr)-1, true, 0);

    hooks.status = hook_status;
    hooks.log = hook_log;
    err = core_init(&hooks, 0);
    if (err != noErr) {
        ShowWindow(g_win);
        error_alert("MacTCP is not installed or not set up (Control Panels > MacTCP).");
        return 0;
    }
    if (core_other_running()) {
        ShowWindow(g_win);
        error_alert("Boardcast is already running (perhaps as Boardcast Background).");
        return 0;
    }
    core_claim(0);
    hook_log("Boardcast " BC_VERSION " - universal clipboard, leaf");
    core_load_prefs();
#ifdef BC_SELFTEST
    strcpy(core_hub, BC_SELFTEST_HUB);
    core_hide_at_start = 0;
#endif
    if (core_hide_at_start) step_aside();
    else ShowWindow(g_win);
    core_start();

    while (!g_quit) {
        EventRecord ev;
        if (WaitNextEvent(everyEvent, &ev, core_sleep(g_background), NULL)) do_event(&ev);
        core_tick();
        do_command(core_take_command());
    }
    core_shutdown();
    return 0;
}
