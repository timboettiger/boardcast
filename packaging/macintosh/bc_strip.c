/*
 * bc_strip.c - Boardcast's Control Strip module (System 7.5 and later)
 *
 * Shows the Boardcast icon in the Control Strip, full while Boardcast is
 * connected, dimmed while it searches or waits, and offline while no
 * Boardcast runs. A click pops up its status and the commands Find Hub
 * Automatically, Reconnect, Show Boardcast and Quit Boardcast.
 *
 * It talks to whichever Boardcast runs (the window app or Boardcast
 * Background) through the status block published with Gestalt 'BcSs'
 * (bc_shared.h). It is a code resource ('sdev'): no globals of its own, its
 * state lives in a block it returns from sdevInitModule.
 *
 * Messages, feature bits and utility selectors follow Apple's ControlStrip.h
 * (Control Strip 1.4) and Technote OS 06.
 */
#include <string.h>
#include <Multiverse.h>
#include <Retro68Runtime.h>

#include "bc_shared.h"

/* Messages to a module */
enum { sdevInitModule = 0, sdevCloseModule = 1, sdevFeatures = 2, sdevGetDisplayWidth = 3,
       sdevPeriodicTickle = 4, sdevDrawStatus = 5, sdevMouseClick = 6, sdevSaveSettings = 7,
       sdevShowBalloonHelp = 8 };

/* sdevFeatures bits */
#define sdevWantMouseClicks  0
#define sdevKeepModuleLocked 3

#define svAllSmallData 0x0000FF00UL
#define ICON_ID        256
#define MENU_ID        23417          /* only for the pop-up while it is tracked */
#define WIDTH          16

/* Control Strip utilities (_ControlStripDispatch, selector in D0) */
pascal OSErr SBGetDetachIconSuite(Handle *theIconSuite, short theResID, unsigned long selector)
    M68K_INLINE(0x303C, 0x0507, 0xAAF2);
pascal short SBTrackPopupMenu(const Rect *moduleRect, MenuHandle theMenu)
    M68K_INLINE(0x303C, 0x0408, 0xAAF2);

typedef struct {
    Handle icon;
    MenuHandle menu;
    short drawn;                      /* what is shown: the look, -1 = nothing yet */
} Strip;

enum { LOOK_OFF, LOOK_DIM, LOOK_ON };

static BcShared *shared(void)
{
    long v = 0;
    BcShared *sh;
    if (Gestalt(BC_GESTALT, &v) != noErr || !v) return NULL;
    sh = (BcShared *)v;
    return (sh->magic == BC_MAGIC && sh->version == BC_SHARED_VER) ? sh : NULL;
}

static int alive(BcShared *sh)
{
    return sh && sh->running && (TickCount() - sh->heartbeat) < BC_STALE_TICKS;
}

static int look(void)
{
    BcShared *sh = shared();
    if (!alive(sh)) return LOOK_OFF;
    return sh->state == BC_SH_CONNECTED ? LOOK_ON : LOOK_DIM;
}

static void draw(Strip *g, const Rect *sr, GrafPtr port)
{
    GrafPtr old;
    Rect r;
    int l = look();
    GetPort(&old);
    SetPort(port);
    r.left = sr->left;
    r.right = (short)(r.left + 16);
    r.top = (short)(sr->top + ((sr->bottom - sr->top) - 16) / 2);
    r.bottom = (short)(r.top + 16);
    EraseRect(&r);
    if (g->icon)
        PlotIconSuite(&r, atNone, l == LOOK_ON ? ttNone : (l == LOOK_DIM ? ttDisabled : ttOffline), g->icon);
    g->drawn = (short)l;
    SetPort(old);
}

/* Appends one item without the Menu Manager reading metacharacters in it. */
static void add_item(MenuHandle m, const char *text, int enabled)
{
    Str255 p;
    size_t n = strlen(text);
    short item;
    if (n > 255) n = 255;
    p[0] = (unsigned char)n;
    memcpy(p + 1, text, n);
    AppendMenu(m, "\p ");
    item = CountMItems(m);
    SetMenuItemText(m, item, p);
    if (!enabled) DisableItem(m, item);
}

enum { IT_STATUS = 1, IT_SEP1, IT_FIND, IT_RECONNECT, IT_SHOW, IT_SEP2, IT_QUIT };

static void click(Strip *g, const Rect *sr)
{
    BcShared *sh = shared();
    int run = alive(sh), item;
    while (CountMItems(g->menu) > 0) DeleteMenuItem(g->menu, 1);
    if (!run) {
        add_item(g->menu, "Boardcast is not running", 0);
        add_item(g->menu, "Start Boardcast or Boardcast Background.", 0);
        SBTrackPopupMenu(sr, g->menu);
        return;
    }
    add_item(g->menu, sh->status[0] ? sh->status : "Boardcast", 0);
    AppendMenu(g->menu, "\p(-");
    add_item(g->menu, "Find Hub Automatically", 1);
    add_item(g->menu, "Reconnect", 1);
    add_item(g->menu, "Show Boardcast", !sh->faceless);
    AppendMenu(g->menu, "\p(-");
    add_item(g->menu, "Quit Boardcast", 1);
    item = SBTrackPopupMenu(sr, g->menu);
    switch (item) {
    case IT_FIND: sh->command = BC_CMD_FIND; break;
    case IT_RECONNECT: sh->command = BC_CMD_RECONNECT; break;
    case IT_SHOW: sh->command = BC_CMD_SHOW; break;
    case IT_QUIT: sh->command = BC_CMD_QUIT; break;
    }
}

pascal long BoardcastStrip(long message, long params, Rect *statusRect, GrafPtr statusPort)
{
    Strip *g = (Strip *)params;
    RETRO68_RELOCATE();
    switch (message) {
    case sdevInitModule:
        g = (Strip *)NewPtrSysClear(sizeof(Strip));
        if (!g) return -1;
        g->drawn = -1;
        if (SBGetDetachIconSuite(&g->icon, ICON_ID, svAllSmallData) != noErr) g->icon = NULL;
        g->menu = NewMenu(MENU_ID, "\pBoardcast");
        return (long)g;
    case sdevCloseModule:
        if (g) {
            if (g->icon) DisposeIconSuite(g->icon, true);
            if (g->menu) DisposeMenu(g->menu);
            DisposePtr((Ptr)g);
        }
        return 0;
    case sdevFeatures:
        return (1L << sdevWantMouseClicks) | (1L << sdevKeepModuleLocked);
    case sdevGetDisplayWidth:
        return WIDTH;
    case sdevPeriodicTickle:
        if (g && look() != g->drawn) draw(g, statusRect, statusPort);
        return 0;
    case sdevDrawStatus:
        if (g) draw(g, statusRect, statusPort);
        return 0;
    case sdevMouseClick:
        if (g && g->menu) click(g, statusRect);
        return 0;
    }
    return 0;
}
