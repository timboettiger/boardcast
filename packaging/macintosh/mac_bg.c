/*
 * mac_bg.c - Boardcast Background for classic Mac OS: the leaf as a
 * background-only app (no window, no menu, no icon in the Application menu)
 *
 * It joins the hub "Boardcast Prefs" names (set it with the Boardcast app's
 * File > Connect to Hub...), or finds one. Put it in the Startup Items folder
 * to have it run all the time. Its status shows in the Control Strip module;
 * it quits from there or by the Finder's quit Apple Event (at shutdown).
 * Only one Boardcast runs at a time: started while the window app runs, it
 * quits at once. Problems are reported with the Notification Manager, the
 * only way such an app may speak up.
 */
#include <string.h>

#include "mac_core.h"

static int g_quit = 0;

/* Posts a note; the record lives in the system heap, as the app may be gone
   before the user reads it, and removes itself once it was shown. */
static void notify(const char *msg)
{
    NMRec *nm = (NMRec *)NewPtrSys(sizeof(NMRec) + 256);
    unsigned char *text;
    size_t n = strlen(msg);
    if (!nm) return;
    memset(nm, 0, sizeof(NMRec));
    text = (unsigned char *)(nm + 1);
    if (n > 255) n = 255;
    text[0] = (unsigned char)n;
    memcpy(text + 1, msg, n);
    nm->qType = 8;                       /* nmType */
    nm->nmMark = 0;
    nm->nmStr = text;
    nm->nmResp = (ProcPtr)-1;            /* remove the note once it was shown */
    NMInstall(nm);
}

static void hook_status(const char *s) { (void)s; }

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

int main(void)
{
    CoreHooks hooks;

    MaxApplZone();
    InitGraf(&qd.thePort);               /* no window, but pictures are drawn offscreen */
    InitFonts();
    AEInstallEventHandler(kCoreEventClass, kAEOpenApplication, NewAEEventHandlerUPP(ae_ignore), 0, false);
    AEInstallEventHandler(kCoreEventClass, kAEQuitApplication, NewAEEventHandlerUPP(ae_quit), 0, false);

    hooks.status = hook_status;
    hooks.log = NULL;
    if (core_init(&hooks, 1) != noErr) {
        notify("Boardcast Background: MacTCP is not installed or not set up.");
        return 0;
    }
    if (core_other_running()) return 0;  /* the window app runs already */
    core_claim(1);
    core_load_prefs();
#ifdef BC_SELFTEST
    strcpy(core_hub, BC_SELFTEST_HUB);
#endif
    core_start();

    while (!g_quit) {
        EventRecord ev;
        if (WaitNextEvent(everyEvent, &ev, core_sleep(1), NULL) && ev.what == kHighLevelEvent)
            AEProcessAppleEvent(&ev);
        core_tick();
        switch (core_take_command()) {
        case BC_CMD_QUIT: g_quit = 1; break;
        case BC_CMD_FIND: core_find(); break;
        case BC_CMD_RECONNECT: core_start(); break;
        }
    }
    core_shutdown();
    return 0;
}
