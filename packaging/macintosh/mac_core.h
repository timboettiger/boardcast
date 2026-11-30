/*
 * mac_core.h - Boardcast for classic Mac OS: what the window app and the
 * background-only app share - the connection, the scrap, the preferences
 * and the status block for the Control Strip module
 */
#ifndef MAC_CORE_H
#define MAC_CORE_H

#include <Multiverse.h>
#include "bc_shared.h"

#define BC_VERSION "0.4.0"

typedef struct {
    /** A new status line (also published in the shared block). */
    void (*status)(const char *text);
    /** A line for the log (may be NULL). */
    void (*log)(const char *text);
} CoreHooks;

extern char core_hub[64];       /* "a.b.c.d:port" from the preferences, "" = find a hub */
extern int core_hide_at_start;  /* window app: start hidden */

/**
 * Opens MacTCP and the shared status block.
 * @param hooks     where status and log lines go (copied)
 * @param faceless  1 for the background-only app
 * @return noErr, or the error of opening MacTCP
 */
OSErr core_init(const CoreHooks *hooks, int faceless);

/** 1 if another Boardcast already owns the shared block and is alive. */
int core_other_running(void);

/** Takes the shared block over (call once it is clear no other Boardcast runs). */
void core_claim(int faceless);

/** 0 if s is a hub address "a.b.c.d:port". */
int core_parse_hub(const char *s);

/** Loads and saves "Boardcast Prefs" in the Preferences folder. */
void core_load_prefs(void);
void core_save_prefs(void);

/** Starts as the preferences say: the fixed hub, or finding one. */
void core_start(void);

/** Forgets the fixed hub, saves that and starts finding a hub. */
void core_find(void);

/** Drops the connection and stops. */
void core_disconnect(void);

/** Does the network work that is due; call it after every event. */
void core_tick(void);

/** How long WaitNextEvent may sleep (ticks). */
long core_sleep(int in_background);

/** The command the Control Strip module left (BC_CMD_*), cleared on reading. */
int core_take_command(void);

/** Closes everything and marks the shared block as not running. */
void core_shutdown(void);

#endif
