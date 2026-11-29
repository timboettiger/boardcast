/*
 * bc_shared.h - Boardcast for classic Mac OS: the status block that the app
 * (with or without a window) shares with the Control Strip module
 *
 * The app keeps it in the system heap and publishes its address with Gestalt
 * selector 'BcSs'. The block starts with the Gestalt function itself, a few
 * bytes of 68k code that return the block's address, so it outlives the app:
 * Gestalt selectors cannot be removed, and the module must never call into
 * a heap that is gone. A block nobody updates for BC_STALE_TICKS counts as
 * "Boardcast is not running".
 */
#ifndef BC_SHARED_H
#define BC_SHARED_H

#define BC_GESTALT      'BcSs'
#define BC_MAGIC        'BcSt'
#define BC_SHARED_VER   1
#define BC_STALE_TICKS  (5L * 60L)   /* 5 s without a heartbeat = not running */

/* state: what the app is doing */
enum { BC_SH_STOPPED, BC_SH_SEARCHING, BC_SH_CONNECTING, BC_SH_CONNECTED, BC_SH_WAITING };

/* command: set by the module, taken and cleared by the app */
enum { BC_CMD_NONE, BC_CMD_QUIT, BC_CMD_FIND, BC_CMD_RECONNECT, BC_CMD_SHOW };

typedef struct {
    unsigned char gestalt_proc[18];  /* pascal OSErr (OSType, long *): returns &block */
    short reserved;
    long magic;                      /* BC_MAGIC */
    short version;                   /* BC_SHARED_VER */
    short running;                   /* 1 while an app owns the block */
    short faceless;                  /* 1 for the background-only app */
    short state;                     /* BC_SH_* */
    long heartbeat;                  /* TickCount of the owner's last update */
    short command;                   /* BC_CMD_* */
    char status[64];                 /* status line, C string, Mac Roman */
    long sent, received;             /* clipboards since the app started */
} BcShared;

#endif
