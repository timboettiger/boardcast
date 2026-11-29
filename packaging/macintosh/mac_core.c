/*
 * mac_core.c - Boardcast for classic Mac OS: the connection, the scrap, the
 * preferences and the shared status block, used by the window app
 * (mac_app.c) and the background-only app (mac_bg.c)
 *
 * The protocol and the text conversion live in bc_leaf.c and bc_text.c,
 * which the host test runs against a real hub.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mac_core.h"
#include "bc_leaf.h"
#include "mac_net.h"
#include "mac_image.h"

#define DISC_PORT  53701
#define RETRY_MAX  (60L * 60L)              /* at most a minute between attempts (ticks) */

/* Constants the open interfaces lack (Inside Macintosh values) */
#define BC_ON_SYSTEM_DISK  ((short)0x8000)  /* kOnSystemDisk */
#define BC_CREATE_FOLDER   1                /* kCreateFolder */

enum { ST_IDLE, ST_DISCOVER, ST_CONNECTING, ST_CONNECTED, ST_RETRY };

char core_hub[64];
int core_hide_at_start;

static CoreHooks g_hooks;
static MacNet g_net;
static BcLeaf g_leaf;
static BcShared *g_sh;
static int g_state = ST_IDLE;
static int g_seeded;
static short g_scrap_count;
static unsigned long g_ip;
static unsigned short g_port;
static long g_retry_at, g_backoff = 60;
#ifdef BC_SELFTEST
/* Test build (BOARDCAST_SELFTEST): joins BC_SELFTEST_HUB and, 3 s after each
   connect, copies a text into the scrap the way another app would, so the
   normal change detection sends it. */
static long g_selftest_at, g_selftest_pict_at;
#endif

/* ---- status ---- */

static void publish(int state)
{
    if (!g_sh) return;
    g_sh->state = (short)state;
    g_sh->heartbeat = TickCount();
}

static void status(int state, const char *text)
{
    if (g_sh) {
        strncpy(g_sh->status, text, sizeof(g_sh->status) - 1);
        g_sh->status[sizeof(g_sh->status) - 1] = '\0';
    }
    publish(state);
    if (g_hooks.status) g_hooks.status(text);
}

static void log_line(const char *text)
{
    if (g_hooks.log) g_hooks.log(text);
}

/* ---- the shared block ---- */

/* Writes the Gestalt function into the block: it stores the block's address
   in *response and returns noErr (pascal OSErr fn(OSType, long *)). */
static void make_gestalt_proc(BcShared *sh)
{
    unsigned char code[18];
    unsigned long a = (unsigned long)sh;
    code[0] = 0x20; code[1] = 0x6F; code[2] = 0x00; code[3] = 0x04;   /* movea.l 4(sp),a0 */
    code[4] = 0x20; code[5] = 0xBC;                                    /* move.l #a,(a0)   */
    code[6] = (unsigned char)(a >> 24); code[7] = (unsigned char)(a >> 16);
    code[8] = (unsigned char)(a >> 8); code[9] = (unsigned char)a;
    code[10] = 0x20; code[11] = 0x5F;                                  /* movea.l (sp)+,a0 */
    code[12] = 0x50; code[13] = 0x8F;                                  /* addq.l #8,sp     */
    code[14] = 0x42; code[15] = 0x57;                                  /* clr.w (sp)       */
    code[16] = 0x4E; code[17] = 0xD0;                                  /* jmp (a0)         */
    BlockMove(code, sh->gestalt_proc, sizeof(code));    /* BlockMove flushes the 68040 caches */
}

/* Finds the block, or makes one and publishes it with Gestalt. */
static BcShared *shared_attach(void)
{
    long v = 0;
    BcShared *sh;
    if (Gestalt(BC_GESTALT, &v) == noErr && v) {
        sh = (BcShared *)v;
        if (sh->magic == BC_MAGIC && sh->version == BC_SHARED_VER) return sh;
        return NULL;                    /* someone else's selector: stay out of it */
    }
    sh = (BcShared *)NewPtrSys(sizeof(BcShared));
    if (!sh) return NULL;
    memset(sh, 0, sizeof(BcShared));
    sh->magic = BC_MAGIC;
    sh->version = BC_SHARED_VER;
    make_gestalt_proc(sh);
    if (NewGestalt(BC_GESTALT, (SelectorFunctionUPP)sh->gestalt_proc) != noErr) {
        DisposePtr((Ptr)sh);
        return NULL;
    }
    return sh;
}

int core_other_running(void)
{
    return g_sh && g_sh->running && (TickCount() - g_sh->heartbeat) < BC_STALE_TICKS;
}

int core_take_command(void)
{
    int c;
    if (!g_sh) return BC_CMD_NONE;
    c = g_sh->command;
    g_sh->command = BC_CMD_NONE;
    return c;
}

/* ---- small helpers ---- */

/* "a.b.c.d" (and with port != NULL also ":port") to an address; 0 on success. */
static int parse_addr(const char *s, unsigned long *ip, unsigned short *port)
{
    unsigned a, b, c, d, pt = 0;
    int n = sscanf(s, "%u.%u.%u.%u:%u", &a, &b, &c, &d, &pt);
    if (n < 4 || a > 255 || b > 255 || c > 255 || d > 255) return -1;
    if (port) { if (n < 5 || pt == 0 || pt > 65535) return -1; *port = (unsigned short)pt; }
    *ip = ((unsigned long)a << 24) | ((unsigned long)b << 16) | ((unsigned long)c << 8) | d;
    return 0;
}

int core_parse_hub(const char *s)
{
    unsigned long ip;
    unsigned short port;
    return parse_addr(s, &ip, &port);
}

static void addr_text(unsigned long ip, unsigned short port, char *out)
{
    sprintf(out, "%lu.%lu.%lu.%lu:%u", (ip >> 24) & 255, (ip >> 16) & 255,
            (ip >> 8) & 255, ip & 255, (unsigned)port);
}

/* ---- the scrap ---- */

static char *scrap_read(unsigned long *n)
{
    Handle h = NewHandle(0);
    long off = 0, len;
    char *buf = NULL;
    *n = 0;
    if (!h) return NULL;
    len = GetScrap(h, 'TEXT', &off);
    if (len > 0) {
        buf = (char *)malloc((size_t)len);
        if (buf) {
            HLock(h);
            memcpy(buf, *h, (size_t)len);
            HUnlock(h);
            *n = (unsigned long)len;
        }
    }
    DisposeHandle(h);
    return buf;
}

static int op_clip_set(void *ctx, const char *p, unsigned long n)
{
    OSErr err;
    (void)ctx;
    ZeroScrap();
    err = PutScrap((long)n, 'TEXT', (Ptr)p);
    g_scrap_count = InfoScrap()->scrapCount;   /* our own change is no news */
    if (err == noErr && g_sh) g_sh->received++;
    return err == noErr ? 0 : -1;
}

static char *op_clip_get(void *ctx, unsigned long *n)
{
    (void)ctx;
    return scrap_read(n);
}

static unsigned char *op_image_alloc(void *ctx, unsigned long n)
{
    (void)ctx;
    return mi_alloc(n);
}

static void op_image_free(void *ctx, unsigned char *png)
{
    (void)ctx;
    mi_free(png);
}

static void op_image_done(void *ctx, unsigned char *png, unsigned long n)
{
    const char *why = "";
    (void)ctx;
    if (mi_png_to_scrap(png, n, &why) == 0) {
        g_scrap_count = InfoScrap()->scrapCount;   /* our own change is no news */
        if (g_sh) g_sh->received++;
#ifdef BC_SELFTEST
        log_line(why);
#endif
    } else {
        char msg[64];
        sprintf(msg, "Picture not shown: %s", why);
        log_line(msg);
    }
}

/* the scrap's picture as PNG, saying so in the log when it fails */
static unsigned char *scrap_png(unsigned long *n)
{
    unsigned char *png = mi_scrap_to_png(n);
    if (!png && mi_why[0]) {
        char msg[64];
        sprintf(msg, "Picture not sent: %s", mi_why);
        log_line(msg);
    }
    return png;
}

static unsigned char *op_image_get(void *ctx, unsigned long *n)
{
    (void)ctx;
    return scrap_png(n);
}

static int op_send(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    return mn_send(&g_net, p, n);
}

static void op_log(void *ctx, const char *msg)
{
    (void)ctx;
    log_line(msg);
}

/* ---- preferences: "Boardcast Prefs", line 1 the hub, then options ---- */

static OSErr prefs_folder(short *vref, long *dir)
{
    return FindFolder(BC_ON_SYSTEM_DISK, kPreferencesFolderType, BC_CREATE_FOLDER, vref, dir);
}

void core_load_prefs(void)
{
    short vref, ref;
    long dir, len;
    char buf[160], *nl;
    core_hub[0] = '\0';
    core_hide_at_start = 0;
    if (prefs_folder(&vref, &dir) != noErr) return;
    if (HOpenDF(vref, dir, "\pBoardcast Prefs", fsRdPerm, &ref) != noErr) return;
    len = sizeof(buf) - 1;
    if (FSRead(ref, &len, buf) != noErr && len <= 0) len = 0;
    FSClose(ref);
    buf[len] = '\0';
    nl = strchr(buf, '\r');
    if (nl) {
        *nl = '\0';
        core_hide_at_start = strstr(nl + 1, "hide") != NULL;
    }
    strncpy(core_hub, buf, sizeof(core_hub) - 1);
    core_hub[sizeof(core_hub) - 1] = '\0';
}

void core_save_prefs(void)
{
    short vref, ref;
    long dir, len;
    char buf[160];
    sprintf(buf, "%s\r%s\r", core_hub, core_hide_at_start ? "hide" : "");
    len = (long)strlen(buf);
    if (prefs_folder(&vref, &dir) != noErr) return;
    HCreate(vref, dir, "\pBoardcast Prefs", 'BcSt', 'pref');
    if (HOpenDF(vref, dir, "\pBoardcast Prefs", fsWrPerm, &ref) != noErr) return;
    FSWrite(ref, &len, buf);
    SetEOF(ref, len);
    FSClose(ref);
}

/* ---- connection states ---- */

static void start_discovery(void)
{
    char msg[64];
    mn_disconnect(&g_net);
    if (mn_udp_listen(&g_net, DISC_PORT) != noErr) {
        status(BC_SH_STOPPED, "Cannot listen for hubs (UDP)");
        g_state = ST_IDLE;
        return;
    }
    sprintf(msg, "Looking for a hub (UDP %u)...", (unsigned)DISC_PORT);
    status(BC_SH_SEARCHING, msg);
    g_state = ST_DISCOVER;
}

static void retry_later(const char *why)
{
    char msg[64];
    sprintf(msg, "%s - retrying in %ld s", why, g_backoff / 60);
    status(BC_SH_WAITING, msg);
    g_state = ST_RETRY;
    g_retry_at = TickCount() + g_backoff;
    g_backoff *= 2;
    if (g_backoff > RETRY_MAX) g_backoff = RETRY_MAX;
}

static void start_connect(void)
{
    char addr[32], msg[64];
    mn_udp_close(&g_net);
    addr_text(g_ip, g_port, addr);
    if (mn_connect_start(&g_net, g_ip, g_port) != noErr) {
        sprintf(msg, "Cannot reach %s", addr);
        retry_later(msg);
        return;
    }
    sprintf(msg, "Connecting to %s...", addr);
    status(BC_SH_CONNECTING, msg);
    g_state = ST_CONNECTING;
}

void core_start(void)
{
    mn_shutdown(&g_net);
    g_backoff = 60;
    if (core_hub[0] && parse_addr(core_hub, &g_ip, &g_port) == 0) start_connect();
    else start_discovery();
}

void core_find(void)
{
    core_hub[0] = '\0';
    core_save_prefs();
    core_start();
}

void core_disconnect(void)
{
    mn_shutdown(&g_net);
    g_state = ST_IDLE;
    status(BC_SH_STOPPED, "Disconnected");
}

static void lost(const char *why)
{
    mn_disconnect(&g_net);
    log_line(why);
    retry_later(why);
}

static void connected(void)
{
    char addr[32], msg[80];
    g_state = ST_CONNECTED;
    g_backoff = 60;
    if (!g_seeded) {                    /* an old scrap is not pushed to everyone */
        unsigned long n;
        char *cur = scrap_read(&n);
        if (cur) { bc_leaf_seed(&g_leaf, cur, n); free(cur); }
        g_seeded = 1;
    }
    g_scrap_count = InfoScrap()->scrapCount;
#ifdef BC_SELFTEST
    g_selftest_at = TickCount() + 180;
    g_selftest_pict_at = TickCount() + 20L * 60L;
#endif
    if (bc_leaf_start(&g_leaf) != 0) { lost("Connection lost"); return; }
    addr_text(g_ip, g_port, addr);
    sprintf(msg, "Connected to %s", addr);
    status(BC_SH_CONNECTED, msg);
    log_line(msg);
}

/* A beacon "BOARDCAST v1 <ip> <port>" from a hub. */
static void got_beacon(const char *text, unsigned long from)
{
    char magic[16], ip[64];
    unsigned port = 0;
    unsigned long addr;
    if (sscanf(text, "%15s v1 %63s %u", magic, ip, &port) != 3) return;
    if (strcmp(magic, "BOARDCAST") != 0 || port == 0 || port > 65535) return;
    if (parse_addr(ip, &addr, NULL) != 0 || (addr >> 24) == 127 || addr == 0) addr = from;
    g_ip = addr;
    g_port = (unsigned short)port;
    start_connect();
}

/* While connected: read what came in, then send the scrap if it changed. */
static void tick_connected(void)
{
    unsigned char *data;
    unsigned long n;
    int r, guard;
    for (guard = 0; guard < 8; ++guard) {      /* drain, but keep the Mac responsive */
        r = mn_recv_poll(&g_net, &data, &n);
        if (r == 0) break;
        if (r < 0) { lost("Connection lost"); return; }
        r = bc_leaf_feed(&g_leaf, data, n);
        if (r == BC_QUIT) { lost("The hub quit"); return; }
        if (r != BC_OK) { lost("Connection lost"); return; }
    }
#ifdef BC_SELFTEST
    if (g_selftest_at && TickCount() >= g_selftest_at) {
        static const char text[] = "Selbsttest: Gr\x9F\xA7" "e\rvom Mac \xDB";
        g_selftest_at = 0;
        ZeroScrap();
        PutScrap((long)(sizeof(text) - 1), 'TEXT', (Ptr)text);
        log_line("Self-test: copied a text");
    }
    if (g_selftest_pict_at && TickCount() >= g_selftest_pict_at) {
        g_selftest_pict_at = 0;
        mi_selftest_copy();
        log_line("Self-test: copied a picture");
    }
#endif
    if (InfoScrap()->scrapCount != g_scrap_count) {
        char *cur;
        g_scrap_count = InfoScrap()->scrapCount;
        cur = scrap_read(&n);
        if (cur && n > BC_MAX_PAYLOAD) {       /* too big for this Mac's memory */
            bc_leaf_seed(&g_leaf, cur, n);
            log_line("Clipboard over 64 KB, not sent");
            free(cur);
            cur = NULL;
        }
        if (cur) {
            r = bc_leaf_local(&g_leaf, cur, n);
            free(cur);
            if (r < 0) { lost("Connection lost"); return; }
            if (r > 0) {
                char msg[48];
                sprintf(msg, "Sent %lu bytes", n);
                log_line(msg);
                if (g_sh) g_sh->sent++;
            }
        } else {                                   /* no text: perhaps a picture */
            unsigned char *png = scrap_png(&n);
            if (png) {
                char msg[48];
                r = bc_leaf_send_image(&g_leaf, png, n);
                free(png);
                if (r < 0) { lost("Connection lost"); return; }
                sprintf(msg, "Sent a picture (%lu bytes)", n);
                log_line(msg);
                if (g_sh) g_sh->sent++;
            }
        }
    }
}

void core_tick(void)
{
    switch (g_state) {
    case ST_DISCOVER: {
        char buf[128];
        unsigned long from = 0;
        int n = mn_udp_poll(&g_net, buf, sizeof(buf), &from);
        if (n > 0) got_beacon(buf, from);
        else if (n < 0) start_discovery();
        break;
    }
    case ST_CONNECTING: {
        int r = mn_connect_poll(&g_net);
        if (r > 0) connected();
        else if (r < 0) lost("No connection");
        break;
    }
    case ST_CONNECTED:
        tick_connected();
        break;
    case ST_RETRY:
        if (TickCount() >= g_retry_at) {
            if (core_hub[0]) start_connect(); else start_discovery();
        }
        break;
    }
    if (g_sh) {                          /* heartbeat for the Control Strip module */
        g_sh->heartbeat = TickCount();
        g_sh->running = 1;
    }
}

long core_sleep(int in_background)
{
    if (g_state == ST_IDLE || g_state == ST_RETRY) return 30;
    return in_background ? 6 : 2;
}

OSErr core_init(const CoreHooks *hooks, int faceless)
{
    BcLeafOps ops;
    OSErr err;
    g_hooks = *hooks;
    g_sh = shared_attach();
    err = mn_open(&g_net);
    if (err != noErr) return err;
    memset(&ops, 0, sizeof(ops));
    ops.send = op_send; ops.clip_set = op_clip_set; ops.clip_get = op_clip_get;
    ops.image_alloc = op_image_alloc; ops.image_done = op_image_done;
    ops.image_free = op_image_free; ops.image_get = op_image_get;
    ops.log = op_log; ops.ctx = NULL;
    bc_leaf_init(&g_leaf, &ops, 1);
    if (g_sh && !core_other_running()) {
        g_sh->faceless = (short)faceless;
        g_sh->command = BC_CMD_NONE;
        g_sh->sent = g_sh->received = 0;
    }
    return noErr;
}

/* Takes the shared block over once it is clear no other Boardcast runs. */
void core_claim(int faceless)
{
    if (!g_sh) { log_line("No shared status block"); return; }
    g_sh->running = 1;
    g_sh->faceless = (short)faceless;
    g_sh->heartbeat = TickCount();
#ifdef BC_SELFTEST
    {   /* the Control Strip module finds the block only through this call */
        long v = 0;
        OSErr err = Gestalt(BC_GESTALT, &v);
        log_line(err == noErr && v == (long)g_sh ? "Self-test: Gestalt 'BcSs' finds the status block"
                                                 : "Self-test: Gestalt 'BcSs' FAILED");
    }
#endif
}

void core_shutdown(void)
{
    mn_shutdown(&g_net);
    bc_leaf_free(&g_leaf);
    if (g_sh) {
        g_sh->running = 0;
        g_sh->state = BC_SH_STOPPED;
        strcpy(g_sh->status, "Boardcast is not running");
    }
}
