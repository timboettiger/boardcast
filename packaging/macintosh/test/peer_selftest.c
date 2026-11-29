/*
 * peer_selftest.c - the modern end of the emulator test
 *
 * Joins a hub as a plain leaf (UTF-8) while BoardcastSelfTest runs on the
 * emulated Mac, and checks the three ways text takes:
 *   1. the Mac copies a text -> it arrives here as UTF-8 with LF
 *   2. this leaf sends a text -> the Mac puts it on its scrap
 *   3. this leaf asks for the clipboards (UPDT) -> the Mac reads its scrap
 *      back and sends it, which shows what the scrap really holds
 *
 * Usage: peer_selftest PORT [SECONDS]   (waits up to SECONDS for the Mac, default 120)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../bc_leaf.h"
#include "../bc_png.h"

static int s = -1, got = 0, failures = 0;
static char clip[4096];
static unsigned long clip_len = 0;

static int p_send(void *ctx, const unsigned char *p, unsigned long n)
{
    (void)ctx;
    return send(s, p, (size_t)n, 0) == (ssize_t)n ? 0 : -1;
}
static int p_set(void *ctx, const char *p, unsigned long n)
{
    (void)ctx;
    if (n > sizeof(clip)) n = sizeof(clip);
    memcpy(clip, p, (size_t)n); clip_len = n; got++;
    return 0;
}
static char *p_get(void *ctx, unsigned long *n) { (void)ctx; *n = 0; return NULL; }

/* pictures: keep the last one that arrived */
static unsigned char *img = NULL;
static unsigned long img_n = 0;
static int img_got = 0;
static unsigned char *p_ialloc(void *ctx, unsigned long n) { (void)ctx; return (unsigned char *)malloc(n); }
static void p_ifree(void *ctx, unsigned char *p) { (void)ctx; free(p); }
static void p_idone(void *ctx, unsigned char *p, unsigned long n)
{
    (void)ctx;
    free(img);
    img = (unsigned char *)malloc(n);
    memcpy(img, p, (size_t)n);
    img_n = n;
    img_got++;
    if (getenv("PEER_DUMP")) {           /* keep the pictures to look at */
        char path[512];
        FILE *f;
        sprintf(path, "%s/peer_picture_%d.png", getenv("PEER_DUMP"), img_got);
        f = fopen(path, "wb");
        if (f) { fwrite(p, 1, (size_t)n, f); fclose(f); }
    }
}

/* the test picture: a 200x150 colour gradient */
#define TW 200
#define TH 150
static void test_pixel(unsigned long x, unsigned long y, unsigned char *o)
{
    o[0] = (unsigned char)(x * 255 / (TW - 1));
    o[1] = (unsigned char)(y * 255 / (TH - 1));
    o[2] = (unsigned char)((x + y) & 255);
}
static int test_row(void *ctx, unsigned long y, unsigned char *dst)
{
    unsigned long x;
    (void)ctx;
    for (x = 0; x < TW; ++x) test_pixel(x, y, dst + x * 3);
    return 0;
}

/* decoding what came back */
typedef struct { unsigned long w, h, bad, n; int gray; unsigned char px[3][3]; } Look;
static int look_header(void *ctx, unsigned long w, unsigned long h) { Look *l = (Look *)ctx; l->w = w; l->h = h; return 0; }
static int look_row_gradient(void *ctx, unsigned long y, const unsigned char *rgb)
{
    Look *l = (Look *)ctx;
    unsigned long x;
    unsigned char want[3];
    for (x = 0; x < l->w && x < TW; ++x) {
        test_pixel(x, y, want);
        {   /* the Mac keeps 5 bits per channel ("thousands of colours") */
            int c, off = 0;
            for (c = 0; c < 3; ++c) if (abs((int)want[c] - (int)rgb[x * 3 + c]) > 8) off = 1;
            if (off) l->bad++;
        }
        l->n++;
    }
    return 0;
}
static int look_row_drawing(void *ctx, unsigned long y, const unsigned char *rgb)
{
    Look *l = (Look *)ctx;
    if (y == 2) memcpy(l->px[0], rgb + 2 * 3, 3);        /* a corner: white */
    if (y == 60) { memcpy(l->px[1], rgb + 80 * 3, 3);   /* the middle: blue */
                   memcpy(l->px[2], rgb + 25 * 3, 3); }  /* the oval: red */
    return 0;
}
static void p_log(void *ctx, const char *m) { (void)ctx; printf("      [peer] %s\n", m); }

static void show(const char *what)
{
    unsigned long i;
    printf("      %s: \"", what);
    for (i = 0; i < clip_len; ++i) {
        unsigned char c = (unsigned char)clip[i];
        if (c == '\n') printf("\\n"); else if (c < 32) printf("\\x%02X", c); else putchar(c);
    }
    printf("\"\n");
}

/* Reads from the hub until a payload arrives or the time is up. */
static int wait_payload(BcLeaf *lf, int secs)
{
    time_t end = time(NULL) + secs;
    int before = got;
    while (time(NULL) < end && got == before) {
        fd_set rf; struct timeval tv = { 0, 200000 };
        FD_ZERO(&rf); FD_SET(s, &rf);
        if (select(s + 1, &rf, NULL, NULL, &tv) > 0) {
            unsigned char buf[4096];
            ssize_t r = recv(s, buf, sizeof(buf), 0);
            if (r <= 0) return 0;
            bc_leaf_feed(lf, buf, (unsigned long)r);
        }
    }
    return got > before;
}

static void check(int ok, const char *what)
{
    printf(ok ? "ok    %s\n" : "FAIL  %s\n", what);
    if (!ok) failures++;
}

static int same(const char *want)
{
    return clip_len == strlen(want) && memcmp(clip, want, clip_len) == 0;
}

int main(int argc, char **argv)
{
    BcLeaf lf; BcLeafOps ops; struct sockaddr_in a;
    int wait = argc > 2 ? atoi(argv[2]) : 120;
    unsigned char updt[8];
    if (argc < 2) { fprintf(stderr, "usage: peer_selftest PORT [SECONDS]\n"); return 2; }

    s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)atoi(argv[1]));
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) { perror("connect"); return 2; }
    memset(&ops, 0, sizeof(ops));
    ops.send = p_send; ops.clip_set = p_set; ops.clip_get = p_get; ops.log = p_log; ops.ctx = NULL;
    ops.image_alloc = p_ialloc; ops.image_done = p_idone; ops.image_free = p_ifree;
    bc_leaf_init(&lf, &ops, 0);
    bc_leaf_start(&lf);

    printf("      waiting up to %d s for the Mac's self-test text...\n", wait);
    check(wait_payload(&lf, wait), "1. the Mac's copied text reaches the hub");
    show("received");
    check(same("Selbsttest: Gr\xC3\xBC\xC3\x9F" "e\nvom Mac \xE2\x82\xAC"),
          "   as UTF-8 with LF (umlauts, euro)");

    sleep(1);
    bc_leaf_local(&lf, "Hallo Mac: Caf\xC3\xA9 \xE2\x98\x95\n", 21);
    sleep(3);                            /* the Mac writes its scrap */

    /* UPDT (system frame, type 5): the hub passes it to the other leaves */
    updt[0] = 0x11; updt[1] = 0x51;
    updt[2] = (unsigned char)(lf.sid >> 8); updt[3] = (unsigned char)lf.sid;
    updt[4] = updt[5] = updt[6] = 0; updt[7] = 0;
    send(s, updt, sizeof(updt), 0);
    check(wait_payload(&lf, 20), "2./3. after UPDT the Mac sends its scrap back");
    show("Mac's scrap");
    check(same("Hallo Mac: Caf\xC3\xA9 ?\n"),
          "   it holds the text sent to it (cup as '?', LF via CR and back)");

    /* 4. a picture for the Mac, then ask for its clipboard: it sends the PICT back as PNG */
    {
        unsigned long pn;
        unsigned char *png = bc_png_encode(TW, TH, 0, test_row, NULL, &pn);
        BcPngSink sink; Look l;
        int before = img_got;
        bc_leaf_send_image(&lf, png, pn);
        free(png);
        sleep(5);                        /* the Mac makes a PICT of it */
        send(s, updt, sizeof(updt), 0);
        { time_t end = time(NULL) + 30; while (img_got == before && time(NULL) < end) wait_payload(&lf, 1); }
        check(img_got > before, "4. a picture sent to the Mac comes back after UPDT");
        memset(&l, 0, sizeof(l));
        sink.header = look_header; sink.row = look_row_gradient; sink.ctx = &l;
        if (img_got > before && bc_png_decode(img, img_n, &sink) == BC_PNG_OK) {
            printf("      the Mac's scrap as PNG: %lux%lu, %lu of %lu pixels differ\n", l.w, l.h, l.bad, l.n);
            check(l.w == TW && l.h == TH && l.bad == 0, "   the picture sent, every pixel within 5-bit colour steps");
        } else {
            check(0, "   the returned PNG decodes");
        }
    }

    /* 5. the Mac copies a drawing by itself (20 s after connecting) */
    {
        BcPngSink sink; Look l;
        int before = img_got;
        time_t end = time(NULL) + 40;
        while (img_got == before && time(NULL) < end) wait_payload(&lf, 1);
        check(img_got > before, "5. a picture copied on the Mac arrives as PNG");
        memset(&l, 0, sizeof(l));
        sink.header = look_header; sink.row = look_row_drawing; sink.ctx = &l;
        if (img_got > before && bc_png_decode(img, img_n, &sink) == BC_PNG_OK) {
            printf("      %lux%lu, corner %02X%02X%02X, middle %02X%02X%02X, oval %02X%02X%02X\n", l.w, l.h,
                   l.px[0][0], l.px[0][1], l.px[0][2], l.px[1][0], l.px[1][1], l.px[1][2],
                   l.px[2][0], l.px[2][1], l.px[2][2]);
            check(l.w == 160 && l.h == 120, "   at its size, 160x120");
            check(l.px[0][0] > 200 && l.px[0][1] > 200 && l.px[0][2] > 200, "   white corner");
            check(l.px[1][2] > 150 && l.px[1][0] < 100, "   blue rectangle");
            check(l.px[2][0] > 150 && l.px[2][2] < 100, "   red oval");
        } else {
            check(0, "   the PNG decodes");
        }
    }

    close(s);
    printf(failures ? "\n%d check(s) failed\n" : "\nall checks passed\n", failures);
    return failures ? 1 : 0;
}
