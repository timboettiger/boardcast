/*
 * test_mac.c - host test of the classic Mac leaf (bc_leaf.c, bc_text.c)
 *
 * Checks the Mac Roman conversion, then runs two leaves through a real hub
 * (main.c): leaf A speaks like the Mac (Mac Roman, CR), leaf B like a modern
 * system (UTF-8, LF).
 *
 * Usage: test_mac [PORT]   (a hub must listen on 127.0.0.1:PORT; without a
 *                           port only the conversion is tested)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "../bc_leaf.h"
#include "../bc_text.h"

static int failures = 0;

#define CHECK(cond, what) do { if (cond) { printf("ok    %s\n", what); } \
    else { printf("FAIL  %s\n", what); failures++; } } while (0)

/* ---- conversion ---- */

static int same(const char *a, unsigned long an, const char *b)
{
    return an == (unsigned long)strlen(b) && memcmp(a, b, (size_t)an) == 0;
}

static void test_text(void)
{
    char mac[256], utf[768], back[768];
    unsigned long i, un, bn;
    int all = 1;

    /* every Mac Roman byte except CR survives the round trip */
    for (i = 0; i < 256; ++i) mac[i] = (char)i;
    un = bc_mac_to_utf8(mac, 256, utf);
    bn = bc_utf8_to_mac(utf, un, back);
    for (i = 0; i < 256; ++i) {
        unsigned char want = (unsigned char)(i == '\n' ? '\r' : i);
        if (bn != 256 || (unsigned char)back[i] != want) all = 0;
    }
    CHECK(all, "all 256 Mac Roman bytes survive Mac -> UTF-8 -> Mac");

    un = bc_mac_to_utf8("Gr\x9F\xA7" "e\rZeile", 11, utf);
    CHECK(same(utf, un, "Gr\xC3\xBC\xC3\x9F" "e\nZeile"), "umlauts and CR become UTF-8 and LF");

    { const char *in = "Caf\xC3\xA9 \xE2\x98\x95 \xE2\x82\xAC\r\nx\n"; bn = bc_utf8_to_mac(in, (unsigned long)strlen(in), back); }
    CHECK(same(back, bn, "Caf\x8E ? \xDB\rx\r"), "UTF-8 to Mac Roman: accents, '?' for the cup, euro, CRLF and LF");

    bn = bc_utf8_to_mac("a\xC3" "b\xFF" "c\xE2\x82", 7, back);
    CHECK(same(back, bn, "a?b?c?"), "broken UTF-8 becomes '?' without reading past the end");

    CHECK(bc_checksum((const unsigned char *)"abc", 3) == 0x0B885C8BUL, "djb2 checksum as in main.c");
}

/* ---- two leaves through a real hub ---- */

typedef struct {
    const char *name;
    int s;
    char clip[100000];
    unsigned long clip_len;
    int sets;
    BcLeaf lf;
} Peer;

static int p_send(void *ctx, const unsigned char *p, unsigned long n)
{
    Peer *pe = (Peer *)ctx;
    while (n > 0) {
        ssize_t w = send(pe->s, p, (size_t)n, 0);
        if (w <= 0) return -1;
        p += w; n -= (unsigned long)w;
    }
    return 0;
}

static int p_clip_set(void *ctx, const char *p, unsigned long n)
{
    Peer *pe = (Peer *)ctx;
    memcpy(pe->clip, p, (size_t)n);
    pe->clip_len = n;
    pe->sets++;
    return 0;
}

static char *p_clip_get(void *ctx, unsigned long *n)
{
    Peer *pe = (Peer *)ctx;
    char *c = (char *)malloc(pe->clip_len + 1);
    memcpy(c, pe->clip, (size_t)pe->clip_len);
    *n = pe->clip_len;
    return c;
}

static void p_log(void *ctx, const char *msg)
{
    printf("      [%s] %s\n", ((Peer *)ctx)->name, msg);
}

static int dial(unsigned short port)
{
    struct sockaddr_in a;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) { close(s); return -1; }
    return s;
}

static void peer_open(Peer *pe, const char *name, unsigned short port, int mac_text)
{
    BcLeafOps ops;
    memset(pe, 0, sizeof(*pe));
    pe->name = name;
    pe->s = dial(port);
    memset(&ops, 0, sizeof(ops));
    ops.send = p_send; ops.clip_set = p_clip_set; ops.clip_get = p_clip_get;
    ops.log = p_log; ops.ctx = pe;
    bc_leaf_init(&pe->lf, &ops, mac_text);
}

/* Reads whatever arrives for up to ms milliseconds, or until done() holds. */
static void pump(Peer **peers, int count, int ms, int (*done)(Peer **))
{
    int waited = 0;
    while (waited < ms && !(done && done(peers))) {
        fd_set rf; struct timeval tv; int i, maxfd = 0;
        FD_ZERO(&rf);
        for (i = 0; i < count; ++i) { FD_SET(peers[i]->s, &rf); if (peers[i]->s > maxfd) maxfd = peers[i]->s; }
        tv.tv_sec = 0; tv.tv_usec = 20000;
        if (select(maxfd + 1, &rf, NULL, NULL, &tv) > 0) {
            for (i = 0; i < count; ++i) {
                if (FD_ISSET(peers[i]->s, &rf)) {
                    unsigned char buf[4096];
                    ssize_t r = recv(peers[i]->s, buf, sizeof(buf), 0);
                    if (r > 0) bc_leaf_feed(&peers[i]->lf, buf, (unsigned long)r);
                }
            }
        }
        waited += 20;
    }
}

static int both_joined(Peer **p) { return p[0]->lf.sid != 0 && p[1]->lf.sid != 0; }
static int a_got(Peer **p) { return p[0]->sets > 0; }
static int b_got(Peer **p) { return p[1]->sets > 0; }

static void test_hub(unsigned short port)
{
    Peer *a = (Peer *)malloc(sizeof(Peer)), *b = (Peer *)malloc(sizeof(Peer));
    Peer *both[2];
    char big[70000];

    peer_open(a, "mac", port, 1);
    peer_open(b, "modern", port, 0);
    both[0] = a; both[1] = b;
    CHECK(a->s >= 0 && b->s >= 0, "both leaves reach the hub");
    if (a->s < 0 || b->s < 0) return;

    bc_leaf_seed(&a->lf, "old", 3);
    bc_leaf_start(&a->lf);
    bc_leaf_start(&b->lf);
    pump(both, 2, 3000, both_joined);
    CHECK(both_joined(both) && a->lf.sid != b->lf.sid, "JOIN gets each leaf its own SID by HELO");

    CHECK(bc_leaf_local(&a->lf, "old", 3) == 0, "the seeded clipboard is not sent");

    CHECK(bc_leaf_local(&a->lf, "Gr\x9F\xA7" "e\rZeile 2", 13) == 1, "the Mac sends its clipboard");
    pump(both, 2, 3000, b_got);
    CHECK(same(b->clip, b->clip_len, "Gr\xC3\xBC\xC3\x9F" "e\nZeile 2"), "the modern leaf gets UTF-8 with LF");

    b->sets = 0;
    CHECK(bc_leaf_local(&b->lf, "Caf\xC3\xA9 \xE2\x98\x95 \xE2\x82\xAC\n", 14) == 1, "the modern leaf sends");
    pump(both, 2, 3000, a_got);
    CHECK(same(a->clip, a->clip_len, "Caf\x8E ? \xDB\r"), "the Mac gets Mac Roman with CR");
    CHECK(bc_leaf_local(&a->lf, a->clip, a->clip_len) == 0, "the Mac does not echo what it received");
    pump(both, 2, 500, NULL);
    CHECK(b->sets == 0, "nothing comes back to the sender");

    a->sets = 0;
    memset(big, 'x', sizeof(big));
    bc_leaf_local(&b->lf, big, sizeof(big));
    pump(both, 2, 1500, NULL);
    CHECK(a->sets == 0, "a clipboard over 64 KB is skipped on the Mac");
    bc_leaf_local(&b->lf, "after", 5);
    pump(both, 2, 3000, a_got);
    CHECK(same(a->clip, a->clip_len, "after"), "the connection still works after a skipped frame");

    close(a->s); close(b->s);
    bc_leaf_free(&a->lf); bc_leaf_free(&b->lf);
    free(a); free(b);
}

int main(int argc, char **argv)
{
    test_text();
    if (argc > 1) test_hub((unsigned short)atoi(argv[1]));
    printf(failures ? "\n%d check(s) failed\n" : "\nall checks passed\n", failures);
    return failures ? 1 : 0;
}
