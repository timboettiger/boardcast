/*
 * mac_net.c - Boardcast for classic Mac OS: TCP and UDP over MacTCP
 *
 * The csCodes are MacTCP's (Programmer's Guide): ipctl 15, UDP 20-24,
 * TCP 30-42. Asynchronous calls report "in progress" as ioResult 1.
 */
#include <string.h>

#include "mac_net.h"

/* The UDP blocks must match MacTCP's layout byte for byte. */
typedef char check_udp_create[(sizeof(BcUDPCreatePB) == 20) ? 1 : -1];
typedef char check_udp_receive[(sizeof(BcUDPReceivePB) == 26) ? 1 : -1];
typedef char check_udp_iopb[(sizeof(BcUDPiopb) == 58) ? 1 : -1];
typedef char check_tcp_iopb[(sizeof(TCPiopb) == 102) ? 1 : -1];

#define CS_UDP_CREATE    20
#define CS_UDP_READ      21
#define CS_UDP_BFRRETURN 22
#define CS_UDP_RELEASE   24
#define CS_TCP_CREATE    30
#define CS_TCP_ACTIVE    32
#define CS_TCP_SEND      34
#define CS_TCP_RCV       37
#define CS_TCP_STATUS    40
#define CS_TCP_ABORT     39
#define CS_TCP_RELEASE   42

#define IN_PROGRESS 1
#define TCPS_ESTABLISHED 8
#define ERR_COMMAND_TIMEOUT (-23016)

/* A cleared TCP block for the driver and the stream. */
static void tcp_pb(MacNet *mn, TCPiopb *pb, short cs)
{
    memset(pb, 0, sizeof(*pb));
    pb->ioCRefNum = mn->refnum;
    pb->csCode = cs;
    pb->tcpStream = mn->tcp;
}

static OSErr control_sync(void *pb) { return PBControlSync((ParmBlkPtr)pb); }
static OSErr control_async(void *pb) { return PBControlAsync((ParmBlkPtr)pb); }

OSErr mn_open(MacNet *mn)
{
    memset(mn, 0, sizeof(*mn));
    return OpenDriver("\p.IPP", &mn->refnum);
}

void mn_shutdown(MacNet *mn)
{
    mn_disconnect(mn);
    mn_udp_close(mn);
}

OSErr mn_connect_start(MacNet *mn, unsigned long ip, unsigned short port)
{
    TCPiopb pb;
    OSErr err;
    mn_disconnect(mn);
    mn->tcp_buf = NewPtr(MN_TCP_BUF);
    if (!mn->tcp_buf) return memFullErr;
    tcp_pb(mn, &pb, CS_TCP_CREATE);
    pb.csParam.create.rcvBuff = mn->tcp_buf;
    pb.csParam.create.rcvBuffLen = MN_TCP_BUF;
    err = control_sync(&pb);
    if (err != noErr) { DisposePtr(mn->tcp_buf); mn->tcp_buf = NULL; return err; }
    mn->tcp = pb.tcpStream;

    tcp_pb(mn, &mn->open_pb, CS_TCP_ACTIVE);
    mn->open_pb.csParam.open.ulpTimeoutValue = 20;     /* give up after 20 s */
    mn->open_pb.csParam.open.ulpTimeoutAction = 1;     /* abort */
    mn->open_pb.csParam.open.validityFlags = 0xC0;     /* both values above are set */
    mn->open_pb.csParam.open.commandTimeoutValue = 20;
    mn->open_pb.csParam.open.remoteHost = ip;
    mn->open_pb.csParam.open.remotePort = port;
    err = control_async(&mn->open_pb);
    if (err != noErr) { mn_disconnect(mn); return err; }
    mn->connecting = 1;
    return noErr;
}

int mn_connect_poll(MacNet *mn)
{
    if (!mn->connecting) return mn->tcp ? 1 : -1;
    if (mn->open_pb.ioResult == IN_PROGRESS) return 0;
    mn->connecting = 0;
    if (mn->open_pb.ioResult != noErr) { mn_disconnect(mn); return -1; }
    return 1;
}

int mn_send(MacNet *mn, const unsigned char *p, unsigned long n)
{
    while (n > 0) {
        TCPiopb pb;
        struct { unsigned short length; Ptr ptr; unsigned short end; } wds;
        unsigned long chunk = n > 8192UL ? 8192UL : n;
        if (!mn->tcp) return -1;
        wds.length = (unsigned short)chunk;
        wds.ptr = (Ptr)p;
        wds.end = 0;                                    /* ends the list */
        tcp_pb(mn, &pb, CS_TCP_SEND);
        pb.csParam.send.ulpTimeoutValue = 30;
        pb.csParam.send.ulpTimeoutAction = 1;
        pb.csParam.send.validityFlags = 0xC0;
        pb.csParam.send.pushFlag = 1;
        pb.csParam.send.wdsPtr = (Ptr)&wds;
        if (control_sync(&pb) != noErr) return -1;
        p += chunk;
        n -= chunk;
    }
    return 0;
}

int mn_recv_poll(MacNet *mn, unsigned char **data, unsigned long *n)
{
    TCPiopb pb;
    unsigned short avail;
    OSErr err;
    if (!mn->tcp) return -1;
    /* Ask first, then read exactly what is there: a read never has to wait,
       and no timeout is ever mistaken for the end of the connection. */
    tcp_pb(mn, &pb, CS_TCP_STATUS);
    if (control_sync(&pb) != noErr) return -1;
    avail = pb.csParam.status.amtUnreadData;
    if (avail == 0)
        return pb.csParam.status.connectionState == TCPS_ESTABLISHED ? 0 : -1;
    if (avail > MN_RCV_SIZE) avail = MN_RCV_SIZE;
    tcp_pb(mn, &pb, CS_TCP_RCV);
    pb.csParam.receive.commandTimeoutValue = 2;
    pb.csParam.receive.rcvBuff = (Ptr)mn->rcv_buf;
    pb.csParam.receive.rcvBuffLen = avail;
    err = control_sync(&pb);
    if (err == ERR_COMMAND_TIMEOUT) return 0;
    if (err != noErr) return -1;
    *data = mn->rcv_buf;
    *n = pb.csParam.receive.rcvBuffLen;
    return *n > 0 ? 1 : 0;
}

void mn_disconnect(MacNet *mn)
{
    TCPiopb pb;
    if (mn->tcp) {
        tcp_pb(mn, &pb, CS_TCP_ABORT);
        control_sync(&pb);
        tcp_pb(mn, &pb, CS_TCP_RELEASE);
        control_sync(&pb);
        mn->tcp = NULL;
    }
    if (mn->tcp_buf) { DisposePtr(mn->tcp_buf); mn->tcp_buf = NULL; }
    mn->connecting = 0;
}

/* A cleared UDP block for the driver and the stream. */
static void udp_pb(MacNet *mn, BcUDPiopb *pb, short cs)
{
    memset(pb, 0, sizeof(*pb));
    pb->ioCRefNum = mn->refnum;
    pb->csCode = cs;
    pb->udpStream = mn->udp;
}

OSErr mn_udp_listen(MacNet *mn, unsigned short port)
{
    BcUDPiopb pb;
    OSErr err;
    mn_udp_close(mn);
    mn->udp_buf = NewPtr(MN_UDP_BUF);
    if (!mn->udp_buf) return memFullErr;
    udp_pb(mn, &pb, CS_UDP_CREATE);
    pb.csParam.create.rcvBuff = mn->udp_buf;
    pb.csParam.create.rcvBuffLen = MN_UDP_BUF;
    pb.csParam.create.localPort = port;
    err = control_sync(&pb);
    if (err != noErr) { DisposePtr(mn->udp_buf); mn->udp_buf = NULL; return err; }
    mn->udp = pb.udpStream;
    return noErr;
}

int mn_udp_poll(MacNet *mn, char *out, int size, unsigned long *from)
{
    if (!mn->udp) return -1;
    if (mn->udp_reading) {
        BcUDPiopb ret;
        int len;
        if (mn->udp_pb.ioResult == IN_PROGRESS) return 0;
        mn->udp_reading = 0;
        if (mn->udp_pb.ioResult == ERR_COMMAND_TIMEOUT) return 0;   /* ask again */
        if (mn->udp_pb.ioResult != noErr) return -1;
        len = (int)mn->udp_pb.csParam.receive.rcvBuffLen;
        if (len > size - 1) len = size - 1;
        memcpy(out, mn->udp_pb.csParam.receive.rcvBuff, (size_t)len);
        out[len] = '\0';
        *from = mn->udp_pb.csParam.receive.remoteHost;
        udp_pb(mn, &ret, CS_UDP_BFRRETURN);                       /* hand the buffer back */
        ret.csParam.receive.rcvBuff = mn->udp_pb.csParam.receive.rcvBuff;
        control_sync(&ret);
        return len;
    }
    udp_pb(mn, &mn->udp_pb, CS_UDP_READ);
    mn->udp_pb.csParam.receive.timeOut = 5;
    if (control_async(&mn->udp_pb) != noErr) return -1;
    mn->udp_reading = 1;
    return 0;
}

void mn_udp_close(MacNet *mn)
{
    BcUDPiopb pb;
    if (mn->udp) {
        udp_pb(mn, &pb, CS_UDP_RELEASE);      /* also ends a pending read */
        control_sync(&pb);
        mn->udp = NULL;
    }
    if (mn->udp_buf) { DisposePtr(mn->udp_buf); mn->udp_buf = NULL; }
    mn->udp_reading = 0;
}
