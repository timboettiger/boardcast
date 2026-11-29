/*
 * mac_net.h - Boardcast for classic Mac OS: TCP and UDP over MacTCP
 *
 * MacTCP is driven through the .IPP driver with parameter blocks. Opening a
 * connection runs asynchronously; receiving asks TCPStatus first and then
 * reads only what has arrived. So the Mac never blocks while it waits for
 * the network. Open
 * Transport's MacTCP compatibility serves the same calls on later systems.
 */
#ifndef MAC_NET_H
#define MAC_NET_H

#include <Multiverse.h>

/* UDP parameter blocks: the open interfaces lack them, so they are laid out
   here after the MacTCP Programmer's Guide (68k alignment, 58 bytes). */
typedef struct {
    Ptr rcvBuff;
    unsigned long rcvBuffLen;
    ProcPtr notifyProc;
    unsigned short localPort;
    Ptr userDataPtr;
    unsigned short endingPort;
} BcUDPCreatePB;

typedef struct {
    unsigned short timeOut;
    unsigned long remoteHost;
    unsigned short remotePort;
    Ptr rcvBuff;
    unsigned short rcvBuffLen;
    unsigned short secondTimeStamp;
    Ptr userDataPtr;
    unsigned long destHost;
    unsigned short destPort;
} BcUDPReceivePB;

typedef struct {
    QElemPtr qLink;
    short qType;
    short ioTrap;
    Ptr ioCmdAddr;
    ProcPtr ioCompletion;
    OSErr ioResult;
    StringPtr ioNamePtr;
    short ioVRefNum;
    short ioCRefNum;
    short csCode;
    StreamPtr udpStream;
    union {
        BcUDPCreatePB create;
        BcUDPReceivePB receive;
    } csParam;
} BcUDPiopb;

#define MN_TCP_BUF  16384L       /* MacTCP's receive buffer per connection */
#define MN_UDP_BUF  4096L
#define MN_RCV_SIZE 2048

typedef struct {
    short refnum;                /* the .IPP driver, 0 = not open */
    StreamPtr tcp;
    Ptr tcp_buf;
    TCPiopb open_pb;
    int connecting;
    unsigned char rcv_buf[MN_RCV_SIZE];
    StreamPtr udp;
    Ptr udp_buf;
    BcUDPiopb udp_pb;
    int udp_reading;
} MacNet;

/**
 * Opens the MacTCP driver.
 * @return noErr, or the error of OpenDriver (MacTCP missing)
 */
OSErr mn_open(MacNet *mn);

/** Closes every stream (the driver itself stays open, as Apple asks). */
void mn_shutdown(MacNet *mn);

/**
 * Starts connecting to a hub; mn_connect_poll tells when it is done.
 * @param ip    IPv4 address, host byte order = network byte order on 68k
 * @param port  TCP port
 * @return noErr, or the error of TCPCreate/TCPActiveOpen
 */
OSErr mn_connect_start(MacNet *mn, unsigned long ip, unsigned short port);

/** @return 1 when connected, 0 while still trying, -1 if it failed */
int mn_connect_poll(MacNet *mn);

/** Sends n bytes; returns 0 on success, -1 if the connection broke. */
int mn_send(MacNet *mn, const unsigned char *p, unsigned long n);

/**
 * Collects received bytes without waiting.
 * @param data  set to the received bytes (valid until the next call)
 * @param n     set to their count
 * @return 1 with data, 0 if nothing came in, -1 if the connection ended
 */
int mn_recv_poll(MacNet *mn, unsigned char **data, unsigned long *n);

/** Drops the TCP connection and its stream. */
void mn_disconnect(MacNet *mn);

/** Starts listening for hub beacons on a UDP port; returns noErr or an error. */
OSErr mn_udp_listen(MacNet *mn, unsigned short port);

/**
 * Collects one received datagram without waiting.
 * @param out   buffer for the datagram, NUL-terminated
 * @param size  size of out
 * @param from  set to the sender's address
 * @return its length, 0 if none came in, -1 on failure
 */
int mn_udp_poll(MacNet *mn, char *out, int size, unsigned long *from);

/** Stops listening for beacons. */
void mn_udp_close(MacNet *mn);

#endif
