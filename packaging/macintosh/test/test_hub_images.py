#!/usr/bin/env python3
"""Pictures through a real hub to a real `boardcast leaf` on macOS, which
uses a pasteboard of its own (BOARDCAST_PASTEBOARD), so the clipboard of this
machine is not touched. A python peer speaks the wire protocol.

Usage: test_hub_images.py BOARDCAST_BINARY WORKDIR
"""
import io
import os
import socket
import subprocess
import sys
import time

from PIL import Image

BIN, WORK = os.path.abspath(sys.argv[1]), sys.argv[2]
PORT = 34011
BOARD = "boardcast-test-%d" % os.getpid()
os.makedirs(WORK, exist_ok=True)
failures = 0


def check(ok, what):
    global failures
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures += 1


JXA_GET = ('ObjC.import("AppKit");function run(a){var pb=$.NSPasteboard.pasteboardWithName(a[1]);'
           'var d=pb.dataForType("public.png");if(d.isNil())return "none";d.writeToFileAtomically(a[0],true);return "ok";}')
JXA_PUT = ('ObjC.import("AppKit");function run(a){var pb=$.NSPasteboard.pasteboardWithName(a[1]);'
           'var d=$.NSData.dataWithContentsOfFile(a[0]);pb.clearContents;pb.setDataForType(d,a[2]);return "ok";}')
JXA_DROP = ('ObjC.import("AppKit");function run(a){$.NSPasteboard.pasteboardWithName(a[0]).releaseGlobally;return "ok";}')


def board_get():
    f = os.path.join(WORK, "got.png")
    if os.path.exists(f):
        os.remove(f)
    r = subprocess.run(["osascript", "-l", "JavaScript", "-e", JXA_GET, f, BOARD], capture_output=True, text=True)
    return open(f, "rb").read() if r.stdout.strip() == "ok" else None


def board_put(data, uti):
    f = os.path.join(WORK, "put.bin")
    open(f, "wb").write(data)
    subprocess.run(["osascript", "-l", "JavaScript", "-e", JXA_PUT, f, BOARD, uti], capture_output=True)


def frame(sys_, typ, sid, payload=b""):
    return bytes([0x10 | (1 if sys_ else 0), (typ << 4) | 1, sid >> 8, sid & 255]) + \
        len(payload).to_bytes(3, "big") + payload + b"\0"


class Peer:
    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT))
        self.buf = b""
        self.sid = 0

    def read_frames(self, secs):
        out, end = [], time.time() + secs
        self.s.settimeout(0.2)
        while time.time() < end:
            try:
                d = self.s.recv(65536)
                if not d:
                    break
                self.buf += d
            except socket.timeout:
                pass
            while len(self.buf) >= 8:
                n = int.from_bytes(self.buf[4:7], "big")
                if len(self.buf) < 8 + n:
                    break
                f = (self.buf[0] & 1, self.buf[1] >> 4, self.buf[7:7 + n])
                self.buf = self.buf[8 + n:]
                out.append(f)
                if f[0] and f[1] == 3 and len(f[2]) == 2:
                    self.sid = int.from_bytes(f[2], "big")
            if out and secs < 0:
                break
        return out

    def wait_image(self, secs):
        end = time.time() + secs
        while time.time() < end:
            for sys_, typ, data in self.read_frames(0.5):
                if not sys_ and typ == 9:
                    return data
        return None


shim = os.path.join(WORK, "shim")
os.makedirs(shim, exist_ok=True)
for tool in ("pbpaste", "pbcopy"):                     # no text on this test's clipboard
    p = os.path.join(shim, tool)
    open(p, "w").write("#!/bin/sh\ncat >/dev/null 2>&1 </dev/null\nexit 0\n")
    os.chmod(p, 0o755)

photo = Image.effect_mandelbrot((320, 200), (-2, -1.2, 1, 1.2), 50).convert("RGB")
png_a = io.BytesIO(); photo.save(png_a, "PNG"); png_a = png_a.getvalue()
second = Image.linear_gradient("L").resize((160, 120)).convert("RGB")
tiff_b = io.BytesIO(); second.save(tiff_b, "TIFF"); tiff_b = tiff_b.getvalue()

hub = subprocess.Popen([BIN, "hub://127.0.0.1:%d" % PORT], env=dict(os.environ, PATH="/var/empty"),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1)
leaf = subprocess.Popen([BIN, "leaf://127.0.0.1:%d" % PORT],
                        env=dict(os.environ, PATH=shim + ":/usr/bin:/bin", BOARDCAST_PASTEBOARD=BOARD),
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    time.sleep(1.5)
    peer = Peer()
    peer.s.sendall(frame(1, 2, 0))                     # JOIN
    peer.read_frames(1.5)
    check(peer.sid != 0, "the peer joins the hub")

    peer.s.sendall(frame(0, 9, peer.sid, png_a))       # a picture for everyone
    time.sleep(4)
    got = board_get()
    check(got == png_a, "the leaf puts the PNG on its pasteboard unchanged (%d bytes)" % len(png_a))
    check(peer.wait_image(4) is None, "and does not send it back")

    board_put(tiff_b, "public.tiff")                   # someone copies a TIFF there
    data = peer.wait_image(10)
    ok = data is not None
    if ok:
        im = Image.open(io.BytesIO(data))
        ok = im.format == "PNG" and im.size == (160, 120) and im.convert("RGB").tobytes() == second.tobytes()
    check(ok, "a copied TIFF reaches the peer as an exact PNG")
finally:
    leaf.kill(); hub.kill()
    subprocess.run(["osascript", "-l", "JavaScript", "-e", JXA_DROP, BOARD], capture_output=True)

print("\n%s" % ("%d check(s) failed" % failures if failures else "all checks passed"))
sys.exit(1 if failures else 0)
