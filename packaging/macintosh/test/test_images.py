#!/usr/bin/env python3
"""Tests the Mac's image code (via codec_tool) against zlib and Pillow.

Usage: test_images.py CODEC_TOOL WORKDIR
"""
import os
import random
import subprocess
import sys
import zlib

from PIL import Image

TOOL, WORK = sys.argv[1], sys.argv[2]
os.makedirs(WORK, exist_ok=True)
failures = 0


def check(ok, what):
    global failures
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        failures += 1


def run(*args):
    return subprocess.run([TOOL] + [str(a) for a in args], capture_output=True, text=True)


def path(name):
    return os.path.join(WORK, name)


def sample_data():
    rnd = random.Random(7)
    text = (b"Boardcast universal clipboard. " * 200) + bytes(rnd.randrange(256) for _ in range(5000))
    runs = b"".join(bytes([rnd.randrange(4)]) * rnd.randrange(1, 300) for _ in range(400))
    return {"text": text, "random": bytes(rnd.randrange(256) for _ in range(70000)), "runs": runs,
            "empty": b"", "one": b"x", "long-repeat": b"ab" * 40000}


# ---- deflate / inflate ----
for name, data in sample_data().items():
    open(path(name), "wb").write(data)
    r = run("deflate", path(name), path(name + ".z"))
    packed = open(path(name + ".z"), "rb").read() if r.returncode == 0 else b""
    try:
        back = zlib.decompress(packed, -15)
    except zlib.error as e:
        back = repr(e).encode()
    check(r.returncode == 0 and back == data,
          "deflate %-11s %6d -> %6d bytes, zlib unpacks it" % (name, len(data), len(packed)))
    for level in (0, 1, 6, 9):
        co = zlib.compressobj(level, zlib.DEFLATED, -15)
        open(path(name + ".zl"), "wb").write(co.compress(data) + co.flush())
        r = run("inflate", path(name + ".zl"), path(name + ".out"))
        check(r.returncode == 0 and open(path(name + ".out"), "rb").read() == data,
              "inflate %-11s zlib level %d" % (name, level))


# ---- PNG reading: every colour type, depth, filter, alpha ----
def picture(w, h):
    im = Image.new("RGBA", (w, h))
    px = im.load()
    for y in range(h):
        for x in range(w):
            px[x, y] = ((x * 255) // max(1, w - 1), (y * 255) // max(1, h - 1), (x * y) % 256,
                        255 if (x // 4 + y // 4) % 3 else (x * 9) % 256)
    return im


def expect(im):
    """What the decoder must produce: alpha composed onto white."""
    rgba = im.convert("RGBA")
    out = bytearray()
    for r, g, b, a in rgba.getdata():
        out += bytes(((c * a + 255 * (255 - a) + 127) // 255) for c in (r, g, b))
    return bytes(out)


base = picture(37, 23)
cases = {
    "rgb8": base.convert("RGB"), "rgba8": base, "gray8": base.convert("L"),
    "graya8": base.convert("LA"), "pal8": base.convert("RGB").quantize(200),
    "pal4": base.convert("RGB").quantize(16), "pal2": base.convert("RGB").quantize(4),
    "bw1": base.convert("1"), "rgb16": base.convert("RGB"),
}
for name, im in cases.items():
    f = path(name + ".png")
    if name == "rgb16":
        # 16 bits per channel: write it by hand (Pillow saves RGB as 8 bits)
        w, h = im.size
        rows = b"".join(b"\0" + b"".join(bytes([c, c ^ 0x5A]) for px in
                        [im.getpixel((x, y)) for x in range(w)] for c in px) for y in range(h))
        def chunk(t, d):
            return len(d).to_bytes(4, "big") + t + d + zlib.crc32(t + d).to_bytes(4, "big")
        open(f, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", w.to_bytes(4, "big") + h.to_bytes(4, "big")
                            + bytes([16, 2, 0, 0, 0])) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))
        want = im.tobytes()
    else:
        im.save(f, optimize=(name == "rgb8"))
        want = expect(Image.open(f))
    r = run("decode", f, path(name + ".rgb"))
    got = open(path(name + ".rgb"), "rb").read() if r.returncode == 0 else b""
    check(r.returncode == 0 and got == want, "decode %-6s %s" % (name, r.stderr.strip()))

# a photo-like image with all five filters (Pillow picks them per row)
photo = Image.effect_mandelbrot((300, 200), (-2, -1.2, 1, 1.2), 60).convert("RGB")
photo.save(path("photo.png"), optimize=True)
r = run("decode", path("photo.png"), path("photo.rgb"))
check(r.returncode == 0 and open(path("photo.rgb"), "rb").read() == photo.tobytes(), "decode photo 300x200, adaptive filters")

# palette with tRNS
pal = base.convert("RGB").quantize(64)
pal.info["transparency"] = 5
pal.save(path("trns.png"), transparency=5)
r = run("decode", path("trns.png"), path("trns.rgb"))
check(r.returncode == 0 and open(path("trns.rgb"), "rb").read() == expect(Image.open(path("trns.png"))),
      "decode palette with a transparent index")

# interlaced and damaged files are refused, not crashed on
base.convert("RGB").save(path("inter.png"))   # Pillow cannot write Adam7: set the flag by hand
inter = bytearray(open(path("inter.png"), "rb").read())
inter[28] = 1                                   # IHDR interlace method
inter[29:33] = zlib.crc32(bytes(inter[12:29])).to_bytes(4, "big")
open(path("inter.png"), "wb").write(inter)
check(run("decode", path("inter.png"), path("x.rgb")).returncode != 0, "decode refuses an interlaced PNG")
damaged = bytearray(open(path("photo.png"), "rb").read())
damaged[200:260] = bytes(60)
open(path("damaged.png"), "wb").write(damaged)
check(run("decode", path("damaged.png"), path("x.rgb")).returncode != 0, "decode refuses a damaged PNG")

# ---- shrinking ----
big = Image.effect_mandelbrot((1920, 1080), (-2, -1.2, 1, 1.2), 40).convert("RGB")
big.save(path("big.png"))
r = run("decode", path("big.png"), path("big.rgb"), 512, 384)
w, h = map(int, r.stdout.split()) if r.returncode == 0 else (0, 0)
check((w, h) == (512, 288), "1920x1080 shrinks to fit 512x384: %dx%d" % (w, h))
if (w, h) == (512, 288):
    got = Image.frombytes("RGB", (w, h), open(path("big.rgb"), "rb").read())
    ref = big.resize((w, h), Image.BOX)
    diff = sum(abs(a - b) for p, q in zip(got.getdata(), ref.getdata()) for a, b in zip(p, q)) / (w * h * 3)
    check(diff < 3, "  and looks like Pillow's box filter (mean difference %.2f)" % diff)

# ---- PNG writing ----
raw = photo.tobytes()
open(path("photo.raw"), "wb").write(raw)
r = run("encode", 300, 200, path("photo.raw"), path("enc.png"))
ok = r.returncode == 0
if ok:
    im = Image.open(path("enc.png"))
    im.load()
    ok = im.size == (300, 200) and im.mode == "RGB" and im.tobytes() == raw
check(ok, "encode RGB 300x200: Pillow reads it back exactly (%d bytes)" % os.path.getsize(path("enc.png")))
r = run("encode1", 300, 200, path("photo.raw"), path("enc1.png"))
ok = r.returncode == 0
if ok:
    im = Image.open(path("enc1.png"))
    im.load()
    lum = Image.open(path("photo.png")).convert("L").resize((30, 20), Image.BOX)
    dith = im.convert("L").resize((30, 20), Image.BOX)
    diff = sum(abs(a - b) for a, b in zip(lum.getdata(), dith.getdata())) / 600
    ok = im.size == (300, 200) and im.mode == "1" and diff < 25
check(ok, "encode 1-bit dithered: Pillow reads it, it keeps the image's brightness")

print("\n%s" % ("%d check(s) failed" % failures if failures else "all checks passed"))
sys.exit(1 if failures else 0)
