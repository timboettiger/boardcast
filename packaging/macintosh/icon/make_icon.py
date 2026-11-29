#!/usr/bin/env python3
"""Draws the Boardcast icon (a clipboard sending waves) and writes the Mac
icon family as Rez source: ICN#, icl4, icl8 (32x32) and ics#, ics4, ics8
(16x16), plus a preview PNG.

Usage: make_icon.py OUT.r [PREVIEW.png] [ID ...]   (IDs default to 128)
"""
import sys
from PIL import Image

# semantic colours -> RGB
PAL = {
    'K': (0, 0, 0), 'D': (64, 64, 64), 'M': (128, 128, 128), 'G': (192, 192, 192),
    'W': (255, 255, 255), 'B': (102, 51, 0), 'T': (153, 102, 51), 'L': (0, 0, 221),
    'C': (0, 153, 255), 'P': (221, 221, 221),
}

BIG = """
................................
.........KKKKKK.................
........KGGGGGGK................
.......KGWGGGGGDK...............
...KKKKKGGKKKKGDKKKKK...........
..KTTTTKGGGGGGGDKBBBBK..........
..KTBBBKKKKKKKKKKBBBBK....L.....
..KTBKKKKKKKKKKKKKKBBK.....L....
..KTBKWWWWWWWWWWWWKBBK..L...L...
..KTBKWWWWWWWWWWWWKBBK...L..L...
..KTBKWKKKKKKKKWWWKBBK.C..L..L..
..KTBKWWWWWWWWWWWWKBBK..C.L..L..
..KTBKWKKKKKKKKKKWKBBK..C.L..L..
..KTBKWWWWWWWWWWWWKBBK..C.L..L..
..KTBKWKKKKKKKWWWWKBBK.C..L..L..
..KTBKWWWWWWWWWWWWKBBK...L..L...
..KTBKWKKKKKKKKKWWKBBK..L...L...
..KTBKWWWWWWWWWWWWKBBK.....L....
..KTBKWKKKKKKWWWWWKBBK....L.....
..KTBKWWWWWWWWWWWWKBBK..........
..KTBKWKKKKKKKKKKWKBBK..........
..KTBKWWWWWWWWWWWWKBBK..........
..KTBKWKKKKKKKKWWWKBBK..........
..KTBKWWWWWWWWWWWWKBBK..........
..KTBKWWWWWWWWWWWWKBBK..........
..KTBKWWWWWWWWWWWWKBBK..........
..KTBKKKKKKKKKKKKKKBBK..........
..KTBBBBBBBBBBBBBBBBBK..........
..KTBBBBBBBBBBBBBBBBBK..........
..KBBBBBBBBBBBBBBBBBBK..........
...KKKKKKKKKKKKKKKKKK...........
................................
"""

SMALL = """
....KKKK........
...KGGGDK.......
.KKKGKKDKKK.....
KTTKKKKKKBK..L..
KTKWWWWWKBK.L.L.
KTKWKKKWKBKC.L.L
KTKWWWWWKBKC.L.L
KTKWKKWWKBKC.L.L
KTKWWWWWKBK.L.L.
KTKWKKKWKBK..L..
KTKWWWWWKBK.....
KTKWWWWWKBK.....
KTKKKKKKKBK.....
KTBBBBBBBBK.....
KBBBBBBBBBK.....
.KKKKKKKKK......
"""

# The small icon's waves, set by hand: computed arcs look ragged at 16 px.
# (x, y, colour): an inner ")" of four pixels and an outer one of eight.
SMALL_WAVES = [(12, 6, 'C'), (13, 7, 'C'), (13, 8, 'C'), (12, 9, 'C'),
               (13, 4, 'L'), (14, 5, 'L'), (15, 6, 'L'), (15, 7, 'L'),
               (15, 8, 'L'), (15, 9, 'L'), (14, 10, 'L'), (13, 11, 'L')]

def grid(text, waves):
    """The drawn clipboard plus waves: either computed as arcs (centre x,
    centre y, radii, first column; inner arc cyan, the others blue) or a
    list of hand-set (x, y, colour) pixels after the first column."""
    import math
    if isinstance(waves, tuple) and isinstance(waves[0], list):
        pixels, first = waves
        rows = [list(r) for r in text.strip('\n').split('\n')]
        for r in rows:
            for x in range(first, len(r)):
                r[x] = '.'
        for x, y, ch in pixels:
            rows[y][x] = ch
        return [''.join(r) for r in rows]
    rows = [list(r) for r in text.strip('\n').split('\n')]
    assert all(len(r) == len(rows[0]) for r in rows), [len(r) for r in rows]
    cx, cy, radii, first = waves
    for y, r in enumerate(rows):
        for x in range(len(r)):
            if x >= first:
                r[x] = '.'
    for y, r in enumerate(rows):
        for x in range(first, len(r)):
            dx, dy = x + 0.5 - cx, y + 0.5 - cy
            d, ang = math.hypot(dx, dy), abs(math.degrees(math.atan2(dy, dx)))
            for k, rad in enumerate(radii):
                if abs(d - rad) < 0.6 and ang <= 40:
                    r[x] = 'C' if k == 0 else 'L'
    return [''.join(r) for r in rows]

def mac8():
    """The Mac 8-bit system palette: 6x6x6 cube without black, four ramps, black."""
    cube = [(r, g, b) for r in (255, 204, 153, 102, 51, 0) for g in (255, 204, 153, 102, 51, 0)
            for b in (255, 204, 153, 102, 51, 0)][:215]
    ramp = [238, 221, 187, 170, 136, 119, 85, 68, 34, 17]
    pal = cube + [(v, 0, 0) for v in ramp] + [(0, v, 0) for v in ramp] + [(0, 0, v) for v in ramp] \
        + [(v, v, v) for v in ramp] + [(0, 0, 0)]
    assert len(pal) == 256
    return pal

MAC4 = [(255, 255, 255), (252, 243, 5), (255, 100, 2), (221, 8, 6), (242, 8, 132), (70, 0, 165),
        (0, 0, 212), (2, 171, 234), (31, 183, 20), (0, 100, 17), (86, 44, 5), (144, 113, 58),
        (192, 192, 192), (128, 128, 128), (64, 64, 64), (0, 0, 0)]

def nearest(pal, rgb):
    return min(range(len(pal)), key=lambda i: sum((a - b) ** 2 for a, b in zip(pal[i], rgb)))

def bw(ch, x=0, y=0):
    """1 = black in the 1-bit icon: outlines and waves black, the board a
    50 % dither, its highlight white."""
    if ch == 'B':
        return (x + y) & 1
    return 1 if ch in 'KDLC' else 0

def bits(rows, pick):
    out = bytearray()
    for y, r in enumerate(rows):
        v = 0
        for x, ch in enumerate(r):
            v = (v << 1) | pick(ch, x, y)
        out += v.to_bytes(len(r) // 8, 'big')
    return bytes(out)

def mask_of(rows):
    """Everything drawn, with holes inside closed shapes filled."""
    h, w = len(rows), len(rows[0])
    outside = set()
    todo = [(x, y) for x in range(w) for y in (0, h - 1)] + [(x, y) for y in range(h) for x in (0, w - 1)]
    while todo:
        x, y = todo.pop()
        if (x, y) in outside or not (0 <= x < w and 0 <= y < h) or rows[y][x] != '.':
            continue
        outside.add((x, y))
        todo += [(x + 1, y), (x - 1, y), (x, y + 1), (x, y - 1)]
    return [''.join('.' if (x, y) in outside else 'K' for x in range(w)) for y in range(h)]

def depth(rows, pal, per_byte):
    out = bytearray()
    for r in rows:
        idx = [nearest(pal, PAL[ch]) if ch != '.' else 0 for ch in r]
        if per_byte == 2:
            out += bytes((idx[i] << 4) | idx[i + 1] for i in range(0, len(idx), 2))
        else:
            out += bytes(idx)
    return bytes(out)

def rez_data(kind, rid, data):
    hexs = data.hex().upper()
    lines = ['    $"%s"' % ' '.join(hexs[i:i + 4] for i in range(j, min(j + 64, len(hexs)), 4))
             for j in range(0, len(hexs), 64)]
    return "data '%s' (%d) {\n%s\n};\n" % (kind, rid, '\n'.join(lines))

def main():
    out = sys.argv[1]
    preview = sys.argv[2] if len(sys.argv) > 2 else None
    ids = [int(a) for a in sys.argv[3:]] or [128]
    big, small = grid(BIG, (17.0, 15.5, (6.6, 9.8, 13.0), 22)), grid(SMALL, (SMALL_WAVES, 11))
    assert len(big) == 32 and len(big[0]) == 32 and len(small) == 16 and len(small[0]) == 16
    p8 = mac8()
    parts = ["/* Boardcast icon family, made by make_icon.py - do not edit by hand */\n"]
    for rid in ids:
        parts.append(rez_data('ICN#', rid, bits(big, bw) + bits(mask_of(big), lambda ch, x, y: 1 if ch == 'K' else 0)))
        parts.append(rez_data('icl4', rid, depth(big, MAC4, 2)))
        parts.append(rez_data('icl8', rid, depth(big, p8, 1)))
        parts.append(rez_data('ics#', rid, bits(small, bw) + bits(mask_of(small), lambda ch, x, y: 1 if ch == 'K' else 0)))
        parts.append(rez_data('ics4', rid, depth(small, MAC4, 2)))
        parts.append(rez_data('ics8', rid, depth(small, p8, 1)))
    open(out, 'w').write('\n'.join(parts))
    if preview:
        sheet = Image.new('RGB', (32 * 8 + 16 * 8 + 48, 32 * 8 * 2 + 24), (170, 170, 170))
        for row, pal in enumerate([None, 'bw']):
            for img, scale, x0 in ((big, 8, 8), (small, 8, 32 * 8 + 32)):
                for y, r in enumerate(img):
                    for x, ch in enumerate(r):
                        if ch == '.':
                            continue
                        c = PAL[ch] if pal is None else ((0, 0, 0) if bw(ch, x, y) else (255, 255, 255))
                        if pal is None:
                            c = p8[nearest(p8, c)]
                        for dy in range(scale):
                            for dx in range(scale):
                                sheet.putpixel((x0 + x * scale + dx, 8 + row * (32 * 8 + 8) + y * scale + dy), c)
        sheet.save(preview)

if __name__ == '__main__':
    main()
