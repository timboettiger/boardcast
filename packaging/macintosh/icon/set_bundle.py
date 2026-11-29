#!/usr/bin/env python3
"""Sets the Finder's "has bundle" flag in MacBinary files (Retro68 leaves it
clear), so the Finder shows their own icon. Fixes the MacBinary II CRC.

Usage: set_bundle.py FILE.bin [...]
"""
import sys

def crc16(data):
    """CRC-16/XMODEM, as MacBinary II uses for its header."""
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc

for path in sys.argv[1:]:
    d = bytearray(open(path, 'rb').read())
    if crc16(d[:124]) != int.from_bytes(d[124:126], 'big'):
        sys.exit("%s: not a MacBinary II file (CRC does not match)" % path)
    d[73] |= 0x20                      # high byte of the Finder flags: kHasBundle
    d[124:126] = crc16(d[:124]).to_bytes(2, 'big')
    open(path, 'wb').write(d)
