#!/usr/bin/env python3
"""Turns QEMU's screen dump, a PPM, into a PNG a person can look at. QEMU here has no PNG support.

    ppm2png.py <in.ppm> <out.png>
"""
import struct
import sys
import zlib


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


raw = open(sys.argv[1], "rb").read()
fields = raw.split(maxsplit=4)
if fields[0] != b"P6":
    raise SystemExit("not a binary PPM")
width, height, depth = int(fields[1]), int(fields[2]), int(fields[3])
pixels = raw[raw.index(fields[3], raw.index(fields[2]) + len(fields[2])) + len(fields[3]) + 1 :]
rows = b"".join(b"\0" + pixels[y * width * 3 : (y + 1) * width * 3] for y in range(height))
with open(sys.argv[2], "wb") as out:
    out.write(b"\x89PNG\r\n\x1a\n")
    out.write(chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)))
    out.write(chunk(b"IDAT", zlib.compress(rows, 9)))
    out.write(chunk(b"IEND", b""))
