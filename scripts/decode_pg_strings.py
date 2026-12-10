#!/usr/bin/env python3
"""
decode_pg_strings.py - resolve the pg config from the .NET payload

Reads Bachelor_decoded.bin, unpacks the inner PE in memory, opens its
.resources blob, and evaluates the c(a, b, key) string resolver.

Nothing is executed. Requires: dnfile.
"""

import argparse
import struct
import sys
from pathlib import Path

CIPHER_OFF = 0x1700
SIZE_OFF = 0x6A75C
TABLE_OFF = 0x6A760
MAX_OUT = 0x684B3

C1 = 2100157544
C2 = 485648943


def unpack(data: bytes) -> bytes:
    size = struct.unpack_from("<I", data, SIZE_OFF)[0]
    table = data[TABLE_OFF:TABLE_OFF + 4]
    cipher = data[CIPHER_OFF:CIPHER_OFF + size]
    plain = bytes(c ^ table[i & 3] ^ ((0xED + i) & 0xFF)
                  for i, c in enumerate(cipher))
    out = bytearray()
    i = 0
    while i < len(plain) and len(out) < MAX_OUT:
        b = plain[i]
        if b == 0xFF:
            out += bytes([plain[i + 2]]) * plain[i + 1]
            i += 3
        else:
            out.append(b)
            i += 1
    return bytes(out)


def i32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def resolve(res: bytes, a: int, b: int, key: int):
    aa = i32(a + 593)
    bb = i32(b - 331)
    idx = i32(i32(i32(aa ^ bb) * 17) // 27)
    pos = 7 + idx
    if pos < 0 or pos + 8 > len(res):
        return None
    v1, v2 = struct.unpack_from("<II", res, pos)
    off = ((v1 ^ C1) - 100) & 0xFFFFFFFF
    ln = ((v2 - 5) & 0xFFFFFFFF) ^ C2
    if not (0 <= off < len(res) and 0 <= ln < 20000 and off + ln <= len(res)):
        return None
    data = res[off:off + ln]
    return bytes(x ^ (key & 0xFF) for x in data)


FIELDS = {
    "b": (9942, 6254, 149),
    "c": (4569, 11136, 107),
    "d": (15300, 378, 78),
    "e": (57999, 56320, 122),
    "f": (46818, 34958, 46),
    "g": (13862, 2119, 170),
    "h": (24248, 24826, 121),
    "i": (38866, 42541, 251),
    "j": (56826, 57314, 217),
    "k": (144, 15713, 82),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shellcode", default="Bachelor_decoded.bin")
    args = ap.parse_args()

    try:
        import dnfile
    except ImportError:
        print("error: pip install dnfile", file=sys.stderr)
        return 2

    inner = unpack(Path(args.shellcode).read_bytes())
    pe = dnfile.dnPE(data=inner, fast_load=False)
    res = pe.net.resources[0].data

    for name, (a, b, key) in FIELDS.items():
        data = resolve(res, a, b, key)
        print(f"pg.{name} = {data!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
