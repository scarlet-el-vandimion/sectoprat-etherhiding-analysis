#!/usr/bin/env python3
"""
unpack_shellcode.py - static unpacker for Bachelor_decoded.bin

Recovered stub (x64, file offsets):

  ciphertext       @ 0x1700
  ciphertext size  @ 0x6A75C  (u32 LE)
  XOR key table    @ 0x6A760  (4 bytes)

  plain[i] = cipher[i] ^ table[i & 3] ^ ((0xED + i) & 0xFF)
  then RLE: 0xFF <count> <value> -> value * count

Output is a PE32+ .NET assembly. Nothing is executed.
"""

import argparse
import hashlib
import struct
import sys
from pathlib import Path

CIPHER_OFF = 0x1700
SIZE_OFF = 0x6A75C
TABLE_OFF = 0x6A760
MAX_OUT = 0x684B3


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
            count = plain[i + 1]
            value = plain[i + 2]
            out += bytes([value]) * count
            i += 3
        else:
            out.append(b)
            i += 1
    return bytes(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="Bachelor_decoded.bin")
    ap.add_argument("--output", default="inner_payload.bin")
    args = ap.parse_args()

    data = Path(args.input).read_bytes()
    inner = unpack(data)
    Path(args.output).write_bytes(inner)

    print(f"[+] {args.input}: {len(data)} bytes")
    print(f"    {args.output}: {len(inner)} bytes")
    print(f"    sha256: {hashlib.sha256(inner).hexdigest()}")
    print(f"    MZ: {inner[:2] == b'MZ'}")


if __name__ == "__main__":
    sys.exit(main())
