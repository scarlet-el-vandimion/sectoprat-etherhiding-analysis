#!/usr/bin/env python3
"""
decode_autoit_rc4.py - static decoders for the loader stage

  1. RC4-decrypt bachelor.log with the AutoIt loader key.
  2. Extract the compiled AutoIt EA06 script from Analyst041.cfg.

No sample is executed. Only bytes are read and transformed.
"""

import argparse
import sys
from pathlib import Path
from struct import pack, unpack_from

RC4_KEY_HEX = "0abb64ba1045e725a372b058d8381e5d"


def rc4(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for k, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[k] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


class LAME:
    """AutoIt 'LAME' keystream generator."""

    def __init__(self):
        self.c0 = 0
        self.c1 = 0
        self.grp1 = [0] * 17

    @staticmethod
    def _rol(x, y):
        return ((x << (y & 31)) | (x >> (32 - (y & 31)))) & 0xFFFFFFFF

    def _fpusht(self):
        rolled = (self._rol(self.grp1[self.c0], 9) +
                  self._rol(self.grp1[self.c1], 13)) & 0xFFFFFFFF
        self.grp1[self.c0] = rolled
        self.c0 = 16 if self.c0 == 0 else self.c0 - 1
        self.c1 = 16 if self.c1 == 0 else self.c1 - 1
        low = (rolled << 20) & 0xFFFFFFFF
        high = ((rolled >> 12) | 0x3FF00000) & 0xFFFFFFFF
        return unpack_from("<d", pack("<II", low, high))[0] - 1.0

    def srand(self, seed):
        for i in range(17):
            seed = (1 - seed * 0x53A9B4FB) & 0xFFFFFFFF
            self.grp1[i] = seed
        self.c0 = 0
        self.c1 = 10
        for _ in range(9):
            self._fpusht()

    def next_byte(self):
        self._fpusht()
        return int(self._fpusht() * 256.0)


def lame_decrypt(data: bytes, seed: int) -> bytes:
    lam = LAME()
    lam.srand(seed)
    return bytes(b ^ lam.next_byte() for b in data)


class ByteStream:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def get(self, n):
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.get(1)[0]

    def u32(self):
        return int.from_bytes(self.get(4), "little")

    def skip(self, n):
        self.pos += n


class BitStream:
    def __init__(self, data):
        self.bits = "".join(bin(x)[2:].zfill(8) for x in data)
        self.pos = 0

    def get(self, n):
        v = self.bits[self.pos:self.pos + n]
        self.pos += n
        return int(v, 2)


def _read_match_len(bs: BitStream) -> int:
    vec = ((3, 2, 0b11), (6, 3, 0b111), (13, 5, 0b11111),
           (44, 8, 255), (299, 8, 255))
    length = add = 0
    for length, bits, more in vec:
        add = bs.get(bits)
        if add != more:
            return length + add
    while True:
        length += more
        add = bs.get(bits)
        if add != more:
            return length + add


def autoit_decompress(data: bytes):
    """EA06 body: 'EA06' + u32be uncompressed size + bitstream."""
    if data[:4] != b"EA06":
        return None
    size = int.from_bytes(data[4:8], "big")
    bs = BitStream(data[8:])
    out = bytearray()
    while len(out) < size:
        if bs.get(1) == 1:
            out.append(bs.get(8))
        else:
            off = bs.get(0xF)
            n = _read_match_len(bs)
            chunk = bytes(out[-off:][:n])
            if n > len(chunk):
                rep = n // len(chunk) + 1
                chunk = (chunk * rep)[:n]
            out.extend(chunk)
    return bytes(out)


EA06 = {
    "magic": bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d"),
    "res_type": 0x18EE,
    "sub_type": (0xADBC, 0xB33F),
    "name": (0xF820, 0xF479),
    "size": 0x87BC,
    "crc": 0xA685,
    "content": 0x2477,
}


def _read_xor_string(st: ByteStream, keys):
    n = st.u32() ^ keys[0]
    key = n + keys[1]
    raw = lame_decrypt(st.get(n << 1), key)
    return raw.decode("utf-16", "replace")


def autoit_extract(data: bytes):
    """Return list of (subtype, payload_bytes) from an EA06 a3x container."""
    if data[:16] != EA06["magic"] or data[16:20] != b"AU3!":
        raise ValueError("not an AutoIt EA06 container")
    off = 20
    if data[off:off + 4] != b"EA06":
        raise ValueError("unexpected AutoIt version marker")
    st = ByteStream(data[off + 4:])
    st.skip(16)
    files = []
    while True:
        if lame_decrypt(st.get(4), EA06["res_type"]) != b"FILE":
            break
        subtype = _read_xor_string(st, EA06["sub_type"])
        _name = _read_xor_string(st, EA06["name"])
        if subtype == ">>>AUTOIT NO CMDEXECUTE<<<":
            st.skip(1)
            st.skip((st.u32() ^ EA06["size"]) + 0x18)
            continue
        compressed = st.u8()
        comp_size = st.u32() ^ EA06["size"]
        st.u32()
        st.u32()
        st.skip(16)
        body = lame_decrypt(st.get(comp_size), EA06["content"])
        if compressed == 1:
            body = autoit_decompress(body)
        files.append((subtype, body))
    return files


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="bachelor.log")
    ap.add_argument("--cfg", default="Analyst041.cfg")
    ap.add_argument("--outdir", default=".")
    args = ap.parse_args()

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    log_path = Path(args.log)
    log_data = log_path.read_bytes()
    dec = rc4(log_data, bytes.fromhex(RC4_KEY_HEX))
    (outdir / "Bachelor_decoded.bin").write_bytes(dec)
    print(f"[+] {log_path.name}: {len(log_data)} bytes -> RC4 {RC4_KEY_HEX}")
    print(f"    Bachelor_decoded.bin: {len(dec)} bytes")

    cfg_path = Path(args.cfg)
    cfg_data = cfg_path.read_bytes()
    parts = autoit_extract(cfg_data)
    if not parts:
        raise RuntimeError("no AutoIt payloads found")
    subtype, payload = max(parts, key=lambda p: len(p[1]))
    (outdir / "Analyst041_decoded.bin").write_bytes(payload)
    print(f"[+] {cfg_path.name}: {len(cfg_data)} bytes -> EA06 script ({subtype})")
    print(f"    Analyst041_decoded.bin: {len(payload)} bytes")


if __name__ == "__main__":
    sys.exit(main())
