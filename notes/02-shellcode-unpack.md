# 02 - Shellcode unpack

`bachelor.log` is RC4-encrypted shellcode. Decrypting it with key
`0abb64ba1045e725a372b058d8381e5d` produces `Bachelor_decoded.bin`
(436,080 bytes). The first bytes are an x64 prologue:

```text
57 48 89 e7 48 83 e4 f0 48 83 ec 20 ...
```

The stub carries a second-stage PE encrypted with a rolling XOR and a small
custom RLE. All offsets below are file offsets in `Bachelor_decoded.bin`.

## Layout

| Item | Offset | Notes |
|---|---|---|
| ciphertext | `0x1700` | second-stage blob |
| ciphertext length | `0x6A75C` | `u32` little-endian; value `0x6905C` |
| XOR key table | `0x6A760` | 4 bytes; value `d73dee7c` |

The ciphertext ends exactly at `0x6A75C`, where the length field starts.

## Transform

Decode into buffer `plain`:

```text
plain[i] = cipher[i] ^ table[i & 3] ^ ((0xED + i) & 0xFF)
```

Then run the RLE:

```text
if b == 0xFF:
    value = plain[i+2]
    count = plain[i+1]
    emit value * count
    i += 3
else:
    emit b
    i += 1
```

Output is capped at `0x684B3` (427,187) bytes.

## Result

- Size: 427,187 bytes
- Type: PE32+ / .NET
- Magic: `MZ`
- SHA-256: `cf44967e9ddb0266d0f3bca93c6334a7013cff519103a0db3307e98276f3828c`
- Metadata version string: `v4.0.30319`
- Assembly: `ev4maimz414`

The unpack transform and the output PE were verified statically. The
instruction-level mapping path used by the shellcode after unpacking was not
reconstructed in full. No additional packing layer was observed between the
shellcode output and the .NET assembly.
