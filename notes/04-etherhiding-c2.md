# 04 - EtherHiding C2 resolution

The payload carries a hardcoded C2 default (`212.43.144.80:80`) and derives the
C2 host from a BSC smart contract at runtime. The decrypted on-chain value is
the host string only; the port is taken from `pg.c` (`80`). The hardcoded value
remains in `pg.b` until the resolution routine overwrites it.

## Two AES keys

| Key object | Material | Used by |
|---|---|---|
| `gf` | `base64(pg.i)` | `bg` (encrypt), `cg` (decrypt) |
| `qg` | `base64(pg.g)` = `ck()` | `ak` (encrypt), `bk` (decrypt) |

- `gf` is constructed from `pg.i` in `dl()` and in the resolution routine.
- `qg.a` is set from `ck()`, which is `Convert.FromBase64String(pg.g)`.
- `cg(key, blob)`: `IV = blob[0:16]`, `ciphertext = blob[16:]`,
  AES-256-CBC/PKCS7.

## Contract address

`pg.k` is an IV+ciphertext blob. Decrypting it with the `pg.i` key gives:

```text
0x21d2251e1b1ae607ec739cda3a6088a51abdc222
```

## `get()` flow

The payload builds this JSON-RPC request from string-table fragments:

```json
{
  "method": "eth_call",
  "params": [
    {"to": "0x21d2251e1b1ae607ec739cda3a6088a51abdc222", "data": "0x6d4ce63c"},
    "latest"
  ],
  "id": 44,
  "jsonrpc": "2.0"
}
```

`0x6d4ce63c` is the `get()` selector. The response is an ABI-encoded `string`.

Payload processing:

1. Hex-decode the whole RPC `result` (including the ABI framing), then UTF-8
   decode it.
2. Split on the `START` and `FINISH` markers and take the middle part; this
   discards the ABI framing.
3. Base64-decode the middle part.
4. AES-256-CBC decrypt with the `pg.i` key (`IV = blob[0:16]`).
5. Store the plaintext as the C2 host. The plaintext does not contain a port;
   the port is `pg.c` (`80`).

The analysis script (`scripts/query_contract.ps1`) additionally ABI-decodes the
`string` return before applying the same marker split.

## On-chain result at analysis time

Read-only `eth_call` against `bsc-dataseed1.binance.org` returned 55 bytes:

```text
START5CvXQ/zmGZqPZavO0/iOtgZDH39yEtnf64pgP9Cvelk=FINISH
```

Decoding:

- base64 blob: `5CvXQ/zmGZqPZavO0/iOtgZDH39yEtnf64pgP9Cvelk=`
- blob length: 32 bytes (16 IV + 16 ciphertext)
- IV: `e42bd743fce6199a8f65abced3f88eb6`
- plaintext: `145.63.143.29` (host only)

With `pg.c = 80`, the endpoint resolved at analysis time is `145.63.143.29:80`.
The on-chain value can be changed, so this endpoint is a snapshot; the payload
re-reads the contract on each resolution attempt.

## RPC endpoints in the payload

Twelve endpoints are embedded:

```text
https://bsc-dataseed{1,2,3,4}.binance.org/
https://bsc-dataseed{1,2,3,4}.defibit.io/
https://bsc-dataseed{1,2,3,4}.ninicoin.io/
```

## Decoy domain

`pg.j` decrypts with the `pg.i` key to:

```text
3c4d80e7-276b-4929-b1d0-1dd20a635aa6.com
```

It is decoded from config but is not referenced by the payload's network code.

## C2 frame format

Outbound (`dh`):

1. `ak(key, body)` returns `random_IV(16) || AES-256-CBC(body)`.
2. A 5-byte length prefix is prepended. Each byte is a base-100 digit (two
   decimal digits) of the body length:
   `b0 = len % 10^10 / 10^8`, `b1 = len % 10^8 / 10^6`,
   `b2 = len % 10^6 / 10^4`, `b3 = len % 10^4 / 10^2`, `b4 = len % 10^2`.
3. Frame = `5 length bytes || IV || ciphertext`.

Inbound (`nf`):

1. Base64-decode the received string.
2. Read the first 5 bytes and compare them with a string constant from the
   string table. The constant was not resolved; the comparison's exact purpose
   is unconfirmed.
3. AES-256-CBC decrypt the remainder.

## Negatives

- The payload only references `0x6d4ce63c` (`get()`).
- No `eth_sendTransaction`, no `eth_sendRawTransaction`, no private key, and no
  signing code. The observed contract use is read-only.
