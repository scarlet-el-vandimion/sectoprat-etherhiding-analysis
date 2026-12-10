# SectopRAT + EtherHiding: static analysis notes

Static notes for an x64 shellcode to .NET chain. The final payload is SectopRAT
(ArechClient2) with a stealer module that uses RedLine-lineage data contracts.
The payload contains a hardcoded C2 default (`212.43.144.80:80`) and resolves
the C2 host from a BNB Smart Chain contract (EtherHiding). At analysis time the
contract value decrypts to the host `145.63.143.29`; the port comes from `pg.c`
(`80`), giving the endpoint `145.63.143.29:80`. The on-chain value can change,
so this endpoint is a snapshot, not a permanent value.

No sample was executed. The only network request was a read-only `eth_call` to a
public BSC RPC endpoint.

## Scope and limits

- `Setup.sample` is a Ren'Py launcher/bootstrap. Its imports are limited to the
  UCRT, KERNEL32, and USER32. It loads `librenpython.dll` and calls
  `launcher_main_wide`; it has no file, process, registry, or network APIs.
- The Ren'Py runtime (`librenpython.dll`, `lib/py3-windows-x86_64`) and the game
  scripts are not in the artifact set. The transition from `Setup.sample` to
  `RotateUpdate.exe` is not proven from these bytes.
- The shellcode unpack transform and the inner .NET payload are recovered. The
  shellcode's instruction-level PE mapping path was not reconstructed in full.
- The on-chain C2 host value was read from BSC. No connection was made to the
  resolved C2.

## Execution chain

| Stage | Artifact | Role |
|---|---|---|
| 0 | not present | Initial drop/launch to `RotateUpdate.exe` + `Analyst041.cfg`. Unproven. |
| 1 | `RotateUpdate.sample` | Validly signed AutoIt v3.3.18 interpreter. |
| 2 | `Analyst041.cfg` | AutoIt EA06 script: install, persistence routines, anti-VM, AMSI/ETW patches, RC4, RWX execution. |
| 3 | `bachelor.log` | RC4 ciphertext. Decrypts to x64 shellcode. |
| 4 | `Bachelor_decoded.bin` | x64 shellcode with an encrypted second-stage PE. |
| 5 | inner .NET PE | SectopRAT payload, assembly `ev4maimz414`. |
| 6 | BSC contract | `get()` returns an encrypted C2 host string. |
| 7 | C2 | On-chain value at analysis time decrypts to host `145.63.143.29`; with `pg.c` (`80`) the endpoint is `145.63.143.29:80`. Hardcoded default `212.43.144.80:80`. |

## Key IOCs

| Type | Value |
|---|---|
| SHA-256 (`Setup.sample`, Ren'Py stub) | `7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab` |
| SHA-256 (`RotateUpdate.sample`, AutoIt interpreter) | `5d69a932a077fee044b193c28e84564143f5c7e51079ab48e88fef74ab0b77b7` |
| SHA-256 (`Analyst041.cfg`) | `7c5b8c31975cba780971accd8b982a6c7f08fa14ae3fc7bd8f3cbdf498b7e4e1` |
| SHA-256 (`bachelor.log`) | `8bbd048fb75748c02cdbcc50491dca17006a53db8ed006e71f15c1f9ddc011c7` |
| SHA-256 (`Bachelor_decoded.bin`) | `25fa58a777ae69911f997ba87374171cdd47209d58d9f48a3f280be294bc8ecb` |
| SHA-256 (inner .NET PE) | `cf44967e9ddb0266d0f3bca93c6334a7013cff519103a0db3307e98276f3828c` |
| C2 host (on-chain value, analysis time) | `145.63.143.29` |
| C2 port (`pg.c`) | `80` |
| C2 endpoint (host:port, analysis time) | `145.63.143.29:80` |
| C2 (hardcoded default) | `212.43.144.80:80` |
| BSC contract | `0x21d2251e1b1ae607ec739cda3a6088a51abdc222` |
| Selector | `0x6d4ce63c` (`get()`) |
| On-chain value | `START5CvXQ/zmGZqPZavO0/iOtgZDH39yEtnf64pgP9Cvelk=FINISH` |
| EtherHiding AES-256 key (`pg.i`) | `K2sA6uqOe8iTL/B75PEYPCcmCls/V57JeX/QVJKTuAY=` |
| C2 frame AES-256 key (`pg.g`) | `UNqhK/UnJNI0rSS9cETl82sB89PqfFhco1ycdFRJkLc=` |
| Campaign | `EUMSI80` (`pg.d`) |
| Mutex field | `bc4a463397214b54a107c98f8127642a` (`pg.h`) |
| AutoIt mutex | `Global\__Analyst041` |
| RC4 key | `0abb64ba1045e725a372b058d8381e5d` |
| Decoded but unused domain (`pg.j`) | `3c4d80e7-276b-4929-b1d0-1dd20a635aa6.com` |
| Persistence directory | `C:\ProgramData\Analyst041\` |

Full IOC and host-artifact list: `notes/05-iocs-detection.md`.

## Reporting

- The network IOCs/IPs in this write-up were reported to ThreatFox.
- The sample SHA-256 hashes were checked and reported on VirusTotal.
- No submission IDs, detection scores, or third-party verdicts are claimed here.

## Layout

```text
README.md
notes/
  01-delivery-and-loader.md
  02-shellcode-unpack.md
  03-dotnet-payload.md
  04-etherhiding-c2.md
  05-iocs-detection.md
scripts/
  README.md
  decode_autoit_rc4.py
  unpack_shellcode.py
  decode_pg_strings.py
  decode_pg_aes.ps1
  query_contract.ps1
```
