# 05 - IOCs and detection

## Hashes (SHA-256)

| Artifact | SHA-256 | Size |
|---|---|---|
| `Setup.sample` | `7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab` | 104,448 |
| `RotateUpdate.sample` | `5d69a932a077fee044b193c28e84564143f5c7e51079ab48e88fef74ab0b77b7` | 1,107,552 |
| `Analyst041.cfg` | `7c5b8c31975cba780971accd8b982a6c7f08fa14ae3fc7bd8f3cbdf498b7e4e1` | 29,900 |
| `bachelor.log` | `8bbd048fb75748c02cdbcc50491dca17006a53db8ed006e71f15c1f9ddc011c7` | 436,080 |
| `Bachelor_decoded.bin` | `25fa58a777ae69911f997ba87374171cdd47209d58d9f48a3f280be294bc8ecb` | 436,080 |
| inner .NET PE | `cf44967e9ddb0266d0f3bca93c6334a7013cff519103a0db3307e98276f3828c` | 427,187 |

The AutoIt script inside `Analyst041.cfg` decompresses to 143,469 bytes.

## Network

| Type | Value |
|---|---|
| C2 host (on-chain value, analysis time) | `145.63.143.29` |
| C2 port (`pg.c`) | `80` |
| C2 endpoint (host:port, analysis time) | `145.63.143.29:80` |
| C2 (hardcoded default) | `212.43.144.80:80` |
| BSC contract | `0x21d2251e1b1ae607ec739cda3a6088a51abdc222` |
| `get()` selector | `0x6d4ce63c` |
| On-chain value | `START5CvXQ/zmGZqPZavO0/iOtgZDH39yEtnf64pgP9Cvelk=FINISH` |
| Decoded but unused domain | `3c4d80e7-276b-4929-b1d0-1dd20a635aa6.com` |

The contract value decrypts to the host only. `145.63.143.29:80` is that host
combined with `pg.c` (`80`). The on-chain value can change over time, so the
endpoint here is the value observed at analysis time.

RPC endpoints embedded in the payload:

```text
bsc-dataseed1.binance.org   bsc-dataseed2.binance.org
bsc-dataseed3.binance.org   bsc-dataseed4.binance.org
bsc-dataseed1.defibit.io    bsc-dataseed2.defibit.io
bsc-dataseed3.defibit.io    bsc-dataseed4.defibit.io
bsc-dataseed1.ninicoin.io   bsc-dataseed2.ninicoin.io
bsc-dataseed3.ninicoin.io   bsc-dataseed4.ninicoin.io
```

## Crypto material

| Use | Value |
|---|---|
| AutoIt RC4 key | `0abb64ba1045e725a372b058d8381e5d` |
| EtherHiding AES-256 (base64) | `K2sA6uqOe8iTL/B75PEYPCcmCls/V57JeX/QVJKTuAY=` |
| EtherHiding AES-256 (hex) | `2b6b00eaea8e7bc8932ff07be4f1183c27260a5b3f579ec9797fd0549293b806` |
| C2 frame AES-256 (base64) | `UNqhK/UnJNI0rSS9cETl82sB89PqfFhco1ycdFRJkLc=` |
| C2 frame AES-256 (hex) | `50daa12bf52724d234ad24bd7044e5f36b01f3d3ea7c585ca35c9c74544990b7` |

## Reporting

- The network IOCs/IPs here were reported to ThreatFox.
- The sample SHA-256 hashes were checked and reported on VirusTotal.
- No submission IDs, detection scores, or third-party verdicts are claimed.

## Campaign / bot identity

| Item | Value |
|---|---|
| Campaign | `EUMSI80` (`pg.d`) |
| Mutex field | `bc4a463397214b54a107c98f8127642a` (`pg.h`) |
| AutoIt mutex | `Global\__Analyst041` |

`pg.h` is decoded from the config. It is not directly referenced in the
decompiled code, so its use is inferred from the field value and naming.

## Host artifacts

Files in `C:\ProgramData\Analyst041\`:

```text
RotateUpdate.exe
Analyst041.cfg
bachelor.log
```

`Analyst041.cfg` and `RotateUpdate.exe` are set to hidden + system by the
self-install routine. The `bachelor.log` copy is not passed to
`SetFileAttributesW` by that routine.

## Persistence routines

Reached from the recovered main function:

| Location | Artifact |
|---|---|
| `HKCU\Environment\UserInitMprLogonScript` | `"<ProgramData>\RotateUpdate.exe" "<ProgramData>\Analyst041.cfg"` |
| `%APPDATA%\Analyst041.vbs` | `WScript.Shell.Run` command for the same pair |
| `%APPDATA%\Analyst041.bat` | `start ""` command for the same pair |

Present in the script but not called from the recovered main:

| Location | Artifact |
|---|---|
| `<hive>\Software\Microsoft\Windows\CurrentVersion\Run\Analyst041` | Run value |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce\Analyst041` | RunOnce value |
| `%APPDATA%\Analyst041.hta` | HTA launcher |
| Scheduled task `Analyst041Update` | `/sc onlogon` |
| WMI `__EventFilter` `Analyst041F` | `CommandLineEventConsumer` `Analyst041C` |

The WMI filter query is:

```text
SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'
```

## Detection notes

- Process line: `RotateUpdate.exe "...\Analyst041.cfg"`.
- AutoIt interpreter with a `.cfg` argument is a strong signal; normal AutoIt
  scripts use `.a3x`/`.au3`.
- The `Analyst041.cfg` file is a compiled AutoIt script, not a configuration
  file.
- Registry value `UserInitMprLogonScript` pointing at `ProgramData` is abnormal.
- WMI filter/consumer pair named `Analyst041F`/`Analyst041C`, if present.
- Outbound traffic to BSC RPC hosts followed by a connection to an IP that is
  not the payload's hardcoded default.
- On-disk `bachelor.log` of about 436 KB next to an AutoIt interpreter.
- The Ren'Py stub has no file, process, registry, or network imports; detections
  should not fire on it alone.
