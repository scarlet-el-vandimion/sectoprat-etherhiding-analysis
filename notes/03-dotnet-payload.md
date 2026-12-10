# 03 - .NET payload

## Metadata

- PE32+ / .NET
- Metadata version string: `v4.0.30319`
- Assembly name: `ev4maimz414` (`ev4maimz414.exe` in metadata)
- SHA-256: `cf44967e9ddb0266d0f3bca93c6334a7013cff519103a0db3307e98276f3828c`
- 231 TypeDef rows, 893 MethodDef rows

## Obfuscation

- Control-flow flattening with opaque arithmetic predicates.
- Indirect dispatch through function-pointer tables (`fh.a[...]`, `kh.a[...]`,
  `lh.a[...]`), emitted as `delegate*` / `calli`.
- String constants are not stored as plaintext. They live in the PE `.resources`
  blob and are decrypted on demand by a small resolver (`c(a, b, key)`).

The specific obfuscator is not identified.

### `c()` resolver

Constants:

- `C1 = 2100157544` (`0x7D2DDC68`)
- `C2 = 485648943` (`0x1CF26A2F`)

Descriptor index (32-bit signed arithmetic):

```text
idx = (((a + 593) ^ (b - 331)) * 17) / 27
pos = 7 + idx
```

Descriptor is two `u32` at `pos`:

```text
v1, v2 = u32 at pos, pos+4
offset = ((v1 ^ C1) - 100)
length = ((v2 - 5) ^ C2)
```

The string bytes at `resources[offset : offset+length]` are XORed with the low
byte of the per-call `key`.

## `pg` config

`pg` is the payload configuration object. Decoded fields:

| Field | Meaning | Value |
|---|---|---|
| `pg.a` | not decoded | |
| `pg.b` | hardcoded C2 host default; overwritten by the on-chain value | `212.43.144.80` |
| `pg.c` | C2 port | `80` |
| `pg.d` | campaign id | `EUMSI80` |
| `pg.e` | decoded string `False`; role not identified | `False` |
| `pg.f` | fallback URL field; empty in this build | `` |
| `pg.g` | C2 frame AES-256 key (base64) | `UNqhK/UnJNI0rSS9cETl82sB89PqfFhco1ycdFRJkLc=` |
| `pg.h` | mutex field (inferred; not directly referenced in code) | `bc4a463397214b54a107c98f8127642a` |
| `pg.i` | EtherHiding AES-256 key (base64) | `K2sA6uqOe8iTL/B75PEYPCcmCls/V57JeX/QVJKTuAY=` |
| `pg.j` | AES blob -> decoded domain; not referenced by network code | `3c4d80e7-276b-4929-b1d0-1dd20a635aa6.com` |
| `pg.k` | AES blob -> BSC contract | `0x21d2251e1b1ae607ec739cda3a6088a51abdc222` |
| `pg.l` | not decoded | |

`pg.j` and `pg.k` are IV+ciphertext blobs decrypted with the `pg.i` key
(AES-256-CBC, PKCS7). `pg.g` is the raw base64 key used for C2 frames. `pg.f` is
empty here; the connection fallback path references it when set.

## Stealer module

The payload carries a full stealer with RedLine-lineage data contracts:

- `ScanningArgs`: `ScanBrowsers`, `ScanFiles`, `ScanFTP`, `ScanWallets`,
  `ScanScreen`, `ScanTelegram`, `ScanVPN`, `ScanSteam`, `ScanDiscord`,
  `ScanFilesPaths`, `ScanChromeBrowsersPaths`, `ScanGeckoBrowsersPaths`,
  `Configs`
- `StealerSettingConfigParce`: `discord`, `files`, `ftp`, `steam`, `telegram`,
  `vpn`, `enabled`, `grabber`
- `ScanDetails`: `SecurityUtils`, `AvailableLanguages`, `Softwares`,
  `Processes`, `SystemHardwares`, `Browsers`, `FtpConnections`,
  `InstalledBrowsers`, `ScannedFiles`, `GameLauncherFiles`, `ScannedWallets`,
  `NordAccounts`, `Open`, `Proton`, `MessageClientFiles`, `DicrFiles`
- `LocalState` / `OsCrypt`: `os_crypt.encrypted_key` (Chromium key extraction)
- `Browser`, `Account`, `Autofill`, `CC`, `ScannedCookie`, `BrowserVersion`,
  `ScannedFile`, `FileScannerArg`

These are shared RedLine stealer contracts. They do not by themselves make the
sample RedLine.

## Command vocabulary

The dispatcher recognises 30 `Receive*` command names, plus the bare `Receive`
prefix:

```text
ReceiveCaptureRequest          ReceiveConnectToBot
ReceiveControlInt              ReceiveDeployBrowserKey
ReceiveEncryptionStatus        ReceiveExportData
ReceiveFileManager             ReceiveFullscreenRequest
ReceiveGetBrowserKeys          ReceiveInitMessage
ReceiveInitMessageOld          ReceiveInitOtherModules
ReceiveInitStealer             ReceiveLocalPluginInitModule
ReceiveOneStartOneBlad         ReceiveParticipantList
ReceiveProcessManager          ReceiveRestartBot
ReceiveRestartPC               ReceiveSendCookieFile
ReceiveServerAfkSystem         ReceiveSessionID
ReceiveSetApp                  ReceiveSetColorDep
ReceiveShellJoinCommand        ReceiveStopCapture
ReceiveTestTest                ReceiveUnInstall
ReceiveUpdAllCvsmDebug         ReceiveBotURL
```

This vocabulary (`ReceiveInitMessage`, `ReceiveInitOtherModules`,
`ReceiveLocalPluginInitModule`, `ReceiveBotURL`, `ReceiveExportData`,
`ReceiveShellJoinCommand`, `ReceiveUpdAllCvsmDebug`, `ReceiveCaptureRequest`,
`ReceiveFullscreenRequest`, ...) is the SectopRAT / ArechClient2 set.

## Negatives

- No Telegram bot token.
- No Discord webhook.
- No static plaintext C2 other than the hardcoded default `212.43.144.80:80`.
  The C2 host is resolved from the contract and paired with `pg.c` (`80`).
