# 01 - Delivery and AutoIt loader

## `Setup.sample`

`Setup.sample` is a 64-bit GUI PE built with a MinGW-w64/LLD toolchain. It has
the `.buildid` section and the literal `LLD PDB.` in the file. It has seven
sections and ends exactly at the end of `.rsrc`; there is no overlay and no
appended payload.

Resources contain only icons:

- `RT_ICON` ids 1-4
- `RT_GROUP_ICON` id 0

Imports are limited to the UCRT (`api-ms-win-crt-*`), KERNEL32, and USER32:

- KERNEL32: `LoadLibraryW`, `GetProcAddress`, `SetDllDirectoryW`,
  `GetStartupInfoW`, `VirtualProtect`, `VirtualQuery`, `Sleep`, `GetLastError`,
  `TlsGetValue`, `VerSetConditionMask`, `VerifyVersionInfoW`, and
  critical-section APIs.
- USER32: `MessageBoxW` only.
- No `CreateFile`/`WriteFile`/`CreateProcess`/`WinExec`/`ShellExecute`, no
  network APIs, and no registry APIs.

The launcher function starts at image RVA `0x1480`:

1. `argv[0]` is duplicated with `_wcsdup` and measured with `wcslen`; the
   import table has no `GetModuleFileNameW`.
2. The string is truncated at the last `\` or `/` to get the directory.
3. A path is formatted with `%ls\lib\py3-%ls-%ls` and the literals `windows`
   and `x86_64` (RVAs `0x3098`, `0x30a8`; format at `0x3150`).
4. `SetDllDirectoryW(<dir>\lib\py3-windows-x86_64)`.
5. `LoadLibraryW("librenpython.dll")` (literal at RVA `0x3178`).
6. `GetProcAddress(..., "launcher_main_wide")` (literal at RVA `0x319a`).
7. Calls the resolved function with `(argc, argv)`.

There are no `AU3!`, `EA06`, `a3x`, or shellcode markers in the file, and no C2
strings.

This is the Ren'Py launcher/bootstrap. It cannot drop files or spawn processes
with its import table. The Ren'Py runtime (`librenpython.dll`,
`lib/py3-windows-x86_64`) and the game scripts are not present in the artifact
set, so the transition from this launcher to `RotateUpdate.exe` is not proven.

**Initial campaign entry point: not present in the artifact set.** The PE entry
point itself is `0x1140`, but what launched `Setup.sample` or `RotateUpdate.exe`
is not shown by these bytes.

## `RotateUpdate.sample`

- 64-bit PE, 1,107,552 bytes.
- Version info: `AutoIt v3.3.18`, Company `AutoIt Team`, OriginalFilename
  `AutoIt3.exe`.
- Authenticode signature is valid. The signer is `AUTOIT CONSULTING LTD`.
- The malicious logic is in the compiled script passed as an argument; the
  interpreter itself is the vendor binary.

Launched as:

```text
RotateUpdate.exe "C:\ProgramData\Analyst041\Analyst041.cfg"
```

Both recovered launcher scripts do this:

- `Analyst041.vbs`:
  `CreateObject("WScript.Shell").Run """C:\ProgramData\Analyst041\RotateUpdate.exe"" ""C:\ProgramData\Analyst041\Analyst041.cfg""", 0, False`
- `Analyst041.bat`:
  `start "" "C:\ProgramData\Analyst041\RotateUpdate.exe" "C:\ProgramData\Analyst041\Analyst041.cfg"`

## `Analyst041.cfg`

`Analyst041.cfg` is an AutoIt `EA06` + `AU3!` container. The decompressed script
is 143,469 bytes. The script uses obfuscated string fragments and opaque
predicates, but the actions below are visible in the decompiled script.

### Self-install

- Target directory: `C:\ProgramData\Analyst041\`
- Copies the compiled script (`@ScriptFullPath`) to
  `C:\ProgramData\Analyst041\Analyst041.cfg`.
- Copies `@ScriptDir\RotateUpdate.exe` to
  `C:\ProgramData\Analyst041\RotateUpdate.exe`.
- Copies `@ScriptDir\bachelor.log` to
  `C:\ProgramData\Analyst041\bachelor.log` if the source file exists.
- Calls `SetFileAttributesW(..., 6)` on `Analyst041.cfg` and
  `RotateUpdate.exe`. Value `6` is `FILE_ATTRIBUTE_HIDDEN |
  FILE_ATTRIBUTE_SYSTEM`. The `bachelor.log` copy is not passed to
  `SetFileAttributesW` by this routine.
- The relaunch branch is gated by `$IILJ15I65J8II = False`, so this build does
  not run the installed copy from the self-install routine.

### Persistence routines

The recovered main function calls `LLI1LIJI()`, which calls three routines:

| Routine | Action |
|---|---|
| `LI19L1LJIJJI()` | Writes `HKCU\Environment\UserInitMprLogonScript` as `REG_SZ`, value = `"<ProgramData>\RotateUpdate.exe" "<ProgramData>\Analyst041.cfg"` |
| `J7I7J4IJJ()` | Writes `%APPDATA%\Analyst041.vbs` with a `WScript.Shell.Run` command for the same executable/config pair |
| `J4LIJJLL1LJI()` | Writes `%APPDATA%\Analyst041.bat` with `start "" "<ProgramData>\RotateUpdate.exe" "<ProgramData>\Analyst041.cfg"` |

The same script contains these routines, but the recovered main does not call
them:

| Routine | Action |
|---|---|
| `IJL5I1IJ1IJ1(hive)` | Writes `<hive>\Software\Microsoft\Windows\CurrentVersion\Run\Analyst041` |
| `JI19JIIL1J1()` | Writes `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce\Analyst041` |
| `JII13III1J1I()` | Writes `%APPDATA%\Analyst041.hta` |
| `I17JJ1LLILLIJJ()` | Runs `schtasks /create /tn "Analyst041Update" ... /sc onlogon /f` |
| `L71J11IJ()` | Creates WMI `__EventFilter` `Analyst041F`, `CommandLineEventConsumer` `Analyst041C`, and `__FilterToConsumerBinding` |

These are present as code but are not reached from the decompiled entry path.
They are listed as capabilities of the script, not as observed execution.

### Mutex

The script creates `Global\__Analyst041` with `CreateMutexW`. If
`GetLastError()` reports `ERROR_ALREADY_EXISTS` (`183`), it exits.

### Anti-VM

`ILJILJILI()` contains a broad set of checks. The build enables two of them:

- `$IIJ1J16J9 = True`: checks for VM driver files, including `VBoxMouse.sys`,
  `VBoxGuest.sys`, `vmhgfs.sys`, `vmmouse.sys`, `vmci.sys`, and `qemu-ga.sys`.
- `$L3I1I1JIJ8J = True`: checks the video controller name and resolution.
  Adapter names include VirtualBox, VMware, QEMU, Hyper-V Video, VirtIO,
  Cirrus Logic, and Parallels. Resolutions include `800x600`, `1024x768`, and
  `640x480`.

The script also contains checks for hypervisor registry keys, BIOS strings, MAC
OUI, memory, disk size, uptime, processes, mouse movement, session name, and
username/computer name. Their flags are `False` in this build.

If `ILJILJILI()` fails, the main function calls `I3I986LJI2JJ11()`, which raises
`0xC0000005` with `RtlRaiseStatus` and then writes to a null pointer.

`JJI4J1I1()` is a `GetTickCount64` delay routine, but
`$JJ1I1ILJIL = False`, so it returns immediately.

### AMSI and ETW

AMSI:

- `LoadLibraryA("amsi.dll")`
- `GetProcAddress(..., "AmsiInitialize")`
- `VirtualProtect(..., 6, PAGE_EXECUTE_READWRITE, ...)`
- Writes `B8 05 00 00 80 C3` (`mov eax, 0x80000005; ret`)
- Restores the original protection

ETW:

- `GetModuleHandleA("ntdll.dll")`
- `GetProcAddress(..., "EtwEventWrite")`
- `VirtualProtect(..., 5, PAGE_EXECUTE_READWRITE, ...)`
- Writes `31 C0 C3` (`xor eax, eax; ret`)
- Restores the original protection

Both patch routines are called before the persistence setup.

### Payload handoff

- Reads `@ScriptDir\bachelor.log`.
- RC4 via `advapi32!SystemFunction032`, key
  `0abb64ba1045e725a372b058d8381e5d`. If `SystemFunction032` fails, a pure-AutoIt
  RC4 implementation is used.
- `J18J1LLI1I8()` allocates `VirtualAlloc(0, len, 0x3000, 0x40)`
  (`MEM_COMMIT | MEM_RESERVE`, `PAGE_EXECUTE_READWRITE`), copies the plaintext,
  and executes it.
- The execution method is `$JIJI6J1LIJ9J = "thread"`, so the active path is
  `CreateThread` followed by `WaitForSingleObject`. The function also contains
  callback, APC, and fiber branches, but this build does not select them.

No C2 address is present in the AutoIt stage.
