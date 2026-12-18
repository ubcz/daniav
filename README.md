# DaniAV 2.0

Full-system Windows security scanner and monitor. Every detection has a name
(for example `HEUR:Disguised.DoubleExtension`, `Ransom.Behavior.ShadowCopyDelete`,
`HackTool.Win32.Mimikatz`) so you can see exactly what matched and why.

Repository: https://github.com/ubcz/daniav

## Run

Double click `DaniAV_V1.bat` (installs `psutil` and `pypresence` if missing), or:

    python DaniAV_V1.py

For the best coverage use **menu option A** (restart as Administrator).

## Build a standalone .exe

On a Windows machine with Python 3.9+ and internet access, double-click
`build_exe.bat`. It creates a `.buildvenv`, installs `requirements.txt` +
`requirements-build.txt` (PyInstaller) into it, and runs PyInstaller for you.
The result is `dist\DaniAV.exe` - a single file with no Python install
required to run it. Copy that one file anywhere and double-click it, or point
`DaniAV_V1.bat`-style automation at it directly.

Building needs a real Windows + internet environment (to install PyInstaller
and let it bundle the interpreter); it can't be produced from a description
or from a non-Windows machine.

## What it scans

**Files (quick scan or every fixed drive in full scan)**
- Multi-threaded, with a progress line, Ctrl+C keeps results so far
- Known-bad SHA256 list (built-in EICAR + your own `hashes.txt`, see Import)
- Byte signatures: Mimikatz, coin miners (stratum pools, XMRig), ransom note text,
  Meterpreter indicators, browser/wallet stealer markers, keylogger and process-injection API combos
- Disguised files: PE executables renamed to .jpg/.pdf/.txt etc, double extensions
  (`invoice.pdf.exe`), right-to-left override tricks
- Script behaviour rules for .ps1 .bat .cmd .vbs .js .hta .wsf .py: encoded PowerShell,
  downloaders, certutil/mshta/regsvr32/bitsadmin abuse, shadow-copy deletion, Defender
  tampering, AMSI bypass, reverse shells
- Unsigned and packed (high entropy) executables in Temp, Public, Recycle Bin, ProgramData and AppData roots
- Ransomware file extensions and note file names
- Unchanged clean files are cached, so re-scans are fast

**System**
- Running processes: known-bad names, masquerading (fake svchost, look-alike names), running
  from Temp / Recycle Bin / Public, Office spawning shells, malicious command lines, plus the
  executable file itself
- Persistence: Run/RunOnce (HKCU + HKLM + 32-bit), Winlogon Shell/Userinit, IFEO debuggers,
  AppInit_DLLs, Startup folders, Windows services, scheduled tasks, WMI event consumers
- Network: suspicious remote ports, listening backdoor ports, LOLBins talking to the internet
- Hosts file blocking security/update domains
- Windows Defender health: real-time off, old signatures, suspicious exclusions

## Menu

    1  Quick scan
    2  FULL scan (all fixed drives, optional removable)
    3  Custom scan (folder or drive)
    4  System check only
    5  Continuous protection
    6  Windows Defender (update, quick, full, folder, threat list)
    7  Full scan + Defender full scan
    8  Quarantine manager (restore / delete)
    9  Reports and log
    S  Startup on/off      D  Discord      I  Import hash list      A  Restart as Administrator

After a scan you can review detections: `Q n` quarantine a file, `K n` stop a process,
`D n` details, `A` quarantine all high/critical files, `R` open the HTML report.
Reports (HTML + JSON) are saved in `%LOCALAPPDATA%\DaniAV\Reports`.

## Command line

    python DaniAV_V1.py --quick
    python DaniAV_V1.py --full [--removable] [--deep] [--with-defender]
    python DaniAV_V1.py --scan D:\Games --scan E:\
    python DaniAV_V1.py --system
    python DaniAV_V1.py --watch [--no-startup] [--no-rpc]
    python DaniAV_V1.py --defender-update
    python DaniAV_V1.py --import-hashes hashes.txt
    python DaniAV_V1.py --list-quarantine

Other flags: `--no-update`, `--threads N`, `--no-cache`, `--auto-quarantine`, `--no-report`, `--elevate`, `--quiet`.

## Hash list

`%LOCALAPPDATA%\DaniAV\signatures\hashes.txt`, one SHA256 per line, optional name after a comma:

    275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f,EICAR-Test-File

Import a feed (for example a MalwareBazaar SHA256 export) with `--import-hashes` or menu `I`.

## Environment

- `DANIAV_SCAN_DELAY` watch interval in seconds (default 30)
- `DANIAV_THREADS` worker threads
- `DANIAV_EXCLUDE` semicolon-separated paths to skip
- `DANIAV_DISCORD_CLIENT_ID`, `DANIAV_RPC_INTERVAL`, `DANIAV_GITHUB_URL` for Discord Rich Presence

## Safety

DaniAV has a small signature set plus heuristics. It is **not** a replacement for Windows
Defender or a commercial engine, which is why it integrates with Defender (menu 6 and 7).
Detections are indicators to review, and heuristic hits on your own tools (game-hacking tools,
debuggers, packers, installers) are expected. Nothing is deleted or killed unless you choose it,
or pass `--auto-quarantine`. Quarantine moves files to `%LOCALAPPDATA%\DaniAV\Quarantine`
as inert `.quar` files and can be restored. Core Windows files are never moved or stopped.
DaniAV skips its own folder so its rules do not flag itself.

## License

MIT

## Changes in this build (bugfixes for the .exe)

Everything below only matters once DaniAV runs as a compiled `.exe` instead
of a `.py` script - the previous source worked fine with `python
DaniAV_V1.py`, but several places assumed `__file__` and `sys.executable`
meant "this script, run by a system Python", which stops being true once
PyInstaller wraps it into a single binary:

- **`OWN_DIR` (self-exclusion from scans).** Used to resolve to a throwaway
  PyInstaller extraction folder, not the real folder the .exe lives in - so a
  compiled DaniAV.exe sitting in, say, `Downloads` would have scanned and
  flagged *itself* as an unsigned executable in a risky folder. Now resolves
  to the real .exe's folder.
- **Restart as Administrator / continuous-protection startup entry /
  relaunch after update.** These built a command line assuming
  `python.exe script.py args`. Run from a compiled .exe, that passed a dead
  temp-folder path as a bogus argument, which would have made the relaunch
  fail argument parsing. They now check whether they're running frozen and
  invoke the .exe directly.
- **GitHub self-update.** Downloaded a new `DaniAV_V1.py` and overwrote it on
  disk - which a compiled .exe never reads back, so it silently did nothing
  useful (and added a pointless GitHub round-trip to every launch). Now
  skipped entirely when frozen; check the repo for new releases manually
  instead.
- **Missing-dependency fallback.** If `psutil`/`pypresence` were ever
  missing, the code tried to `pip install` them via `sys.executable` - for a
  frozen build that's the .exe itself, not a Python interpreter, so the call
  could never work. Frozen builds now just report the bundle is broken
  instead of attempting that.
- **Quarantine guard** extended to also refuse `SysWOW64` and DaniAV's own
  install folder, not just `System32`/`WinSxS`.
- Removed a dead `if mode in (...)` check in `run_scan` that always
  evaluated true (every caller already passes one of those exact values).

