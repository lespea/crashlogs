# crashlogs — plan

A single `crashlogs.exe` that a non-technical user double-clicks on a crashing Windows PC. It
elevates (UAC), collects crash evidence and system state, runs some sanity checks, and writes
one `crashlogs-<HOST>-<YYYYMMDD-HHMMSS>.tar.zst` file that can be sent back for analysis.

## What the screenshot tells us

The example crash is the WinRE screen "Your device ran into a problem and couldn't be repaired",
with log `E:\WINDOWS\System32\Logfiles\Srt\SrtTrail.txt`. So Windows failed to **boot** and
Automatic Repair gave up. It is not just a BSOD while running. The `E:` is only because WinRE
assigns different drive letters. Common causes: a failing or flaky system disk, a corrupt
BCD/boot config or filesystem, a bad driver or update, or repeated BSODs during boot. Because of
that the tool:

- always collects the Startup Repair logs (`System32\LogFiles\Srt\*`), boot config, WinRE status,
  chkdsk results and disk health, and puts the SrtTrail "Root cause" lines first in SUMMARY.txt;
- has an **offline mode** so it still works when Windows won't boot: run it from the WinRE
  Command Prompt (Troubleshoot → Advanced options → Command Prompt) off a USB stick, pointed at the
  offline Windows drive.

## Decisions

| Topic | Choice | Why |
|---|---|---|
| Archive | `tar` + `zstd` crates → `.tar.zst` (multithreaded, level 10 by default, `--level`), written by a streaming writer thread while collectors run | Standard format. zar-rs is a custom format that `tar`, `zstd` and 7-Zip can't open, and it is ~5 weeks old and mostly unreviewed AI-written code. |
| Unpacking on our side | `crashlogs unpack <file> [dir]` subcommand | Windows `tar` may not have zstd built in, so the tool can unpack its own archives. |
| Event logs | `windows` crate: `EvtExportLog` (raw .evtx) + `EvtQuery`/`EvtRender`/`EvtFormatMessage` (rendered key events) | Exports live channels without locking problems, and `EvtFormatMessage` gives the real Event Viewer message text. The `evtx` crate is only a parser for .evtx files and can't render messages, so it isn't needed. |
| Event logs (offline mode) | Copy raw `.evtx` from `<drive>\Windows\System32\winevt\Logs`, render key events with the **`evtx` crate** | Offline, the event log service isn't running for that install, but the files aren't locked. The `evtx` crate gives event data fields without message text, which is enough for IDs and bugcheck codes. |
| Registry | `windows-registry` crate for the values the checks read, `reg export` for raw .reg dumps | Typed reads where they matter, full fidelity elsewhere. |
| WMI/CIM & misc | Shell out to `powershell -NoProfile -Command ... \| ConvertTo-Json` and built-in tools | Most robust, least code. Every subprocess has a timeout. |
| Elevation | Embedded manifest `requireAdministrator` (`embed-manifest` build dep) | Double-click → UAC prompt → done. |
| Runtime deps | Static CRT (`.cargo/config.toml`: `+crt-static`) | Runs without the VC++ redistributable. |
| Output location | Same folder as the exe (fallback: Desktop, then `%TEMP%`), `--out` to override | When elevated as a different admin account, "Desktop" can be the wrong profile. |
| Defaults | **Everything** is collected by default (Security log, full `MEMORY.DMP` within the size caps, read-only chkdsk, msinfo32, powercfg, offline DISM). `--lite` turns those off for quick test runs. | The person running it will never pass flags. |

## Behaviour

1. Banner, admin check (warn and continue with reduced collection if not elevated). Only
   SeBackupPrivilege is enabled (read anything); never SeRestorePrivilege.
2. Create a staging dir in `%TEMP%\crashlogs-<ts>` (offline/WinPE: see below) and a scratch dir
   `<staging>.scratch` next to it (never archived, deleted at exit). Start the archive writer
   thread on `<name>.tar.zst.partial`.
3. Run collectors from ONE queue, longest `expected()` first, at most 4 at once (`--jobs`). Each
   collector:
   - is isolated: errors and panics (`catch_unwind`) are caught, logged, and never abort the run;
   - has a time budget counted from its own start; subprocesses are killed on timeout; a
     timed-out collector is detached and no longer counts against `--jobs`;
   - prints one progress line: `[ok] Event logs (12.3s)` / `[warn] dxdiag: timed out`;
   - when it finishes (ok/warn/fail), its scope is sealed and its files go to the writer, which
     appends them and deletes them from staging (analysis inputs, `model::ANALYSIS_INPUTS`, are
     kept until the end). Staging therefore only holds what is in flight.
4. Run checks → `SUMMARY.txt` (human-readable) + `summary.json`.
5. `cancel()`, give timed-out collectors 5 s, then archive their files as they are ("possibly
   incomplete" in the manifest), then any unattributed leftovers.
6. Write `manifest.json` (tool version, args, per-collector status/duration/files/errors, sizes,
   plus staging/archive info), seal staging, append SUMMARY.txt, summary.json, manifest.json,
   collector.log as the LAST entries, finish, rename `.partial`, delete staging and scratch, print
   the path(s), open Explorer with the file selected.
7. Stability test (`crates/collector/src/stress.rs`; live only, not with `--lite` (unless `--stress-minutes` is given), offline/WinRE or on battery;
   `--stress-minutes N`, default 5, 0 = off): only after the archive is finished and synced.
   Phases 45/25/30 %: memory (CPUs-1 threads, ~70 % of the available RAM, moving inversions /
   random XOR / block copy), mixed (integer hash chain + FMA matrix kernel vs single-threaded
   references), per-core (one pinned thread per logical CPU, in-cache verified math). Thermal
   abort at 95 C (via a `Monitor`, wired to the sensors sampler). New WHEA-Logger events
   during the test also fail it. Writes `<archive base>-stress.txt` next to the archive,
   append-only and fsynced per write (a file without `FINISHED` = the PC crashed under load);
   the next run's "Previous stress tests" collector archives the newest 5 into `stress/` and
   analysis reports them (`hw.stress`, TOP SUSPECTS). `crashlogs stress [--minutes N]` runs
   only the test. Fault injection for testing: `CRASHLOGS_STRESS_INJECT=mem|mixed|core`.
8. "Press Enter to close" (console) / the Close button (window).

### User interface

`crates/collector/src/ui/`: every progress report is a `ui::UiEvent` (run started, collectors planned/started/
done, activity, log line, archive done/failed, stress planned/progress/phase done/done, run
finished) sent with `ui::emit`; `outln!`/`out!`/`errln!` go through the same layer. Two sinks:

- **Console** (default from a command prompt): prints exactly the text the tool printed
  before (banner, `[ok] Event logs (1.2s)` lines, DONE box, stress countdown, result box).
- **Window** (default on double-click): plain Win32 + GDI on its own thread (user32/gdi32/
  kernel32 only, classic BUTTON controls, no comctl32 v6, per-monitor DPI V2 loaded at run
  time). Header (this PC / offline Windows on E:, admin yes/no), progress bar weighted by
  `expected()`, current activity, the collector list with state and time, a log tail; then
  the "DONE - please send this file" panel (Open folder, Copy path) and the stability test
  (phase, countdown, total left, Skip test), then the verdict and Close. `ui::state::GuiState`
  is the pure, unit-tested reducer it paints from.

Mode (`ui::choose_mode`): subcommands and `--console` → console; `--gui` → window; otherwise
the window only when this process is the only one on its console (`GetConsoleProcessList` = 1,
i.e. Windows created the console for us: a double-click). The exe stays console-subsystem so
shells (and the WinRE Command Prompt) wait for it and get its output as before; once the
window is up the process calls `FreeConsole`, which also closes the console window Windows
Terminal opens for it as the default terminal (tested: `ShowWindow(SW_HIDE)` does not hide a
Windows Terminal tab, `FreeConsole` closes it; a brief flash at start remains). Without a
console, child processes are started with `CREATE_NO_WINDOW`. If the window can't be created
the run continues in the console.

Closing the window while collecting asks "Stop collecting? The file will be incomplete."; Yes
cancels the `Ctx` (collectors stop early, queued ones are skipped), the archive is finished
with what is there, no stability test, exit code 1. Skip test / closing during the test calls
`stress::request_cancel`: workers stop, the phase ends `CANCELLED`, the file ends with
`FINISHED <t> RESULT: CANCELLED (skipped by user)` (FAIL if errors were already found).
Logoff/shutdown with the window up writes `CANCELLED (logoff or shutdown)` like the console
close handler. `--no-pause` closes the window by itself at the end. Hidden `--gui-demo
[--gui-screenshot PATH]` plays a scripted fake run (~15 s) and saves PNG captures.

Disk safety: copies into staging have a byte budget (bytes present at once: default
min(4 GiB, 25% of the free space on the staging volume), `--max-bytes`) and always leave
min(1 GiB, 5% of the volume) free; refused copies are skipped with "skipped: staging budget
exhausted". The archive is capped at 8 GiB (`--max-archive-bytes`). A read error mid-file
zero-fills the entry (manifest note `truncated: <err>`); a write error (disk full) aborts the
archive and a small `<name>-minimal.tar.zst` (summary, manifest, logs, JSON) is written to the
next writable output location instead. On a FAT/FAT32 output volume the archive is split into
complete parts below 3.9 GiB (`<name>-part2.tar.zst`, ...; `--max-part-bytes`); `unpack` reads
all parts and re-joins files that were split across them.

CLI (clap): `--days N` (default 30), `--out DIR`, `--level N` (default 10), `--lite`,
`--no-open`, `--no-pause`, `--offline <DRIVE>`, `--stress-minutes N` (default 5, 0 = off;
`--lite` alone runs no test), `--gui` / `--console`, subcommands `unpack` and
`stress [--minutes N]`.
Hidden (testing/tuning): `--jobs N` (4), `--max-bytes SIZE`, `--max-archive-bytes SIZE`,
`--max-part-bytes SIZE` (sizes like `500M`, `4G`), `--stress-mem-pct P` (70), `--gui-demo`,
`--gui-screenshot PATH`.

### Offline mode (Windows won't boot)

- **Fully automatic, with no prompts and no flags needed** (the user may not be around to answer
  questions). `target::detect()`:
  1. `--offline <DRIVE>` given → offline on that drive.
  2. WinPE/WinRE detected (`HKLM\SYSTEM\CurrentControlSet\Control\MiniNT` exists, or
     `%SystemDrive%` is `X:`) → offline. Scan C:–Z: (skipping the WinPE drive) for
     `\Windows\System32\config\SYSTEM`. If several match, pick the one whose SYSTEM hive was
     modified most recently and list the others in the manifest. If none match, still write an
     archive with the WinPE-side info and a clear error in SUMMARY.txt.
  3. Otherwise → live.
  The detected mode and why are printed in the banner, and recorded in the manifest and SUMMARY.txt.
- Output location offline: next to the exe (the USB stick). If that isn't writable, the first
  writable non-WinPE drive that isn't the target, and failing that the target drive's root.
  Drive scans and writability probes run on worker threads with a 10 s timeout per drive, so a
  dying disk can't stall the start. Staging goes next to the output unless that is on the
  target, else another writable drive, else `%TEMP%` if it has >= 1 GiB free; only as a last
  resort on the target drive, with a printed warning that is also recorded in the manifest.
  WinRE has no Explorer, so the tool prints the full path in big letters and waits for Enter.
- The README for the brother explains how to start it from WinRE: Troubleshoot → Advanced options
  → Command Prompt, type `notepad` and use File → Open to find the USB drive letter, then run
  `D:\crashlogs.exe`.
- Collectors used offline: raw `.evtx` copy plus `evtx`-crate key events, all file collectors
  rooted at the offline drive, offline registry via `RegLoadAppKey` on copies of the `SYSTEM` and
  `SOFTWARE` hives (dump config, drivers/services with start type, installed programs, BIOS info),
  `bcdedit /enum all`, `reagentc /info`; hotfixes come from the CBS packages in the SOFTWARE
  hive copy by default. Unless `--lite`: `dism /image:<drive>\ /get-packages` (it loads the
  offline hives read-write) and a read-only disk check (`fsutil dirty query <drive>`,
  `fsutil repair state <drive>`, then plain `chkdsk <drive>` with no switches).
- Skipped offline (marked `[skip] offline`): CIM/PowerShell, msinfo32 (live, not with `--lite`), dxdiag, tasklist,
  powercfg, live `EvtExportLog`.
- The scaffold must build and run on plain WinPE: static CRT only, no PowerShell dependency in the
  offline path, and graceful handling of missing system DLLs or APIs.

## Archive layout

Entry order (see `model::FINAL_ENTRIES`): each collector's files as soon as it finished, then
the files of collectors that timed out, then unattributed leftovers, then `SUMMARY.txt`,
`summary.json`, `manifest.json`, `collector.log` as the LAST four entries. (SUMMARY.txt can't be
first any more: the archive is written while collecting.) No path appears twice.

```
events/
  raw/<Channel>.evtx        EvtExportLog, last --days days
  key_events.jsonl          rendered, filtered crash-relevant events (schema below)
  key_events.txt            same, as a sorted text timeline
dumps/
  minidump/*.dmp            C:\Windows\Minidump, newest 50, each ≤ 64 MB
  LiveKernelReports/**      newest 10 files, ≤ 512 MB each
  MEMORY.DMP                not with --lite
wer/
  ReportArchive/**, ReportQueue/**   Report.wer + small files; .dmp/.hdmp ≤ 256 MB, newest 20
  CrashDumps/**             %LOCALAPPDATA%\CrashDumps for each profile, newest 20 per profile,
                            40 total across profiles, ≤ 256 MB
system/
  systeminfo.txt, msinfo32.nfo, dxdiag.txt, driverquery.csv, pnputil_*.txt,
  tasklist.txt, services.json, installed_programs.json, hotfixes.json,
  bcdedit.txt, verifier.txt, powercfg_*.txt|html, ipconfig.txt, env.txt
  smart.json                native SMART per \\.\PhysicalDriveN (live + offline, smart.rs):
                            NVMe health log 0x02 / ATA SMART attributes+thresholds; USB,
                            RAID/RST, virtual disks get "error" with the reason
  cim/<Class>.json          BIOS, BaseBoard, Processor, PhysicalMemory, VideoController,
                            DiskDrive, PhysicalDisk, StorageReliabilityCounter, Volume,
                            PnPEntity (problem devices), ReliabilityRecords, OperatingSystem,
                            ComputerSystem, ThermalZone (best effort)
  sensors.csv               background sampler (app.rs, crates/collector/src/sensors.rs), one row every 2 s while
                            collectors run: PDH CPU utility/performance/frequency (effective MHz),
                            ACPI thermal zones, CallNtPowerInformation MHz, memory/commit
  sensors_summary.json      min/max/avg of the above, implausible thermal zones marked
  smbios_memory.json        raw SMBIOS table (GetSystemFirmwareTable 'RSMB'): BIOS, baseboard, every
                            DIMM's rated/configured speed, voltages, part number (live + offline)
  hwinfo_summary.json       HWiNFO CSVs the user saved (exe dir, Desktop/Downloads/Documents,
                            HWiNFO dir): CPU/GPU temp max, Vcore/VDD/memory voltage ranges, WHEA,
                            last row time
registry/*.reg              CrashControl, Memory Management, GraphicsDrivers (TDR),
                            WER, Uninstall, Run keys, BIOS description
logs/
  hwinfo/*.csv              newest 3 HWiNFO logs within --days, last 64 MB each
  setupapi.dev.log, setupapi.app.log, CBS.log (last 50 MB), dism.log (last 20 MB)
  srt/*                     System32\LogFiles\Srt (SrtTrail.txt — Startup Repair)
  ntbtlog.txt               if boot logging was on
  Panther/*.log             setup/upgrade logs, ≤ 20 MB each
boot/
  bcdedit_enum_all.txt, reagentc_info.txt, bootstat (file metadata only)
stress/
  crashlogs-*-stress.txt    earlier stability tests found in the output locations, newest 5
  index.json                their names, newest first
SUMMARY.txt                 human-readable findings (see Checks)
summary.json
manifest.json
collector.log
```

### Event channels exported (raw .evtx)

System, Application, Setup, Microsoft-Windows-Kernel-Power/Thermal-Operational,
Microsoft-Windows-Kernel-WHEA/Operational, Microsoft-Windows-Kernel-WHEA/Errors,
Microsoft-Windows-Kernel-Boot/Operational, Microsoft-Windows-Kernel-PnP/Configuration,
Microsoft-Windows-Diagnostics-Performance/Operational,
Microsoft-Windows-DriverFrameworks-UserMode/Operational, Microsoft-Windows-Ntfs/Operational,
Microsoft-Windows-StorPort/Operational, Microsoft-Windows-Resource-Exhaustion-Detector/Operational,
Microsoft-Windows-WER-Diag/Operational, Microsoft-Windows-WindowsUpdateClient/Operational,
Microsoft-Windows-Windows Defender/Operational, Microsoft-Windows-MemoryDiagnostics-Results/Debug,
plus Security (not with `--lite`). Channels that don't exist are skipped (`[skip]`).

### Key events (rendered into key_events.jsonl)

| Source / ID | Meaning |
|---|---|
| Kernel-Power 41 | Unexpected reboot; `BugcheckCode` 0 ⇒ hard power loss/hang (PSU, thermals, hardware) |
| EventLog 6008 | Previous shutdown was unexpected |
| BugCheck 1001 / WER 1001 (BlueScreen) | BSOD with code, params, dump path |
| WHEA-Logger 1, 17, 18, 19, 47 | Hardware errors (CPU/cache/RAM/PCIe) |
| Display 4101, nvlddmkm 13/14/153, amdkmdag | GPU driver timeout/reset (TDR) |
| disk 7/51/153, Ntfs 55/98/137, volmgr 161/45/46 | Storage errors; volmgr 161 = dump creation failed |
| Application Error 1000, Application Hang 1002 | App crashes/hangs |
| Service Control Manager 7031/7034 | Services crashing |
| Kernel-Boot / Kernel-General 12/13 | Boot and shutdown times |
| MemoryDiagnostics-Results 1101/1102/1201/1202 | Windows Memory Diagnostic results (error results may use 1102/1202) |
| Kernel-Power 137/125 (thermal), Resource-Exhaustion 2004 | Thermal events, low memory |
| Wininit 1001, Chkdsk 26212/26214/26226 | chkdsk results from boot-time checks |
| Kernel-Boot 20/27/30/153, Kernel-PnP 219 | Boot phases, driver load failures at boot |
| User32 1074, Kernel-General 12/13 | Clean restarts (who started them) vs dirty ones |
| WindowsUpdateClient 19/20, Setup 2/4 | Updates installed or failed right before crashes |

Schema, one object per line:
`{"time":"RFC3339","channel":"","provider":"","event_id":0,"level":"","record_id":0,"computer":"","message":"","data":{"Name":"value"}}`

## Checks → SUMMARY.txt

Each check prints `OK / WARN / BAD / UNKNOWN` plus one or two lines of evidence:

- **Boot failures (first):** each SrtTrail.txt session with its date, "Root cause found" and
  the tests that failed; BCD sanity (`{default}` device/osdevice resolve, `recoveryenabled`);
  WinRE enabled; boot-time chkdsk results (and, unless `--lite`, the read-only disk check:
  `fsutil dirty query`, `fsutil repair state`, plain `chkdsk`); updates or driver installs
  within 48h before the first failure.
- **Crash history:** counts and timeline of BSODs by bugcheck code with names (0x124 WHEA,
  0x9F, 0x133, 0x1A, 0x50, 0x3B, 0x7E, 0xD1, 0x116/0x117 TDR, 0xEF, 0x139, …), Kernel-Power 41
  with code 0 vs non-zero, 6008 unexpected shutdowns, app crashes grouped by faulting module.
- **Hardware signals:** WHEA error counts by type, TDR count, disk/NTFS error counts, memory
  diagnostic results, thermal events.
- **Dump readiness:** `CrashDumpEnabled`, `AutoReboot`, pagefile on the system drive and big
  enough for the configured dump type, free space on C:, volmgr 161 ⇒ "dumps are failing to
  write". If dumps are disabled, say how to turn small memory dumps on.
- **Storage health:** PhysicalDisk HealthStatus/OperationalStatus, native SMART
  (`storage.smart`, from `system/smart.json`), reliability counters (temperature, wear,
  read/write errors uncorrected), free space per volume. SMART: NVMe BAD on critical warning
  (bits named), spare below threshold, media errors, >= 100% used; WARN on >= 90% used,
  > 70C, time over warning/critical temperature. SATA BAD on a normalized value at/below its
  non-zero threshold, 197 or 198 > 0, 5 >= 50; WARN on 5/187/188/196 > 0, 199 > 0 ("cable/port,
  not the disk"), temperature (194/190) > 55C. Unreadable disks are `[??]` lines (access
  denied ⇒ needs admin). TOP SUSPECTS uses SMART (failing / media warnings / CRC) instead of
  the CIM uncorrected-error counters when SMART was readable; temperature-only warnings don't
  score.
- **Memory config:** module count/mixing (different part numbers/speeds), ConfiguredClockSpeed
  vs Speed ⇒ XMP/EXPO overclock hint; SMBIOS adds the configured voltage (above JEDEC 1.1 V DDR5 /
  1.2 V DDR4 ⇒ hint) and per-DIMM evidence lines, and replaces CIM offline.
- **Sensors / HWiNFO:** hw.thermal adds the sampler's line (clock range, load, thermal zones);
  hw.hwinfo: no log ⇒ OK with a hint, CPU ≥ 95 C ⇒ WARN, WHEA errors > 0 ⇒ BAD (also feeds the
  hardware suspect). No kernel driver is shipped (WinRing0 is blocked by Defender; HWiNFO can't
  be redistributed), so sensors are what Windows exposes plus the user's own HWiNFO logs.
- **Drivers:** devices with a problem code; non-Microsoft kernel drivers sorted by date, flagging
  ones older than 5 years; Driver Verifier active.
- **System:** OS build, uptime, last boot, BIOS version and date, pending reboot, Defender status.

## Code layout

```
Cargo.toml                   workspace; every dependency version lives here
.cargo/config.toml           crt-static for the MSVC targets
crates/core/                 crashlogs-core: cross-platform library
  src/model.rs               archive paths + JSON schemas (the collector/analysis contract)
  src/archive.rs             streaming tar.zst writer thread (parts, size cap, fallback) + unpack
  src/analysis.rs            checks → SUMMARY.txt / summary.json (pure functions, unit-tested)
  src/report/                deep analysis → REPORT.md / report.json (crashlogs-report)
  src/formats/               data models + parsers of collected files: smbios, hwinfo, srt
                             (SrtTrail), stress (-stress.txt), sensors (sampler summary)
  src/target.rs              Target / Detection types (recorded in the manifest)
  src/text.rs                decode_text (UTF-16/UTF-8/OEM), human_bytes, open_shared
crates/collector/            crashlogs.exe: Windows only (`#![cfg(windows)]` lib, stub bin elsewhere)
  build.rs                   requireAdministrator manifest
  src/main.rs, src/app.rs    CLI, banner, orchestration, final prompt
  src/ctx.rs                 Ctx { staging, days, flags, log }, helpers: run_cmd_with_timeout,
                             copy_capped, write_json, powershell_json
  src/runner.rs              Collector trait, queue runner (longest expected first, --jobs cap),
                             catch_unwind, hand-off of finished collectors, manifest entries
  src/analysis.rs            runs core's analysis at the end of a collection
  src/collectors/eventlog.rs EvtExportLog + key events
  src/collectors/files.rs    dumps, WER, LiveKernelReports, setupapi/CBS/dism logs
  src/collectors/sysinfo.rs  commands, CIM queries, registry exports (live + offline hives)
  src/collectors/boot.rs     Srt logs, bcdedit, reagentc, ntbtlog, Panther
  src/collectors/smart.rs    native SMART / NVMe health per physical disk (IOCTLs)
  src/collectors/smbios.rs   SMBIOS table read (parser in core)
  src/collectors/hwinfo.rs   HWiNFO CSV pickup (parser in core)
  src/target.rs              WinPE detection, drive scan, output/staging choice
  src/sensors.rs             background Sampler (PDH/powrprof loaded at run time, never needed to start)
  src/stress.rs              stability test after the archive (+ `crashlogs stress`)
  src/ui/mod.rs              UiEvent, console sink, mode selection, cancel requests
  src/ui/state.rs            GuiState reducer (pure, unit-tested)
  src/ui/gui.rs              the Win32/GDI progress window; demo.rs, png.rs (--gui-demo)
crates/report/               crashlogs-report: thin CLI over core's report (any platform)
```

Dependencies (all declared once in the root `[workspace.dependencies]`, used with
`.workspace = true`): `windows` (Win32_System_EventLog, Win32_Foundation, Win32_Security,
Win32_UI_Shell, Win32_System_Registry, …), `windows-registry`, `evtx`, `tar`, `zstd` (feature
`zstdmt`), `clap`, `serde`, `serde_json`, `jiff`, `anyhow`, `walkdir`. Build dep `embed-manifest`.

Checking the Windows side from Linux (type-check only; zstd's C sources need the Windows SDK to
compile, so take the host's libzstd via pkg-config, which `check`/`clippy` never link):
`ZSTD_SYS_USE_PKG_CONFIG=1 PKG_CONFIG_ALLOW_CROSS=1 cargo clippy --target x86_64-pc-windows-msvc --workspace --all-targets`.

## Execution with subagents

1. **Scaffold** (one agent, first): Cargo setup, manifest, static CRT, `ctx`, `target`, `runner`,
   `archive`, `main`, stub collectors, the `key_events.jsonl` schema type, and `unpack`. Done when
   it builds, runs, and produces a valid `.tar.zst` containing `manifest.json`, in both live and
   `--offline C:` modes.
2. **In parallel** (five agents, each owns one file, no overlap):
   A `eventlog.rs` (live + offline) · B `files.rs` · C `sysinfo.rs` · D `boot.rs` ·
   E `analysis.rs` (codes against the documented schemas plus fixture JSON/XML/SrtTrail
   samples, with unit tests).
3. **Integrate + validate:** `cargo clippy -D warnings`, `cargo test`, release build. Run it
   non-elevated here, elevated once you approve the UAC prompt, and in `--offline C:` mode (a good
   approximation of WinRE). Then `crashlogs unpack` and inspect `SUMMARY.txt` and the manifest for
   failed collectors. Then one independent review agent reads the code for bugs (timeouts, path
   handling, huge-file caps, panics, WinPE-only assumptions).
4. Hand over `target\release\crashlogs.exe` plus a short README for your brother.

## Module contract (for parallel agents)

Edit ONLY your file (`src/collectors/{eventlog,files,sysinfo,boot}.rs` or `src/analysis.rs`).
`Cargo.toml` already has every dependency; `src/lib.rs`, `collectors/mod.rs`, `ctx.rs`,
`runner.rs`, `model.rs`, `target.rs`, `archive.rs`, `cli.rs`, `main.rs` are scaffold-owned.
The crate is a library (`src/lib.rs`) plus a thin bin, so pub items never trigger dead-code.

- **Register:** `pub fn collectors() -> Vec<Box<dyn Collector>>`. Split into several collectors
  freely (e.g. live-only vs both modes, slow vs fast). Analysis: `pub fn run(ctx: &Ctx, manifest:
  &Manifest) -> anyhow::Result<()>`, must always write `SUMMARY.txt` + `summary.json`.
- **`runner::Collector`** (`Send + Sync`): `name() -> &'static str` (display name, log scope,
  manifest key; unique), `applies(&Ctx) -> Applicability { Yes | Skip(String) }` (default Yes;
  `Applicability::live_only(ctx)` gives `Skip("offline")`), `budget() -> Duration` (counted from
  the collector's own start), `expected() -> Duration` (typical run time; the runner starts
  collectors longest-expected-first, at most `--jobs` (4) at once; default: `slow()` ⇒
  `budget()/4`, else 1 s), `slow() -> bool` (default false; now only feeds the default
  `expected()`), `run(&Ctx) -> anyhow::Result<CollectorReport { notes, warnings }>`
  (`r.note(..)`, `r.warn(..)`; any warning ⇒ `[warn]`). Panics/errors ⇒ `[fail]`; over budget ⇒
  `timeout` and the thread is abandoned. Check `ctx.is_cancelled()` in long loops. Helper threads
  should be named with `runner::THREAD_PREFIX` (`collector:`) so their panics are reported as
  collector panics.
- **Streaming and sealing:** when `run` returns, the runner hands the collector's files to the
  archive writer and SEALS its scope: from then on `ctx.path`/`dir`/`write_*`/`copy_*`/
  `scratch_dir` return `Err` for that scope, and running copies stop at the next 1 MB chunk.
  So: never keep writing from a background thread after `run` returns. After the manifest the
  whole staging is sealed (`seal_all`). Non-analysis files are deleted from staging right after
  archiving: never read another collector's output (only analysis reads outputs, and only the
  files matched by `model::ANALYSIS_INPUTS`, which stay until the end; add to that list when
  analysis starts reading a new file).
- **`ctx::Ctx`** (Clone, Send + Sync, derefs to `Settings`): `ctx.target` (`Target::{Live,
  Offline{root}}`, `.windows_dir()`, `.system32()`, `.root()`, `.drive_letter()`, `.is_offline()`),
  `ctx.detection` (reason, `error`, `other_candidates`, `winpe`), `ctx.days`, `ctx.since` (`cutoff:
  jiff::Timestamp`, `xpath()` = `*[System[TimeCreated[timediff(@SystemTime) <= MS]]]`,
  `time_condition()`, `window_ms()`, `contains(ts)`, `contains_system_time(st)`), `ctx.flags
  {include_full_dump, include_security, deep} (all true unless --lite)`, `ctx.staging`, `ctx.elevated`, `ctx.winpe`,
  `ctx.hostname`, `ctx.host_windows_dir`/`host_system32` (the RUNNING OS: run tools from there).
- **Outputs:** `ctx.path(rel)` → staging path, parents created, file attributed to the collector in
  the manifest (that is how `files` per collector is computed: every path from `path()`/`dir(rel)`
  of the collector's scoped Ctx; `dir()` attributes everything later found below it, except
  files another scope got via `path()`: use a directory of your own).
  `ctx.write_json(rel, &T)`, `ctx.write_text(rel, &str)`. Rel paths use `/`, see `model.rs` consts.
  `ctx.files_of(scope)` keeps listing handed-off files after they were deleted from staging;
  `FileEntry.note` carries `truncated: ...` / `possibly incomplete: ...` / `not archived: ...`.
- **Scratch:** `ctx.scratch_dir(name) -> Result<PathBuf>`: a per-run directory
  `<staging>.scratch\<name>`, a SIBLING of staging (never archived, not in the staging budget),
  deleted by main at exit, timeouts included. For temporary files such as hive copies to load.
  Refused once the scope is sealed.
- **Commands:** `ctx.run_cmd(name, "bcdedit", &["/enum","all"], timeout) -> Result<CmdOutput {status:
  Option<i32>, stdout, stderr, timed_out, duration}>` (`.success()`), `ctx.run_command(name, Command,
  timeout)`, `ctx.run_cmd_to_file(rel, program, args, timeout)` (stdout, then `----- stderr -----`,
  then a `[crashlogs] ...` line on timeout/non-zero exit). Bare names resolve via
  `ctx.try_tool(exe)` to host System32, System32\Wbem, System32\WindowsPowerShell\v1.0 or
  SysWOW64; if absent, `run_cmd` returns `Err("<exe>.exe not available ...")`. There is NO PATH
  search (it would find a planted exe next to crashlogs.exe and run it elevated); never pass a
  bare name to `Command::new` yourself. `ctx.tool(exe)` returns the (missing) System32 path then. Process tree killed on timeout (job object). Output decoded by `ctx::decode_text`
  (UTF-16 BOM/NULs → UTF-16LE, UTF-8, else OEM code page); reuse it for UTF-16 files (SrtTrail).
- **PowerShell (live only, never offline):** `ctx.powershell_json(rel, script, timeout)`: runs via
  `-EncodedCommand`, wraps as `ConvertTo-Json -Depth 4 -InputObject @(<script>)` ⇒ file is ALWAYS
  a JSON array; add `| Select-Object -Property * -ExcludeProperty Cim*` for CIM objects. On bad
  output writes `<rel>.error.txt` and returns Err.
- **Copying:** `ctx.copy_capped(src, rel, CopyLimits::{UNLIMITED, head(n), tail(n)}) ->
  Result<CopyResult>`; `ctx.copy_tree_capped(dir, rel, &TreeLimits::new().newest(10)
  .max_file_bytes(512*MB, Oversize::Skip|KeepHead|KeepTail).max_depth(d).extensions(&["dmp"])
  .filter(|p| ..)) -> Result<TreeCopyResult {copied, skipped, failed, bytes, source_missing}>`.
  Files are opened with FILE_SHARE_READ|WRITE|DELETE + backup semantics (SeBackupPrivilege is enabled
  when elevated); locked/denied files are logged and skipped. `ctx::open_shared(path)` for your own reads.
  Copies run in 1 MB chunks and stop on cancel/seal. Staging budget: a copy that would exceed it
  (or leave less than the free-space reserve) returns `Err` whose text starts with
  "skipped: staging budget exhausted (...)" (`ctx::is_budget_exhausted(&err)`);
  `copy_tree_capped` lists such files in `skipped` with that text. Turn them into a warning and
  an inventory note. Only bytes written through the helpers are budgeted (external tools'
  output is not, but the free-space reserve still applies to every copy).
- **Logging:** `ctx.log(msg)` → `collector.log` (`<time> [<scope>] msg`); `ctx.log_lines()`.
- **Model (`model.rs`):** one `pub const` per archive file with a `/// contract:` line (writer +
  format), `KeyEvent` (JSONL schema), `KEY_EVENT_FILTERS` / `is_key_event` /
  `key_event_filters_for(channel)`, `evtx_file_name(channel)` (`/` → `%4`), `CIM_CLASSES` +
  `cim_path(class)`, `FileInventoryEntry`, `ServiceEntry`, `InstalledProgram`, `RegistryValues`,
  `Manifest`/`CollectorEntry`/`Status`, `FINAL_ENTRIES` (archive order), `ANALYSIS_INPUTS` /
  `is_analysis_input`. manifest.json = `Manifest` plus the flattened `RunInfo` keys (`staging`,
  `archive`, `jobs`, `unattributed_files`). Changing a schema = tell the analysis agent.
- **Testing non-elevated:** the manifest makes the exe require admin (launch fails with error 740).
  Build a test exe without it: `$env:CRASHLOGS_NO_MANIFEST="1"; $env:CARGO_TARGET_DIR="<scratch>\t";
  cargo build --release` (separate target dir so the real build keeps its manifest), then run
  `<scratch>\t\release\crashlogs.exe --no-open --no-pause --out <dir>` and `... unpack <file> <dir>`.
  The bin target has `test = false` for the same reason; put unit tests in your module.
- **Deviations from the plan above:** `system/bcdedit.txt` dropped (boot.rs writes
  `boot/bcdedit_enum_all.txt`); offline/WinPE staging lives next to the output (WinPE `%TEMP%` is a
  small RAM disk); WinPE with no offline install found ⇒ `Target::Live` + `detection.error`;
  offline archive name uses `offline-<drive>` instead of the host name.
