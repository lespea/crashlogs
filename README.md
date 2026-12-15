# crashlogs

Collects crash evidence from a Windows PC into one file so someone else can figure out why it
keeps crashing. It only reads from your PC: it doesn't change any settings or fix anything.

## If Windows starts normally

1. Double-click `crashlogs.exe`.
2. Click **Yes** when Windows asks for administrator permission.
3. Wait while it works: usually 2–5 minutes, longer on a slow disk. A small **crashlogs** window
   shows a progress bar and the list of things it collects (waiting / running / ok). Leave it
   running. (If you close the window now it asks "Stop collecting?"; answer **No**.)
4. When it finishes, the window shows **DONE - please send this file:** with the file's full
   path, and the folder opens with the file selected. **Open folder** opens it again, **Copy
   path** copies the path. The file is named like `crashlogs-<PC name>-<date>.tar.zst` and is
   saved next to `crashlogs.exe`.
5. Then, in the same window, it runs a 5-minute **stability test** (CPU and memory) with a
   countdown. The PC may get loud and warm. The evidence file is already saved, so nothing is
   lost if the PC crashes or freezes now: in that case restart it and run `crashlogs.exe` again
   (that crash is useful evidence). **Skip test** (or closing the window) stops the test. It is
   skipped on battery power.
6. At the end the window shows `STABILITY TEST: PASS` or `FAIL` and the files to send: the
   `.tar.zst` file and a small `crashlogs-<PC name>-<date>-stress.txt` next to it. Send both
   back (Google Drive, OneDrive, Dropbox, WeTransfer, ... the `.tar.zst` can be big), then click
   **Close**.

To repeat only the stability test later (for example after changing BIOS settings), open a
Command Prompt in the folder and run `crashlogs.exe stress` (or `crashlogs.exe stress --minutes 15`).

## If Windows won't start (the "couldn't be repaired" screen)

1. Copy `crashlogs.exe` onto a USB stick on another computer.
2. Plug the stick in. On the repair screen, press Enter (or click **Advanced options**), then
   choose **Troubleshoot → Advanced options → Command Prompt**. It may ask you to pick your
   account and enter its password.
   - If it asks for a **BitLocker recovery key**, your drive is encrypted. Get the key from
     https://account.microsoft.com/devices/recoverykey on another device and type it in.
     Without the key, the tool can't read the drive.
3. To find the USB stick's drive letter, type `notepad` and press Enter. In Notepad, use
   **File → Open** and click **This PC** to see the drives. Note the USB stick's letter, then
   close Notepad.
4. Type the stick's letter followed by `:\crashlogs.exe`, for example `D:\crashlogs.exe`, and
   press Enter. It finds your Windows installation by itself and shows its progress as text in
   the Command Prompt window.
5. When it prints `DONE`, the file is on the USB stick. Press Enter, close the window, and
   choose **Turn off your PC**. If the stick is formatted FAT32, a big archive is split into
   several files (`...-part2.tar.zst`, `...-part3.tar.zst`, ...): send all of them.

## Optional: record temperatures until the next crash (HWiNFO)

If the PC crashes while gaming, a sensor log from right before the crash helps a lot.
`crashlogs.exe` picks it up automatically.

1. Download and install **HWiNFO64** (free) from https://www.hwinfo.com/download/.
2. Start it and choose **Sensors-only**, then click **Start**.
3. In the sensors window, click the **logging** button at the bottom (the green sheet with
   a "+", "Start Logging") and save the file to your **Desktop** (keep the suggested name).
4. Leave HWiNFO running while you play, until the next crash.
5. After the PC is back up, run `crashlogs.exe` as usual. It finds the newest HWiNFO log on the
   Desktop, Downloads or Documents (or next to `crashlogs.exe`) and adds it to the archive.

## What it collects

Windows event logs (last 30 days), crash dumps and error reports, Startup Repair logs, boot
configuration, hardware, driver and disk-health information, installed programs, and Windows
setup/update logs, the memory modules' configured speed and voltage (SMBIOS), CPU clock/load
samples taken every 2 s while it runs, and HWiNFO sensor logs if there are any. The
`SUMMARY.txt` inside the archive lists what it found. No driver is installed.

Disk health includes the drives' own SMART data, read directly like CrystalDiskInfo does
(NVMe health log; SATA SMART attributes), also from WinRE. Disks behind USB adapters or RAID /
Intel RST controllers are listed with the reason SMART could not be read.

It collects everything by default, including a read-only disk check, msinfo32, power reports,
the Security event log and the full memory dump (`MEMORY.DMP`, if it fits the size limits
below). The Security log and the full dump can contain personal data.

## Options (for the person debugging)

```
crashlogs.exe [--days N] [--out DIR] [--lite] [--offline E:] [--level N] [--no-open]
              [--no-pause] [--stress-minutes N] [--gui | --console]
crashlogs.exe unpack <file.tar.zst> [dir]
crashlogs.exe stress [--minutes N]
hidden: --jobs N (collectors at once, 4), --max-bytes SIZE (staging budget),
        --max-archive-bytes SIZE (8G), --max-part-bytes SIZE (3.9G on FAT32),
        --stress-mem-pct P (70), --gui-demo [--gui-screenshot PATH]
```

Started by double-click it shows the progress window; started from a command prompt
(cmd, PowerShell, Windows Terminal, the WinRE Command Prompt) it prints to that console as
before. `--gui` / `--console` force one or the other. `--no-pause` doesn't wait at the end: in
the window it closes it by itself (the exit code is still 0 = archive written, 1 = failed or
stopped by the user). `unpack` and `stress` always print to the console. `--lite` runs no
stability test unless `--stress-minutes` is given.

`--lite` is a quick run for testing. It skips the read-only disk check (`fsutil dirty query`,
`fsutil repair state`, plain `chkdsk` with no switches), msinfo32, `powercfg /energy` and
`/sleepstudy`, the offline DISM package list, the full `MEMORY.DMP` and the Security log. `--level` is the zstd level (default 10). `unpack` extracts an archive
without needing a separate zstd tool; given any part of a split archive it extracts all parts
and re-joins files split across them.

The archive is written while the tool collects: each collector's files are compressed as soon
as it finishes and removed from the temporary folder, so little disk space is used at once.
`SUMMARY.txt`, `summary.json`, `manifest.json` and `collector.log` are the last entries. Copies
stop before the temporary folder would use more than min(4 GiB, 25% of the free space), and
always leave at least 1 GiB (or 5% of the drive) free; skipped files are listed in the manifest.
If writing the archive fails (e.g. disk full), a small `...-minimal.tar.zst` with the summary
and logs is written instead.

## Building

A Cargo workspace (all dependency versions are in the root `Cargo.toml`):

- `crates/core` (`crashlogs-core`): archive format, data model, parsers, analysis, REPORT.md.
  Cross-platform.
- `crates/collector` (`crashlogs.exe`): the collector. Windows only; elsewhere it builds to a
  stub that says so, so `cargo clippy/test --workspace` work on Linux/macOS too.
- `crates/report` (`crashlogs-report`): analyses an archive on any platform.

```
cargo build --release                       # on Windows: both exes
cargo build --release -p crashlogs-report   # anywhere: just the analyser
```

`.cargo/config.toml` statically links the MSVC runtime, so the exes have no VC++ redistributable
dependency. The embedded manifest requires admin. To make a build for testing without
elevation, set `CRASHLOGS_NO_MANIFEST=1` and use a separate `CARGO_TARGET_DIR`.
