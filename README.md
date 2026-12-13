# crashlogs

Collects crash evidence from a Windows PC into one file so someone else can figure out why it
keeps crashing. It only reads from your PC: it doesn't change any settings or fix anything.

## If Windows starts normally

1. Double-click `crashlogs.exe`.
2. Click **Yes** when Windows asks for administrator permission.
3. Wait while it works: usually 2–5 minutes, longer on a slow disk. A black window shows its
   progress. Leave it running.
4. When it finishes, it prints `DONE. Please send this file:` and opens the folder with the file
   selected. The file is named like `crashlogs-<PC name>-<date>.tar.zst` and is saved next to
   `crashlogs.exe`.
5. Then it runs a 5-minute **stability test** (CPU and memory). The PC may get loud and warm.
   The evidence file is already saved, so nothing is lost if the PC crashes or freezes now: in
   that case restart it and run `crashlogs.exe` again (that crash is useful evidence). You can
   also close the window to skip the test. It is skipped on battery power.
6. At the end it prints `STABILITY TEST: PASS` or `FAIL` and the files to send: the `.tar.zst`
   file and a small `crashlogs-<PC name>-<date>-stress.txt` next to it. Send both back
   (Google Drive, OneDrive, Dropbox, WeTransfer, ... the `.tar.zst` can be big).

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
   press Enter. It finds your Windows installation by itself.
5. When it prints `DONE`, the file is on the USB stick. Press Enter, close the window, and
   choose **Turn off your PC**. If the stick is formatted FAT32, a big archive is split into
   several files (`...-part2.tar.zst`, `...-part3.tar.zst`, ...): send all of them.

## What it collects

Windows event logs (last 30 days), crash dumps and error reports, Startup Repair logs, boot
configuration, hardware, driver and disk-health information, installed programs, and Windows
setup/update logs. The `SUMMARY.txt` inside the archive lists what it found.

It collects everything by default, including a read-only disk check, msinfo32, power reports,
the Security event log and the full memory dump (`MEMORY.DMP`, if it fits the size limits
below). The Security log and the full dump can contain personal data.

## Options (for the person debugging)

```
crashlogs.exe [--days N] [--out DIR] [--lite] [--offline E:] [--level N] [--no-open]
              [--no-pause]
crashlogs.exe unpack <file.tar.zst> [dir]
hidden: --jobs N (collectors at once, 4), --max-bytes SIZE (staging budget),
        --max-archive-bytes SIZE (8G), --max-part-bytes SIZE (3.9G on FAT32)
```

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

```
cargo build --release
```

`.cargo/config.toml` statically links the MSVC runtime, so the exe has no VC++ redistributable
dependency. The embedded manifest requires admin. To make a build for testing without
elevation, set `CRASHLOGS_NO_MANIFEST=1` and use a separate `CARGO_TARGET_DIR`.
