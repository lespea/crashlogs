# crashlogs

Collects crash evidence from a Windows PC into one file so someone else can figure out why it
keeps crashing. It only reads from your PC: it doesn't change any settings or fix anything.

## If Windows starts normally

1. Double-click `crashlogs.exe`.
2. Click **Yes** when Windows asks for administrator permission.
3. Wait 2–5 minutes while it works. A black window shows its progress.
4. When it finishes, it prints `DONE. Please send this file:` and opens the folder with the file
   selected. The file is named like `crashlogs-<PC name>-<date>.tar.zst` and is saved next to
   `crashlogs.exe`.
5. Send that file back (Google Drive, OneDrive, Dropbox, WeTransfer, ... it can be big).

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
   choose **Turn off your PC**.

## What it collects

Windows event logs (last 30 days), crash dumps and error reports, Startup Repair logs, boot
configuration, hardware, driver and disk-health information, installed programs, and Windows
setup/update logs. The `SUMMARY.txt` inside the archive lists what it found.

It does **not** collect the Security event log or the full memory dump (`MEMORY.DMP`), because
they can contain personal data. The full dump can also be many GB. To include them, add
`--include-security` or `--include-full-dump`.

## Options (for the person debugging)

```
crashlogs.exe [--days N] [--out DIR] [--deep] [--include-full-dump] [--include-security]
              [--offline E:] [--level N] [--no-open] [--no-pause]
crashlogs.exe unpack <file.tar.zst> [dir]
```

`--deep` adds `chkdsk /scan`, `powercfg /energy` and `/sleepstudy` (slower). `unpack` extracts
an archive without needing a separate zstd tool.

## Building

```
cargo build --release
```

`.cargo/config.toml` statically links the MSVC runtime, so the exe has no VC++ redistributable
dependency. The embedded manifest requires admin. To make a build for testing without
elevation, set `CRASHLOGS_NO_MANIFEST=1` and use a separate `CARGO_TARGET_DIR`.
