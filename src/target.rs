//! Which Windows installation we collect from (live vs offline), and where the output goes.
//!
//! See PLAN.md "Offline mode": `--offline <DRIVE>` wins; otherwise WinPE/WinRE (MiniNT key or
//! `%SystemDrive%` = `X:`) means offline with an automatic drive scan; otherwise live.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// The Windows installation the collectors look at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Target {
    /// The running Windows (in WinPE without any offline install found: the WinPE itself).
    Live,
    /// An installation that is not running, rooted at e.g. `E:\` (contains `Windows\`).
    Offline { root: PathBuf },
}

impl Target {
    pub fn is_offline(&self) -> bool {
        matches!(self, Target::Offline { .. })
    }

    /// `C:\Windows` live (from `GetSystemWindowsDirectoryW`), `<root>\Windows` offline.
    pub fn windows_dir(&self) -> PathBuf {
        match self {
            Target::Live => host_windows_dir(),
            Target::Offline { root } => root.join("Windows"),
        }
    }

    /// `<windows_dir>\System32` (data on the target; run tools from [`host_system32`]).
    pub fn system32(&self) -> PathBuf {
        self.windows_dir().join("System32")
    }

    /// Root of the target's system volume: `C:\` live, the offline root otherwise.
    pub fn root(&self) -> PathBuf {
        match self {
            Target::Live => {
                let win = host_windows_dir();
                match drive_letter(&win) {
                    Some(l) => drive_root(l),
                    None => win.parent().map(Path::to_path_buf).unwrap_or(win),
                }
            }
            Target::Offline { root } => root.clone(),
        }
    }

    /// Drive letter of [`Target::root`], if it is a plain drive.
    pub fn drive_letter(&self) -> Option<char> {
        drive_letter(&self.root())
    }

    /// Short description for banners: `live (C:\Windows)` / `offline (E:\Windows)`.
    pub fn describe(&self) -> String {
        match self {
            Target::Live => format!("LIVE ({})", self.windows_dir().display()),
            Target::Offline { .. } => format!("OFFLINE ({})", self.windows_dir().display()),
        }
    }
}

/// Result of [`detect`]; recorded in the manifest and shown in the banner and SUMMARY.txt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub target: Target,
    /// Why this target was chosen, in one human-readable sentence.
    pub reason: String,
    /// Other offline Windows roots found by the drive scan (not used).
    pub other_candidates: Vec<PathBuf>,
    /// Running inside WinPE/WinRE.
    pub winpe: bool,
    /// Set when detection could not find what it needed (e.g. WinPE but no offline Windows);
    /// analysis must show this prominently in SUMMARY.txt.
    pub error: Option<String>,
}

/// Decide live vs offline. Never fails: problems end up in `Detection::error`.
pub fn detect(cli_offline: Option<&str>) -> Detection {
    suppress_error_dialogs();
    let winpe_reason = winpe_reason();
    let winpe = winpe_reason.is_some();

    if let Some(arg) = cli_offline {
        let root = normalize_root(arg);
        let error = if hive_mtime(&root).is_some() {
            None
        } else {
            Some(format!(
                "No Windows installation at {} ({} not found). Is this the right drive?",
                root.display(),
                hive_path(&root).display()
            ))
        };
        return Detection {
            target: Target::Offline { root: root.clone() },
            reason: format!("--offline {arg} given on the command line"),
            other_candidates: Vec::new(),
            winpe,
            error,
        };
    }

    let Some(pe_reason) = winpe_reason else {
        return Detection {
            target: Target::Live,
            reason: "normal Windows session (no WinPE/WinRE detected)".into(),
            other_candidates: Vec::new(),
            winpe: false,
            error: None,
        };
    };

    let skip = system_drive_letter();
    let mut found = scan_for_installs(skip);
    // Newest SYSTEM hive first.
    found.sort_by_key(|a| std::cmp::Reverse(a.1));
    let mut roots = found.into_iter().map(|(root, _)| root);
    match roots.next() {
        Some(root) => {
            let others: Vec<PathBuf> = roots.collect();
            let mut reason = format!("{pe_reason}; found Windows on {}", root.display());
            if !others.is_empty() {
                reason.push_str(" (newest SYSTEM hive of several installs)");
            }
            Detection {
                target: Target::Offline { root },
                reason,
                other_candidates: others,
                winpe: true,
                error: None,
            }
        }
        None => Detection {
            target: Target::Live,
            reason: format!(
                "{pe_reason}; no offline Windows found, collecting WinPE-side info only"
            ),
            other_candidates: Vec::new(),
            winpe: true,
            error: Some(
                "Running in WinPE/WinRE but no drive has \\Windows\\System32\\config\\SYSTEM. \
                 The Windows drive may be missing, BitLocker-locked, or unreadable. \
                 Re-run with --offline <DRIVE> if you know the drive letter."
                    .into(),
            ),
        },
    }
}

/// `Some(reason)` when running in WinPE/WinRE.
fn winpe_reason() -> Option<String> {
    if windows_registry::LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Control\MiniNT")
        .is_ok()
    {
        return Some("WinPE/WinRE detected (MiniNT key present)".into());
    }
    if system_drive_letter() == Some('X') {
        return Some("WinPE/WinRE detected (%SystemDrive% is X:)".into());
    }
    None
}

/// `<root>\Windows\System32\config\SYSTEM`.
fn hive_path(root: &Path) -> PathBuf {
    root.join(r"Windows\System32\config\SYSTEM")
}

/// `Some(mtime)` if `root` holds a SYSTEM hive. Access denied (non-elevated run) counts as
/// present with an unknown mtime (UNIX_EPOCH, so it loses ties to readable ones).
fn hive_mtime(root: &Path) -> Option<SystemTime> {
    match fs::metadata(hive_path(root)) {
        Ok(m) if m.is_file() => Some(m.modified().unwrap_or(SystemTime::UNIX_EPOCH)),
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(SystemTime::UNIX_EPOCH),
        Err(_) => None,
    }
}

/// Drives C:..Z: (except `skip`) holding a Windows install, with the SYSTEM hive's mtime.
fn scan_for_installs(skip: Option<char>) -> Vec<(PathBuf, SystemTime)> {
    let mut out = Vec::new();
    for letter in existing_drive_letters() {
        if Some(letter) == skip || letter < 'C' {
            continue;
        }
        let root = drive_root(letter);
        if let Some(mtime) = hive_mtime(&root) {
            out.push((root, mtime));
        }
    }
    out
}

/// "E", "e:", "E:\", "E:/" → `E:\`; anything else is taken as a directory path.
fn normalize_root(arg: &str) -> PathBuf {
    let t = arg.trim().trim_end_matches(['\\', '/']);
    let mut chars = t.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(l), None, None) | (Some(l), Some(':'), None) if l.is_ascii_alphabetic() => {
            drive_root(l)
        }
        _ => PathBuf::from(arg.trim()),
    }
}

pub fn drive_root(letter: char) -> PathBuf {
    PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase()))
}

/// Upper-case drive letter of a path like `C:\x` or `\\?\C:\x`.
pub fn drive_letter(p: &Path) -> Option<char> {
    match p.components().next()? {
        Component::Prefix(pre) => match pre.kind() {
            Prefix::Disk(l) | Prefix::VerbatimDisk(l) => Some((l as char).to_ascii_uppercase()),
            _ => None,
        },
        _ => None,
    }
}

/// Drive letter of `%SystemDrive%` (the WinPE RAM disk in WinRE).
pub fn system_drive_letter() -> Option<char> {
    let sd = std::env::var("SystemDrive").ok()?;
    let c = sd.chars().next()?;
    c.is_ascii_alphabetic().then(|| c.to_ascii_uppercase())
}

/// Letters of drives that currently exist (GetLogicalDrives).
pub fn existing_drive_letters() -> Vec<char> {
    // SAFETY: plain Win32 call without pointers.
    let mask = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
    (0u8..26)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| (b'A' + i) as char)
        .collect()
}

/// Stop Windows from showing "There is no disk in the drive" dialogs while we probe drives.
pub fn suppress_error_dialogs() {
    use windows::Win32::System::Diagnostics::Debug::{
        SEM_FAILCRITICALERRORS, SEM_NOOPENFILEERRORBOX, SetErrorMode,
    };
    // SAFETY: plain Win32 call without pointers.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    }
}

/// Windows dir of the *running* OS (X:\Windows in WinPE). Tools are run from here.
pub fn host_windows_dir() -> PathBuf {
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: buffer is valid for its length.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n > 0 && n < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    }
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// System32 of the running OS.
pub fn host_system32() -> PathBuf {
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: buffer is valid for its length.
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n > 0 && n < buf.len() {
        return PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    }
    host_windows_dir().join("System32")
}

// ---------------------------------------------------------------------------------------------
// Output directory
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OutputChoice {
    pub dir: PathBuf,
    pub reason: String,
    /// E.g. "--out X is not writable, using ...".
    pub warnings: Vec<String>,
}

/// Can we create (and delete) a file in `dir`?
pub fn is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".crashlogs-probe-{}.tmp", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(mut f) => {
            let ok = f.write_all(b"probe").is_ok();
            drop(f);
            let _ = fs::remove_file(&probe);
            ok
        }
        Err(_) => false,
    }
}

/// Pick the directory for the final `.tar.zst`:
/// - `--out DIR` (created if needed) if writable;
/// - live: next to the exe → Desktop → `%TEMP%`;
/// - offline/WinPE: next to the exe (unless that is the WinPE RAM disk) → first writable drive
///   that is neither the WinPE drive nor the target → the target root → `%TEMP%`.
pub fn choose_output_dir(cli_out: Option<&Path>, det: &Detection) -> anyhow::Result<OutputChoice> {
    let mut warnings = Vec::new();
    if let Some(out) = cli_out {
        let _ = fs::create_dir_all(out);
        if out.is_dir() && is_writable(out) {
            return Ok(OutputChoice {
                dir: absolute(out),
                reason: "--out given".into(),
                warnings,
            });
        }
        warnings.push(format!(
            "--out {} is not writable, falling back to the default location",
            out.display()
        ));
    }

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let pe_drive = if det.winpe {
        system_drive_letter()
    } else {
        None
    };
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();

    if det.target.is_offline() || det.winpe {
        if let Some(d) = &exe_dir
            && (pe_drive.is_none() || drive_letter(d) != pe_drive)
        {
            candidates.push((d.clone(), "next to crashlogs.exe".into()));
        }
        let target_drive = det
            .target
            .is_offline()
            .then(|| det.target.drive_letter())
            .flatten();
        for letter in existing_drive_letters() {
            if letter < 'C' || Some(letter) == pe_drive || Some(letter) == target_drive {
                continue;
            }
            candidates.push((
                drive_root(letter),
                "first writable drive that is not the target".into(),
            ));
        }
        if det.target.is_offline() {
            candidates.push((
                det.target.root(),
                "target drive root (no other writable drive)".into(),
            ));
        }
    } else {
        if let Some(d) = &exe_dir {
            candidates.push((d.clone(), "next to crashlogs.exe".into()));
        }
        if let Some(desk) = desktop_dir() {
            candidates.push((desk, "Desktop (exe folder not writable)".into()));
        }
    }
    candidates.push((
        std::env::temp_dir(),
        "%TEMP% (no better location writable)".into(),
    ));

    for (dir, reason) in candidates {
        if dir.is_dir() && is_writable(&dir) {
            return Ok(OutputChoice {
                dir,
                reason,
                warnings,
            });
        }
    }
    anyhow::bail!("no writable output directory found; use --out DIR")
}

fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf())
}

/// The current user's Desktop (known folder, so OneDrive redirection is honoured).
fn desktop_dir() -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{FOLDERID_Desktop, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    // SAFETY: on success the returned PWSTR is a valid NUL-terminated string we must free.
    let from_shell = unsafe {
        match SHGetKnownFolderPath(&FOLDERID_Desktop, KF_FLAG_DEFAULT, None) {
            Ok(p) => {
                let s = p.to_string().ok();
                CoTaskMemFree(Some(p.0 as *const _));
                s.map(PathBuf::from)
            }
            Err(_) => None,
        }
    };
    from_shell.or_else(|| std::env::var_os("USERPROFILE").map(|u| PathBuf::from(u).join("Desktop")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_drive_forms() {
        for s in ["E", "e:", "E:\\", "E:/", " e: "] {
            assert_eq!(normalize_root(s), PathBuf::from("E:\\"), "{s}");
        }
        assert_eq!(normalize_root(r"D:\mnt\win"), PathBuf::from(r"D:\mnt\win"));
    }

    #[test]
    fn offline_paths() {
        let t = Target::Offline {
            root: PathBuf::from("E:\\"),
        };
        assert_eq!(t.windows_dir(), PathBuf::from(r"E:\Windows"));
        assert_eq!(t.system32(), PathBuf::from(r"E:\Windows\System32"));
        assert_eq!(t.drive_letter(), Some('E'));
        assert!(t.is_offline());
    }

    #[test]
    fn detect_cli_offline_dir() {
        let root =
            std::env::temp_dir().join(format!("crashlogs-target-test-{}", std::process::id()));
        let cfg = root.join(r"Windows\System32\config");
        fs::create_dir_all(&cfg).unwrap();
        let missing = detect(Some(root.to_str().unwrap()));
        assert!(missing.target.is_offline() && missing.error.is_some());
        fs::write(cfg.join("SYSTEM"), b"regf").unwrap();
        let d = detect(Some(root.to_str().unwrap()));
        assert_eq!(d.target, Target::Offline { root: root.clone() });
        assert!(d.error.is_none(), "{:?}", d.error);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_finds_running_windows() {
        let sys = drive_letter(&host_windows_dir()).unwrap();
        assert!(
            scan_for_installs(None)
                .iter()
                .any(|(r, _)| drive_letter(r) == Some(sys))
        );
        assert!(
            !scan_for_installs(Some(sys))
                .iter()
                .any(|(r, _)| drive_letter(r) == Some(sys))
        );
    }

    #[test]
    fn live_paths_exist() {
        let t = Target::Live;
        assert!(t.windows_dir().is_dir());
        assert!(t.root().is_dir());
        assert!(!t.is_offline());
    }
}
