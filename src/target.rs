//! Which Windows installation we collect from (live vs offline), and where the output goes.
//!
//! See PLAN.md "Offline mode": `--offline <DRIVE>` wins; otherwise WinPE/WinRE (MiniNT key or
//! `%SystemDrive%` = `X:`) means offline with an automatic drive scan; otherwise live.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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
        let r = root.clone();
        let error = if with_timeout(PROBE_TIMEOUT, move || hive_mtime(&r))
            .flatten()
            .is_some()
        {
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
    let (mut found, unresponsive) = scan_for_installs_detailed(skip);
    let unresponsive_note = if unresponsive.is_empty() {
        String::new()
    } else {
        let l: Vec<String> = unresponsive.iter().map(|c| format!("{c}:")).collect();
        format!(
            "; drive(s) {} did not answer within {}s and were skipped",
            l.join(", "),
            PROBE_TIMEOUT.as_secs()
        )
    };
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
            reason.push_str(&unresponsive_note);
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
                "{pe_reason}; no offline Windows found, collecting WinPE-side info only{unresponsive_note}"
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
#[cfg(test)]
fn scan_for_installs(skip: Option<char>) -> Vec<(PathBuf, SystemTime)> {
    scan_for_installs_detailed(skip).0
}

/// Like `scan_for_installs`, probing all drives in parallel worker threads; drives that
/// don't answer within [`PROBE_TIMEOUT`] (a dying disk) are returned separately.
fn scan_for_installs_detailed(skip: Option<char>) -> (Vec<(PathBuf, SystemTime)>, Vec<char>) {
    let letters: Vec<char> = existing_drive_letters()
        .into_iter()
        .filter(|&l| Some(l) != skip && l >= 'C')
        .collect();
    let (tx, rx) = mpsc::channel();
    let mut waiting: Vec<char> = Vec::new();
    for letter in letters {
        let tx = tx.clone();
        let spawned = thread::Builder::new()
            .name(format!("probe-{letter}"))
            .spawn(move || {
                let root = drive_root(letter);
                let _ = tx.send((letter, hive_mtime(&root).map(|m| (root, m))));
            });
        if spawned.is_ok() {
            waiting.push(letter);
        }
    }
    drop(tx);
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut out = Vec::new();
    while !waiting.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok((letter, found)) => {
                waiting.retain(|&l| l != letter);
                out.extend(found);
            }
            Err(_) => break,
        }
    }
    out.sort();
    (out, waiting)
}

/// How long a drive probe (hive lookup, writability, volume info) may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Run `f` on a worker thread; `None` if it doesn't finish within `timeout` (the thread is
/// then abandoned, e.g. stuck on a dying disk).
pub fn with_timeout<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    thread::Builder::new()
        .name("probe".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(timeout).ok()
}

/// `dir` exists and a file can be created in it, answered within [`PROBE_TIMEOUT`].
pub fn probe_writable(dir: &Path) -> bool {
    let d = dir.to_path_buf();
    with_timeout(PROBE_TIMEOUT, move || d.is_dir() && is_writable(&d)).unwrap_or(false)
}

/// File system name (`NTFS`, `FAT32`, `exFAT`, ...) of the volume holding `path`, via
/// GetVolumePathNameW + GetVolumeInformationW, within [`PROBE_TIMEOUT`].
pub fn volume_fs_name(path: &Path) -> Option<String> {
    let p = path.to_path_buf();
    with_timeout(PROBE_TIMEOUT, move || volume_fs_name_now(&p)).flatten()
}

fn volume_fs_name_now(path: &Path) -> Option<String> {
    use windows::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    use windows::core::{HSTRING, PCWSTR};
    let mut root = [0u16; 1024];
    // SAFETY: buffers are valid for their lengths; the HSTRING outlives the calls.
    unsafe {
        GetVolumePathNameW(&HSTRING::from(path), &mut root).ok()?;
        let mut fs_name = [0u16; 64];
        GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_name),
        )
        .ok()?;
        let n = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        Some(String::from_utf16_lossy(&fs_name[..n]))
    }
}

/// Part size limit for an output file system: FAT/FAT12/FAT16/FAT32 can't hold files of
/// 4 GiB or more, so parts stay below 3.9 GiB. exFAT, NTFS, ReFS, ...: no limit.
pub fn max_part_bytes_for_fs(fs: &str) -> Option<u64> {
    let f = fs.to_ascii_uppercase();
    (f == "FAT" || f == "FAT12" || f == "FAT16" || f == "FAT32" || f == "VFAT")
        .then_some(crate::archive::FAT_MAX_PART_BYTES)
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
        let o = out.to_path_buf();
        let _ = with_timeout(PROBE_TIMEOUT, move || fs::create_dir_all(o));
        if probe_writable(out) {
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

    for (dir, reason) in output_candidates(det) {
        if probe_writable(&dir) {
            return Ok(OutputChoice {
                dir,
                reason,
                warnings,
            });
        }
    }
    anyhow::bail!("no writable output directory found; use --out DIR")
}

/// Default output locations in order of preference, with the reason (not probed).
pub fn output_candidates(det: &Detection) -> Vec<(PathBuf, String)> {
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
    candidates
}

/// Where the staging dir may go, in order of preference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingCandidate {
    pub base: PathBuf,
    /// Dir name: `crashlogs-<ts>` (false) or `crashlogs-<ts>.staging` (true).
    pub dot_staging: bool,
    pub reason: String,
    /// Set when this is the offline target's own drive (last resort).
    pub warning: Option<String>,
}

/// Minimum free space for using the WinPE RAM disk (`X:\...\Temp`) as staging.
const MIN_PE_STAGING_FREE: u64 = 1 << 30;

/// Staging locations. Live: `%TEMP%`, then next to the output. Offline/WinPE (WinPE's
/// %TEMP% is a small RAM disk): next to the output unless that is on the offline target,
/// then any other writable drive (not the WinPE drive, not the target), then `%TEMP%` if
/// it has >= 1 GiB free, and only as a last resort the target drive (with a warning: the
/// disk under investigation may be failing). Writability is probed with a timeout.
pub fn staging_candidates(det: &Detection, out_dir: &Path) -> Vec<StagingCandidate> {
    let cand = |base: PathBuf, dot_staging, reason: &str| StagingCandidate {
        base,
        dot_staging,
        reason: reason.to_string(),
        warning: None,
    };
    if !(det.target.is_offline() || det.winpe) {
        return vec![
            cand(std::env::temp_dir(), false, "%TEMP%"),
            cand(
                out_dir.to_path_buf(),
                true,
                "next to the output (%TEMP% not writable)",
            ),
        ];
    }
    let pe_drive = if det.winpe {
        system_drive_letter()
    } else {
        None
    };
    let target_drive = det
        .target
        .is_offline()
        .then(|| det.target.drive_letter())
        .flatten();
    let mut v = Vec::new();
    if target_drive.is_none() || drive_letter(out_dir) != target_drive {
        v.push(cand(out_dir.to_path_buf(), true, "next to the output"));
    }
    for letter in existing_drive_letters() {
        if letter < 'C' || Some(letter) == pe_drive || Some(letter) == target_drive {
            continue;
        }
        let root = drive_root(letter);
        if drive_letter(out_dir) == Some(letter) || !probe_writable(&root) {
            continue;
        }
        v.push(cand(
            root,
            true,
            "a writable drive that is not the offline target",
        ));
    }
    let tmp = std::env::temp_dir();
    let t = tmp.clone();
    let tmp_free = with_timeout(PROBE_TIMEOUT, move || crate::ctx::free_space(&t))
        .flatten()
        .map_or(0, |(free, _)| free);
    if tmp_free >= MIN_PE_STAGING_FREE && drive_letter(&tmp) != target_drive {
        v.push(cand(tmp, false, "%TEMP% (no other writable drive)"));
    }
    if let Some(l) = target_drive {
        let base = if drive_letter(out_dir) == Some(l) {
            out_dir.to_path_buf()
        } else {
            det.target.root()
        };
        v.push(StagingCandidate {
            base,
            dot_staging: true,
            reason: "the offline target drive (no other writable drive)".into(),
            warning: Some(format!(
                "staging is on the offline target drive {l}: (no other writable drive found); \
                 if that disk is failing, writing to it can make things worse"
            )),
        });
    }
    v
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
    fn volume_and_parts() {
        let fs_name = volume_fs_name(&std::env::temp_dir()).expect("fs name");
        assert!(!fs_name.is_empty());
        assert_eq!(
            max_part_bytes_for_fs("FAT32"),
            Some(crate::archive::FAT_MAX_PART_BYTES)
        );
        const { assert!(crate::archive::FAT_MAX_PART_BYTES < 4 * (1 << 30)) };
        assert_eq!(max_part_bytes_for_fs("NTFS"), None);
        assert_eq!(max_part_bytes_for_fs("exFAT"), None);
        assert_eq!(with_timeout(Duration::from_millis(50), || 7), Some(7));
        assert_eq!(
            with_timeout(Duration::from_millis(50), || thread::sleep(
                Duration::from_secs(2)
            )),
            None
        );
    }

    #[test]
    fn staging_never_on_target_unless_last() {
        let det = |target: Target, winpe| Detection {
            target,
            reason: "t".into(),
            other_candidates: vec![],
            winpe,
            error: None,
        };
        let live = staging_candidates(&det(Target::Live, false), Path::new(r"D:\out"));
        assert_eq!(live[0].base, std::env::temp_dir());
        assert!(live.iter().all(|c| c.warning.is_none()));

        let sys = drive_letter(&host_windows_dir()).unwrap();
        let target = Target::Offline {
            root: drive_root(sys),
        };
        let out = drive_root(sys).join("out");
        let c = staging_candidates(&det(target, false), &out);
        let (last, rest) = c.split_last().unwrap();
        assert!(last.warning.is_some(), "{c:?}");
        assert_eq!(drive_letter(&last.base), Some(sys));
        assert!(
            rest.iter()
                .all(|c| drive_letter(&c.base) != Some(sys) && c.warning.is_none()),
            "{c:?}"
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
