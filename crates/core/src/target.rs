//! The Windows installation a run collected from (live vs offline), as recorded in the
//! manifest, plus the drive/path helpers it needs. Detection itself is the collector's
//! (`crashlogs::target`).

use std::path::{Component, Path, PathBuf, Prefix};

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

    /// `<windows_dir>\System32` (data on the target; run tools from `crashlogs::target::host_system32`).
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

/// Result of target detection (`crashlogs::target::detect`); recorded in the manifest and shown in the banner and SUMMARY.txt.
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

/// Windows dir of the *running* OS (X:\Windows in WinPE). Tools are run from here. Off
/// Windows: `%SystemRoot%` / `%windir%` if set, else `C:\Windows` (nothing uses it there).
pub fn host_windows_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
        let mut buf = [0u16; 512];
        // SAFETY: buffer is valid for its length.
        let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
        if n > 0 && n < buf.len() {
            return PathBuf::from(String::from_utf16_lossy(&buf[..n]));
        }
    }
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}
