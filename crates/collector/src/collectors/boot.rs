//! Boot evidence → `logs/srt/`, `logs/ntbtlog.txt`, `logs/Panther/`, `boot/` (see the
//! `model` consts `SRT_DIR`, `NTBTLOG_TXT`, `PANTHER_DIR`, `BCDEDIT_ENUM_ALL_TXT`,
//! `REAGENTC_INFO_TXT`, `BOOTSTAT_JSON`, `CHKDSK_SCAN_TXT`, plus [`SRT_SESSIONS_JSON`] and
//! [`REAGENT_XML`] defined here). Works live and offline: files come from `ctx.target`, tools
//! (`bcdedit`, `reagentc`, `fsutil`, `chkdsk`) from the running OS via `ctx.tool(..)`.
//!
//! Nothing here may modify the target: every tool is run in a query/read-only form.
//!
//! Three collectors:
//! - [`BootFiles`] (both modes): Startup Repair logs (+ parsed [`SrtTrail`]), ntbtlog,
//!   Panther setup logs, `bootstat.dat`/registry hive metadata, `ReAgent.xml`.
//! - [`BootConfig`] (both modes): `bcdedit /enum all /v`; offline also the target's own
//!   `Boot\BCD` via `bcdedit /store` on a temporary COPY of the hive (never the original);
//!   `reagentc /info` live only.
//! - [`DiskCheck`] (not with `--lite`; only when the target root is a drive root `X:\`):
//!   `fsutil dirty query X:`, `fsutil repair state X:` and a read-only `chkdsk X:` (no
//!   switches), all into [`CHKDSK_SCAN_TXT`] in `===== <command> =====` sections. `chkdsk /scan`
//!   is deliberately NOT used: it repairs online by default (see [`disk_check_commands`]).
//!
//! `boot/bootstat.json` ([`BOOTSTAT_JSON`]) is a JSON array of `FileInventoryEntry`, one per
//! path checked: `<windows>\bootstat.dat`, then for each hive in [`HIVES`]
//! `<system32>\config\<HIVE>`, `<HIVE>.LOG1`, `<HIVE>.LOG2`, then `config\RegBack\<HIVE>` for
//! the first five. `copied_to` is always `null`. `bytes`/`modified` are only meaningful when
//! `note` does not start with `not found` or `metadata unavailable:`. Corruption hints are in
//! `note`: `0 bytes: hive is empty, likely corrupt`, `only N bytes: unusually small ...`,
//! `0 bytes: bootstat.dat is empty (suspicious)`, `modified in the future ...`,
//! `modified before 2000 ...`; RegBack files of 0 bytes get a `0 bytes (normal: ...)` note.

use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, SystemTime};

use crate::ctx::{CopyLimits, Ctx, MB, Oversize, TreeLimits, decode_text, open_shared, rfc3339};
use crate::model::{
    BCDEDIT_ENUM_ALL_TXT, BOOTSTAT_JSON, CHKDSK_SCAN_TXT, FileInventoryEntry, NTBTLOG_TXT,
    PANTHER_DIR, REAGENTC_INFO_TXT, SRT_DIR,
};
use crate::runner::{Applicability, Collector, CollectorReport};

pub use crate::model::{BCDEDIT_TARGET_STORE_TXT, REAGENT_XML, SRT_SESSIONS_JSON};
pub use crashlogs_core::formats::srt::*;

/// Total cap for `logs/srt/`.
const SRT_TOTAL_CAP: u64 = 50 * MB;
/// Per-file cap for Panther logs (keep the tail).
const PANTHER_FILE_CAP: u64 = 20 * MB;
/// Cap for ntbtlog.txt (it grows by one boot's worth of lines every boot; keep the tail).
const NTBTLOG_CAP: u64 = 20 * MB;
const BCDEDIT_TIMEOUT: Duration = Duration::from_secs(60);
const REAGENTC_TIMEOUT: Duration = Duration::from_secs(90);
const CHKDSK_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const FSUTIL_TIMEOUT: Duration = Duration::from_secs(30);

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(BootFiles),
        Box::new(BootConfig),
        Box::new(DiskCheck),
    ]
}

// =============================================================================================
// Small helpers
// =============================================================================================

enum Probe {
    Present(Metadata),
    Missing,
    Error(io::Error),
}

fn probe(p: &Path) -> Probe {
    match fs::metadata(p) {
        Ok(m) => Probe::Present(m),
        Err(e) if is_not_found(&e) => Probe::Missing,
        Err(e) => Probe::Error(e),
    }
}

fn is_not_found(e: &io::Error) -> bool {
    // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_INVALID_DRIVE, ERROR_NOT_READY,
    // ERROR_BAD_NETPATH, ERROR_INVALID_NAME.
    e.kind() == io::ErrorKind::NotFound
        || matches!(e.raw_os_error(), Some(2 | 3 | 15 | 21 | 53 | 123))
}

fn deny_hint(ctx: &Ctx) -> &'static str {
    if ctx.elevated {
        ""
    } else {
        " (not running as admin)"
    }
}

/// First non-empty line of a command's stdout/stderr (for warnings).
fn first_line(stdout: &str, stderr: &str) -> String {
    let lines: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(2)
        .collect();
    lines.join(" ")
}

fn file_name_lower(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Copy a single optional file; missing → note, other problems → warning.
fn copy_optional(
    ctx: &Ctx,
    r: &mut CollectorReport,
    src: &Path,
    rel: &str,
    limits: CopyLimits,
    what: &str,
) -> bool {
    match probe(src) {
        Probe::Missing => {
            r.note(format!("{what}: {} not found", src.display()));
            false
        }
        Probe::Error(e) => {
            r.warn(format!(
                "{what}: cannot access {}: {e}{}",
                src.display(),
                deny_hint(ctx)
            ));
            false
        }
        Probe::Present(m) if !m.is_file() => {
            r.note(format!("{what}: {} is not a file", src.display()));
            false
        }
        Probe::Present(_) => match ctx.copy_capped(src, rel, limits) {
            Ok(c) => {
                if c.truncated {
                    r.note(format!(
                        "{what}: kept the last {} of {} bytes",
                        c.copied_bytes, c.source_bytes
                    ));
                }
                true
            }
            Err(e) => {
                r.warn(format!(
                    "{what}: copying {} failed: {e:#}{}",
                    src.display(),
                    deny_hint(ctx)
                ));
                false
            }
        },
    }
}

// =============================================================================================
// Collector 1: files (Srt, ntbtlog, Panther, bootstat/hive metadata, ReAgent.xml)
// =============================================================================================

struct BootFiles;

impl Collector for BootFiles {
    fn name(&self) -> &'static str {
        "Boot and Startup Repair"
    }
    /// Rough typical run time; the runner starts the longest first.
    fn expected(&self) -> Duration {
        Duration::from_secs(2)
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let win = ctx.target.windows_dir();
        let sys32 = ctx.target.system32();
        ctx.log(format!(
            "target windows dir {}, root {}",
            win.display(),
            ctx.target.root().display()
        ));

        collect_srt(ctx, &mut r, &sys32.join(r"LogFiles\Srt"));
        if !ctx.is_cancelled() {
            copy_optional(
                ctx,
                &mut r,
                &win.join("ntbtlog.txt"),
                NTBTLOG_TXT,
                CopyLimits::tail(NTBTLOG_CAP),
                "ntbtlog.txt (boot logging)",
            );
        }
        if !ctx.is_cancelled() {
            collect_panther(ctx, &mut r, &win.join("Panther"), PANTHER_DIR, "Panther");
            let bt = ctx.target.root().join(r"$WINDOWS.~BT\Sources\Panther");
            if bt.is_dir() {
                collect_panther(
                    ctx,
                    &mut r,
                    &bt,
                    &format!("{PANTHER_DIR}/$WINDOWS.~BT"),
                    "$WINDOWS.~BT Panther (upgrade)",
                );
            } else {
                ctx.log(format!(
                    "{} not present (no pending/failed upgrade)",
                    bt.display()
                ));
            }
        }
        if !ctx.is_cancelled() {
            copy_optional(
                ctx,
                &mut r,
                &sys32.join(r"Recovery\ReAgent.xml"),
                REAGENT_XML,
                CopyLimits::head(4 * MB),
                "ReAgent.xml (WinRE config)",
            );
        }
        if !ctx.is_cancelled() {
            let entries = bootstat_inventory(ctx, &mut r, &win);
            ctx.write_json(BOOTSTAT_JSON, &entries)?;
        }
        Ok(r)
    }
}

/// Copy `<system32>\LogFiles\Srt\*` (SrtTrail first, then newest first, 50 MB total) and
/// parse SrtTrail into [`SRT_SESSIONS_JSON`].
fn collect_srt(ctx: &Ctx, r: &mut CollectorReport, dir: &Path) {
    match probe(dir) {
        Probe::Missing => {
            r.note(format!(
                "Startup Repair logs: {} not found (Startup Repair has not run on this install)",
                dir.display()
            ));
            return;
        }
        Probe::Error(e) => {
            r.warn(format!(
                "Startup Repair logs: cannot access {}: {e}{}",
                dir.display(),
                deny_hint(ctx)
            ));
            return;
        }
        Probe::Present(m) if !m.is_dir() => {
            r.note(format!(
                "Startup Repair logs: {} is not a directory",
                dir.display()
            ));
            return;
        }
        Probe::Present(_) => {}
    }

    // (abs, rel with '/', len, mtime)
    let mut files: Vec<(PathBuf, String, u64, SystemTime)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for entry in walkdir::WalkDir::new(dir).max_depth(8) {
        if ctx.is_cancelled() {
            break;
        }
        match entry {
            Ok(e) if e.file_type().is_file() => {
                let (len, mtime) = match e.metadata() {
                    Ok(m) => (m.len(), m.modified().unwrap_or(SystemTime::UNIX_EPOCH)),
                    Err(err) => {
                        errors.push(format!("{}: {err}", e.path().display()));
                        continue;
                    }
                };
                let rel = e.path().strip_prefix(dir).unwrap_or(e.path());
                files.push((
                    e.path().to_path_buf(),
                    rel.to_string_lossy().replace('\\', "/"),
                    len,
                    mtime,
                ));
            }
            Ok(_) => {}
            Err(err) => {
                let p = err.path().unwrap_or(dir).display().to_string();
                errors.push(format!("{p}: {err}"));
            }
        }
    }
    let is_trail = |rel: &str| rel.to_ascii_lowercase().starts_with("srttrail");
    files.sort_by(|a, b| {
        is_trail(&b.1)
            .cmp(&is_trail(&a.1))
            .then_with(|| b.3.cmp(&a.3))
    });

    let mut remaining = SRT_TOTAL_CAP;
    let mut copied = 0usize;
    let mut skipped = 0usize;
    let mut trail: Option<PathBuf> = None;
    for (abs, rel, len, _) in &files {
        if remaining == 0 {
            skipped += 1;
            ctx.log(format!(
                "srt: skipped {} (50 MB total reached)",
                abs.display()
            ));
            continue;
        }
        match ctx.copy_capped(
            abs,
            &format!("{SRT_DIR}/{rel}"),
            CopyLimits::tail(remaining),
        ) {
            Ok(c) => {
                copied += 1;
                remaining = remaining.saturating_sub(c.copied_bytes);
                if c.truncated {
                    r.note(format!(
                        "Startup Repair logs: {rel} truncated to the last {} of {len} bytes (50 MB total cap)",
                        c.copied_bytes
                    ));
                }
                let lower = rel.to_ascii_lowercase();
                if lower == "srttrail.txt" || (trail.is_none() && is_trail(&lower)) {
                    trail = Some(c.dst.clone());
                }
            }
            Err(e) => errors.push(format!("{}: {e:#}", abs.display())),
        }
    }
    r.note(format!(
        "Startup Repair logs: copied {copied} file(s) from {}{}",
        dir.display(),
        if skipped > 0 {
            format!(", skipped {skipped} over the 50 MB total cap")
        } else {
            String::new()
        }
    ));
    if !errors.is_empty() {
        r.warn(format!(
            "Startup Repair logs: {} file(s)/folder(s) unreadable{}; first: {}",
            errors.len(),
            deny_hint(ctx),
            errors[0]
        ));
    }

    let Some(trail) = trail else {
        if files.iter().all(|f| !is_trail(&f.1)) {
            r.note("Startup Repair logs: no SrtTrail.txt in the folder");
        }
        return;
    };
    match fs::read(&trail) {
        Ok(bytes) => {
            let parsed = parse_srt_trail(&decode_text(&bytes));
            if parsed.sessions.is_empty() {
                r.note(
                    "SrtTrail: no 'Session details' found (empty, non-English or unknown format); raw file kept",
                );
            } else {
                r.note(srt_summary(&parsed));
            }
            if let Err(e) = ctx.write_json(SRT_SESSIONS_JSON, &parsed) {
                r.warn(format!("writing {SRT_SESSIONS_JSON} failed: {e:#}"));
            }
        }
        Err(e) => r.warn(format!(
            "SrtTrail: reading the staged copy {} failed: {e}",
            trail.display()
        )),
    }
}

/// `*.log` directly in `dir`, plus `setupact.log`/`setuperr.log` in its subdirectories,
/// each capped at 20 MB (tail).
fn collect_panther(ctx: &Ctx, r: &mut CollectorReport, dir: &Path, rel: &str, what: &str) {
    match probe(dir) {
        Probe::Missing => {
            r.note(format!("{what}: {} not found", dir.display()));
            return;
        }
        Probe::Error(e) => {
            r.warn(format!(
                "{what}: cannot access {}: {e}{}",
                dir.display(),
                deny_hint(ctx)
            ));
            return;
        }
        Probe::Present(_) => {}
    }
    let base = dir.to_path_buf();
    let limits = TreeLimits::new()
        .max_depth(6)
        .max_file_bytes(PANTHER_FILE_CAP, Oversize::KeepTail)
        .filter(move |p| panther_wanted(&base, p));
    match ctx.copy_tree_capped(dir, rel, &limits) {
        Ok(t) => {
            let truncated = t.copied.iter().filter(|c| c.truncated).count();
            r.note(format!(
                "{what}: copied {} log(s), {} bytes{}",
                t.copied.len(),
                t.bytes,
                if truncated > 0 {
                    format!(", {truncated} truncated to the last 20 MB")
                } else {
                    String::new()
                }
            ));
            if !t.failed.is_empty() {
                r.warn(format!(
                    "{what}: {} file(s)/folder(s) unreadable{}; first: {}: {}",
                    t.failed.len(),
                    deny_hint(ctx),
                    t.failed[0].0.display(),
                    t.failed[0].1
                ));
            }
        }
        Err(e) => r.warn(format!("{what}: copy failed: {e:#}")),
    }
}

fn panther_wanted(base: &Path, p: &Path) -> bool {
    let Ok(rel) = p.strip_prefix(base) else {
        return false;
    };
    let name = file_name_lower(p);
    if rel.components().count() <= 1 {
        name.ends_with(".log")
    } else {
        name == "setupact.log" || name == "setuperr.log"
    }
}

/// Primary hives checked for size 0 / bad mtimes (`DEFAULT`..`SYSTEM`) plus boot-loaded
/// extras. Each gets `.LOG1`/`.LOG2` and a `RegBack\` copy.
pub const HIVES: &[&str] = &[
    "SYSTEM",
    "SOFTWARE",
    "SAM",
    "SECURITY",
    "DEFAULT",
    "DRIVERS",
    "ELAM",
    "COMPONENTS",
];

/// Metadata for `bootstat.dat` and the registry hives (with logs and RegBack copies).
fn bootstat_inventory(ctx: &Ctx, r: &mut CollectorReport, win: &Path) -> Vec<FileInventoryEntry> {
    let config = win.join(r"System32\config");
    let mut paths: Vec<(PathBuf, Kind)> = vec![(win.join("bootstat.dat"), Kind::Bootstat)];
    for h in HIVES {
        paths.push((config.join(h), Kind::Hive(h)));
        paths.push((config.join(format!("{h}.LOG1")), Kind::HiveLog));
        paths.push((config.join(format!("{h}.LOG2")), Kind::HiveLog));
    }
    for h in &HIVES[..5] {
        paths.push((config.join("RegBack").join(h), Kind::RegBack));
    }

    let now = SystemTime::now();
    let mut denied = 0usize;
    let mut first_denied = String::new();
    let mut hints = Vec::new();
    let entries: Vec<FileInventoryEntry> = paths
        .into_iter()
        .map(|(p, kind)| {
            let mut e = FileInventoryEntry {
                source: p.display().to_string(),
                ..FileInventoryEntry::default()
            };
            match probe(&p) {
                Probe::Missing => e.note = "not found".into(),
                Probe::Error(err) => {
                    if denied == 0 {
                        first_denied = format!("{}: {err}", p.display());
                    }
                    denied += 1;
                    e.note = format!("metadata unavailable: {err}");
                }
                Probe::Present(m) => {
                    e.bytes = m.len();
                    let mtime = m.modified().ok();
                    e.modified = mtime.map(rfc3339).unwrap_or_default();
                    let mut notes = Vec::new();
                    if let Some(n) = size_hint(kind, m.len()) {
                        notes.push(n);
                    }
                    if let Some(t) = mtime
                        && let Some(n) = mtime_hint(kind, t, now)
                    {
                        notes.push(n);
                    }
                    if !notes.is_empty() && !matches!(kind, Kind::HiveLog | Kind::RegBack) {
                        hints.push(format!("{}: {}", p.display(), notes.join("; ")));
                    }
                    e.note = notes.join("; ");
                }
            }
            e
        })
        .collect();

    if denied > 0 {
        r.warn(format!(
            "bootstat/hive metadata: {denied} file(s) not accessible{}; first: {first_denied}",
            deny_hint(ctx)
        ));
    }
    for h in hints {
        r.note(format!("possible boot/registry corruption hint: {h}"));
    }
    entries
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Bootstat,
    Hive(&'static str),
    HiveLog,
    RegBack,
}

fn size_hint(kind: Kind, len: u64) -> Option<String> {
    match kind {
        Kind::Bootstat if len == 0 => Some("0 bytes: bootstat.dat is empty (suspicious)".into()),
        Kind::Hive(_) if len == 0 => Some("0 bytes: hive is empty, likely corrupt".into()),
        Kind::Hive("SYSTEM") if len < MB => {
            Some(format!("only {len} bytes: unusually small SYSTEM hive"))
        }
        Kind::Hive("SOFTWARE") if len < 4 * MB => {
            Some(format!("only {len} bytes: unusually small SOFTWARE hive"))
        }
        Kind::RegBack if len == 0 => {
            Some("0 bytes (normal: Windows 10 1803+ no longer fills RegBack)".into())
        }
        _ => None,
    }
}

fn mtime_hint(kind: Kind, t: SystemTime, now: SystemTime) -> Option<String> {
    // 2000-01-01T00:00:00Z
    let y2k = SystemTime::UNIX_EPOCH + Duration::from_secs(946_684_800);
    if t > now + Duration::from_secs(86_400) {
        Some("modified in the future (clock problem or corrupt metadata)".into())
    } else if t < y2k && !matches!(kind, Kind::HiveLog | Kind::RegBack) {
        Some("modified before 2000 (clock reset or corrupt metadata)".into())
    } else {
        None
    }
}

// =============================================================================================
// Collector 2: bcdedit + reagentc
// =============================================================================================

struct BootConfig;

impl Collector for BootConfig {
    fn name(&self) -> &'static str {
        "Boot config (bcdedit, reagentc)"
    }
    /// Rough typical run time; the runner starts the longest first.
    fn expected(&self) -> Duration {
        Duration::from_secs(3)
    }

    fn budget(&self) -> Duration {
        BCDEDIT_TIMEOUT * 2 + REAGENTC_TIMEOUT + Duration::from_secs(30)
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();

        // System store: in WinRE this is the firmware's boot store (the real ESP BCD).
        run_bcdedit(
            ctx,
            &mut r,
            BCDEDIT_ENUM_ALL_TXT,
            &["/enum", "all", "/v"],
            "bcdedit /enum all /v",
        );

        if ctx.target.is_offline() {
            // Legacy BIOS installs keep the BCD on the Windows volume itself.
            let boot_dir = ctx.target.root().join("Boot");
            if boot_dir.join("BCD").is_file() {
                target_bcd_store(ctx, &mut r, &boot_dir);
            }
            r.note(
                "reagentc /info skipped offline (it describes the running OS); see boot/ReAgent.xml for the offline install's WinRE config",
            );
        } else if ctx.is_cancelled() {
            r.note("reagentc /info skipped: run is shutting down");
        } else {
            let tool = ctx.tool("reagentc");
            if !tool.is_file() {
                r.note(format!(
                    "reagentc /info skipped: reagentc.exe not found in {}",
                    ctx.host_system32.display()
                ));
            } else {
                match ctx.run_cmd_to_file(
                    REAGENTC_INFO_TXT,
                    "reagentc",
                    &["/info"],
                    REAGENTC_TIMEOUT,
                ) {
                    Ok(out) if out.success() => {}
                    Ok(out) => r.warn(format!(
                        "reagentc /info failed ({}){}: {}",
                        exit_text(&out),
                        deny_hint(ctx),
                        first_line(&out.stdout, &out.stderr)
                    )),
                    Err(e) => r.warn(format!("reagentc /info: {e:#}")),
                }
            }
        }
        Ok(r)
    }
}

fn exit_text(out: &crate::ctx::CmdOutput) -> String {
    if out.timed_out {
        "timed out".into()
    } else {
        match out.status {
            Some(c) => format!("exit {c}"),
            None => "no exit code".into(),
        }
    }
}

fn run_bcdedit(ctx: &Ctx, r: &mut CollectorReport, rel: &str, args: &[&str], what: &str) {
    if ctx.is_cancelled() {
        r.note(format!("{what} skipped: run is shutting down"));
        return;
    }
    match ctx.run_cmd_to_file(rel, "bcdedit", args, BCDEDIT_TIMEOUT) {
        Ok(out) if out.success() => {}
        Ok(out) => r.warn(format!(
            "{what} failed ({}){}: {}",
            exit_text(&out),
            deny_hint(ctx),
            first_line(&out.stdout, &out.stderr)
        )),
        Err(e) => r.warn(format!("{what}: {e:#}")),
    }
}

/// `bcdedit` arguments to dump the store at `store` (always a scratch COPY, see
/// [`target_bcd_store`]).
fn bcdedit_store_args(store: &Path) -> Vec<OsString> {
    vec![
        "/store".into(),
        store.as_os_str().to_owned(),
        "/enum".into(),
        "all".into(),
        "/v".into(),
    ]
}

/// The BCD hive and its transaction logs in `boot_dir`: `BCD` first, then `BCD.LOG*`
/// (`BCD.LOG`, `BCD.LOG1`, `BCD.LOG2`), in name order. Empty if there is no `BCD` file.
fn bcd_store_files(boot_dir: &Path) -> Vec<PathBuf> {
    let bcd = boot_dir.join("BCD");
    if !bcd.is_file() {
        return Vec::new();
    }
    let mut logs: Vec<PathBuf> = fs::read_dir(boot_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("BCD.LOG")
        })
        .map(|e| e.path())
        .collect();
    logs.sort();
    let mut out = vec![bcd];
    out.extend(logs);
    out
}

/// A scratch directory deleted (recursively) on drop.
struct ScratchDir(PathBuf);

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Create an empty scratch directory for the BCD copy. It must NOT be under `ctx.staging`
/// (the hive copy must never be archived) and should not be on the target: `%TEMP%` first
/// (the RAM disk in WinRE), else a sibling of the staging directory.
/// The shared per-run scratch root (which main deletes at exit) is tried first.
fn bcd_scratch_dir(ctx: &Ctx) -> io::Result<ScratchDir> {
    let unique = format!(
        "crashlogs-bcd-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let mut candidates = vec![
        ctx.scratch_root().join(&unique),
        std::env::temp_dir().join(&unique),
    ];
    if let Some(parent) = ctx.staging.parent() {
        candidates.push(parent.join(&unique));
    }
    let mut last_err = io::Error::other("no scratch location");
    for dir in candidates {
        if dir.starts_with(&ctx.staging) {
            continue;
        }
        match fs::create_dir_all(&dir) {
            Ok(()) => return Ok(ScratchDir(dir)),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Copy `files` (the hive first) into `dest`, reading with shared access so nothing on the
/// source is locked or modified. Returns the path of the copied hive.
fn copy_bcd_store(files: &[PathBuf], dest: &Path) -> io::Result<PathBuf> {
    let mut hive = None;
    for src in files {
        let name = src
            .file_name()
            .ok_or_else(|| io::Error::other(format!("{} has no file name", src.display())))?;
        let dst = dest.join(name);
        let mut from = open_shared(src)?;
        let mut to = fs::File::create(&dst)?;
        io::copy(&mut from, &mut to)?;
        hive.get_or_insert(dst);
    }
    hive.ok_or_else(|| io::Error::other("no BCD file to copy"))
}

/// `bcdedit /store` on a COPY of `<root>\Boot\BCD` (+ `BCD.LOG*`). Loading a hive with
/// `/store` opens it read-write (log replay/flush can write to it), so the target's own
/// store is never handed to bcdedit. The copy lives outside staging and is deleted after.
fn target_bcd_store(ctx: &Ctx, r: &mut CollectorReport, boot_dir: &Path) {
    const WHAT: &str = "bcdedit /store <copy of target Boot\\BCD>";
    if ctx.is_cancelled() {
        r.note(format!("{WHAT} skipped: run is shutting down"));
        return;
    }
    let files = bcd_store_files(boot_dir);
    if files.is_empty() {
        return;
    }
    let scratch = match bcd_scratch_dir(ctx) {
        Ok(s) => s,
        Err(e) => {
            r.warn(format!("{WHAT}: no scratch directory for the copy: {e}"));
            return;
        }
    };
    let copy = match copy_bcd_store(&files, &scratch.0) {
        Ok(p) => p,
        Err(e) => {
            r.warn(format!(
                "{WHAT}: copying {} failed: {e}{}",
                boot_dir.join("BCD").display(),
                deny_hint(ctx)
            ));
            return;
        }
    };
    ctx.log(format!(
        "copied {} file(s) of {} to {}",
        files.len(),
        boot_dir.display(),
        scratch.0.display()
    ));
    match ctx.run_cmd(
        BCDEDIT_TARGET_STORE_TXT,
        "bcdedit",
        &bcdedit_store_args(&copy),
        BCDEDIT_TIMEOUT,
    ) {
        Ok(out) => {
            let header = format!(
                "[crashlogs] bcdedit /store <copy> /enum all /v, where <copy> is a temporary copy of {} ({} file(s): {})\n\n",
                boot_dir.join("BCD").display(),
                files.len(),
                files
                    .iter()
                    .filter_map(|f| f.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let text = format!("{header}{}", out.to_file_text(BCDEDIT_TIMEOUT));
            if let Err(e) = ctx.write_text(BCDEDIT_TARGET_STORE_TXT, &text) {
                r.warn(format!("{WHAT}: writing output failed: {e:#}"));
            }
            if !out.success() {
                r.warn(format!(
                    "{WHAT} failed ({}){}: {}",
                    exit_text(&out),
                    deny_hint(ctx),
                    first_line(&out.stdout, &out.stderr)
                ));
            }
        }
        Err(e) => r.warn(format!("{WHAT}: {e:#}")),
    }
    drop(scratch);
}

// =============================================================================================
// Collector 3: read-only disk check (not with --lite): fsutil queries + plain chkdsk
// =============================================================================================

struct DiskCheck;

/// Drive letter of `p` only if `p` IS a drive root (`X:\`, `\\?\X:\`), not a folder on it.
/// `--offline D:\some\dir` must not trigger a check of all of `D:`.
fn drive_root_letter(p: &Path) -> Option<char> {
    let mut comps = p.components();
    let letter = match comps.next()? {
        Component::Prefix(pre) => match pre.kind() {
            Prefix::Disk(l) | Prefix::VerbatimDisk(l) if l.is_ascii_alphabetic() => {
                (l as char).to_ascii_uppercase()
            }
            _ => return None,
        },
        _ => return None,
    };
    if comps.next() != Some(Component::RootDir) {
        return None;
    }
    comps.all(|c| c == Component::CurDir).then_some(letter)
}

/// One command of [`DiskCheck`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskCommand {
    program: &'static str,
    args: Vec<String>,
    timeout: Duration,
}

impl DiskCommand {
    fn display(&self) -> String {
        format!("{} {}", self.program, self.args.join(" "))
    }
}

/// The read-only disk checks for drive `letter`, in run order (fast queries first).
///
/// Why these and not `chkdsk /scan` (Microsoft Learn, "chkdsk" and "fsutil dirty"/"fsutil
/// repair" command references, windows-server/administration/windows-commands):
/// - `chkdsk` docs: "If used without parameters, chkdsk displays only the status of the volume
///   and doesn't fix any errors. If used with the /f, /r, /x, or /b parameters, it fixes
///   errors on the volume." and "Chkdsk corrects logical disk errors only if you specify the
///   /f parameter"; the Shadow Copies remark calls it "Read-only mode (without parameters)".
///   That holds for any volume, in use (live C:) or not (offline target in WinRE). On an
///   in-use volume it "might report spurious errors because it can't lock the drive".
/// - `/scan` is NOT read-only: `/forceofflinefix` ("must be used with /scan") is documented
///   as "Bypass all online repair; all defects found are queued for offline repair (for
///   example, chkdsk /spotfix)", i.e. plain `/scan` repairs online by default and queues what
///   it cannot fix for an offline repair (spot fix, run by autochk at the next boot).
/// - `fsutil dirty query` only reads the dirty bit (`set` would write it); `fsutil repair
///   state` "Queries the corruption state of the system or for a given volume" (`set`,
///   `initiate`, `wait` are the changing/waiting subcommands, never used here).
///
/// Never add `/f /r /x /b /scan /spotfix /sdcleanup /offlinescanandfix /forceofflinefix
/// /markclean /perf /l` here; the tests enforce that.
fn disk_check_commands(letter: char) -> Vec<DiskCommand> {
    let drive = format!("{}:", letter.to_ascii_uppercase());
    let cmd = |program, args: &[&str], timeout| DiskCommand {
        program,
        args: args.iter().map(|a| a.to_string()).collect(),
        timeout,
    };
    vec![
        cmd("fsutil", &["dirty", "query", &drive], FSUTIL_TIMEOUT),
        cmd("fsutil", &["repair", "state", &drive], FSUTIL_TIMEOUT),
        cmd("chkdsk", &[&drive], CHKDSK_TIMEOUT),
    ]
}

impl Collector for DiskCheck {
    fn name(&self) -> &'static str {
        "Disk check (read-only chkdsk, fsutil)"
    }
    /// Rough typical run time; the runner starts the longest first.
    fn expected(&self) -> Duration {
        Duration::from_secs(600)
    }

    fn applies(&self, ctx: &Ctx) -> Applicability {
        disk_check_applies(ctx.flags.deep, &ctx.target.root())
    }

    fn budget(&self) -> Duration {
        disk_check_commands('C')
            .iter()
            .map(|c| c.timeout)
            .sum::<Duration>()
            + Duration::from_secs(60)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let root = ctx.target.root();
        let Some(letter) = drive_root_letter(&root) else {
            r.note(format!(
                "target {} is not a drive root; disk check skipped",
                root.display()
            ));
            return Ok(r);
        };
        let mut text = String::new();
        for c in disk_check_commands(letter) {
            let title = c.display();
            text.push_str(&format!("===== {title} =====\n"));
            if ctx.is_cancelled() {
                text.push_str("[crashlogs] skipped: run is shutting down\n\n");
                r.note(format!("{title} skipped: run is shutting down"));
                continue;
            }
            match ctx.run_cmd(&title, c.program, &c.args, c.timeout) {
                Ok(mut out) => {
                    if c.program == "chkdsk" {
                        out.stdout = collapse_progress(&out.stdout);
                    }
                    text.push_str(out.to_file_text(c.timeout).trim_end());
                    text.push_str("\n\n");
                    report_disk_command(ctx, &mut r, &c, &out);
                }
                Err(e) => {
                    text.push_str(&format!("[crashlogs] could not run: {e:#}\n\n"));
                    r.warn(format!("{title}: {e:#}"));
                }
            }
            // Rewrite after every command so a later timeout keeps the earlier sections.
            ctx.write_text(CHKDSK_SCAN_TXT, &text)?;
        }
        Ok(r)
    }
}

fn disk_check_applies(deep: bool, root: &Path) -> Applicability {
    if !deep {
        Applicability::Skip("skipped with --lite".into())
    } else if drive_root_letter(root).is_none() {
        Applicability::Skip(format!(
            "target {} is not a drive root (X:\\)",
            root.display()
        ))
    } else {
        Applicability::Yes
    }
}

fn report_disk_command(
    ctx: &Ctx,
    r: &mut CollectorReport,
    c: &DiskCommand,
    out: &crate::ctx::CmdOutput,
) {
    let title = c.display();
    if c.program == "chkdsk" {
        // chkdsk: 0 = clean, 2 = cleanup needed (not done, no /f), 3 = could not run or
        // errors found (not fixed, no /f). 1 (= fixed) cannot happen without /f.
        let verdict = chkdsk_verdict(&out.stdout, &out.stderr);
        match out.status {
            _ if out.timed_out => r.warn(format!(
                "{title} (read-only check): {}: {verdict}",
                exit_text(out)
            )),
            Some(0) => r.note(format!("{title} (read-only check): {verdict}")),
            Some(2) | Some(3) if is_chkdsk_result(&verdict) => r.note(format!(
                "{title} (read-only check, exit {}): {verdict}",
                out.status.unwrap_or_default()
            )),
            _ => r.warn(format!(
                "{title} (read-only check): {}{}: {verdict}",
                exit_text(out),
                deny_hint(ctx),
            )),
        }
    } else if out.success() {
        r.note(format!("{title}: {}", first_line(&out.stdout, &out.stderr)));
    } else {
        r.warn(format!(
            "{title} failed ({}){}: {}",
            exit_text(out),
            deny_hint(ctx),
            first_line(&out.stdout, &out.stderr)
        ));
    }
}

/// The verdict line is a real scan result (not an "Access Denied" style failure).
fn is_chkdsk_result(verdict: &str) -> bool {
    verdict.to_ascii_lowercase().contains("found")
}

/// chkdsk redraws progress with `\r`; keep only the final text of each line.
fn collapse_progress(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for line in s.split('\n') {
        let last = line
            .split('\r')
            .map(|seg| seg.trim_end())
            .rfind(|seg| !seg.is_empty())
            .unwrap_or("");
        out.push_str(last);
        out.push('\n');
    }
    out
}

/// The line with chkdsk's verdict ("... found no problems" / "... found problems"), else the
/// first lines of output (error messages such as "Access Denied ...").
fn chkdsk_verdict(stdout: &str, stderr: &str) -> String {
    stdout
        .lines()
        .map(str::trim)
        .rfind(|l| l.to_ascii_lowercase().contains("found"))
        .map(str::to_string)
        .unwrap_or_else(|| first_line(stdout, stderr))
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::{Flags, Settings, Since};
    use crate::target::{Detection, Target};

    use crashlogs_core::formats::srt::samples::{multi, utf16le_bom};

    /// chkdsk output helpers on random bytes and SrtTrail-ish text never panic.
    #[test]
    fn chkdsk_helpers_never_panic() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..2000 {
            let mut bytes = Vec::new();
            for _ in 0..(x % 200) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                bytes.push(x as u8);
            }
            let s = String::from_utf8_lossy(&bytes);
            let _ = chkdsk_verdict(&s, "");
            let _ = collapse_progress(&s);
        }
        let _ = collapse_progress(&multi());
    }

    #[test]
    fn helpers() {
        assert_eq!(
            collapse_progress("a\r\nStage 1\r 10%\r 100%\nend"),
            "a\n 100%\nend\n"
        );
        assert_eq!(
            chkdsk_verdict(
                "Stage 1...\nWindows has scanned the file system and found no problems.\nNo further action is required.\n",
                ""
            ),
            "Windows has scanned the file system and found no problems."
        );
        assert_eq!(
            chkdsk_verdict(
                "Access Denied as you do not have sufficient privileges or\nthe disk may be locked by another process.\n",
                ""
            ),
            "Access Denied as you do not have sufficient privileges or the disk may be locked by another process."
        );
        let base = Path::new(r"X:\W\Panther");
        assert!(panther_wanted(
            base,
            Path::new(r"X:\W\Panther\setupact.log")
        ));
        assert!(panther_wanted(
            base,
            Path::new(r"X:\W\Panther\cbs_unattend.log")
        ));
        assert!(!panther_wanted(base, Path::new(r"X:\W\Panther\x.xml")));
        assert!(panther_wanted(
            base,
            Path::new(r"X:\W\Panther\UnattendGC\SetupAct.log")
        ));
        assert!(!panther_wanted(
            base,
            Path::new(r"X:\W\Panther\UnattendGC\diag.log")
        ));
    }

    fn offline_ctx(root: &Path, staging: &Path) -> Ctx {
        let target = Target::Offline {
            root: root.to_path_buf(),
        };
        Ctx::new(Settings {
            target: target.clone(),
            detection: Detection {
                target,
                reason: "test".into(),
                other_candidates: vec![],
                winpe: false,
                error: None,
            },
            days: 30,
            since: Since::new(30),
            flags: Flags::default(),
            staging: staging.to_path_buf(),
            elevated: false,
            winpe: false,
            hostname: "TEST".into(),
            host_windows_dir: crate::target::host_windows_dir(),
            host_system32: crate::target::host_system32(),
        })
        .expect("ctx")
        .scoped("boot-test")
    }

    fn put(p: &Path, bytes: &[u8]) {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    #[test]
    fn fake_offline_root() {
        let base = std::env::temp_dir().join(format!(
            "crashlogs-boot-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let root = base.join("root");
        let staging = base.join("staging");
        let win = root.join("Windows");
        let srt = win.join(r"System32\LogFiles\Srt");
        put(
            &srt.join("SrtTrail.txt"),
            &utf16le_bom(&multi().replace('\n', "\r\n")),
        );
        put(&srt.join("other.log"), b"other srt file");
        put(
            &win.join("ntbtlog.txt"),
            &utf16le_bom("Loaded driver \\SystemRoot\\x.sys\r\n"),
        );
        put(&win.join(r"Panther\setupact.log"), b"top setupact");
        put(&win.join(r"Panther\cbs.log"), b"cbs");
        put(&win.join(r"Panther\Appraiser.xml"), b"<xml/>");
        put(
            &win.join(r"Panther\UnattendGC\setupact.log"),
            b"gc setupact",
        );
        put(&win.join(r"Panther\UnattendGC\diag.log"), b"not wanted");
        put(&win.join(r"Panther\Rollback\setuperr.log"), b"rollback err");
        put(
            &root.join(r"$WINDOWS.~BT\Sources\Panther\setupact.log"),
            b"bt setupact",
        );
        put(
            &root.join(r"$WINDOWS.~BT\Sources\Panther\NewOs\setuperr.log"),
            b"bt newos err",
        );
        put(&win.join("bootstat.dat"), &[0u8; 64]);
        let config = win.join(r"System32\config");
        put(&config.join("SYSTEM"), &[]);
        put(&config.join("SOFTWARE"), &vec![1u8; 5 * 1024 * 1024]);
        put(&config.join("SYSTEM.LOG1"), &[]);
        put(&config.join(r"RegBack\SYSTEM"), &[]);
        put(&win.join(r"System32\Recovery\ReAgent.xml"), b"<WindowsRE/>");

        let ctx = offline_ctx(&root, &staging);
        let r = BootFiles.run(&ctx).unwrap();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);

        let st = |rel: &str| staging.join(rel.replace('/', "\\"));
        assert!(st("logs/srt/SrtTrail.txt").is_file());
        assert_eq!(
            fs::read(st("logs/srt/other.log")).unwrap(),
            b"other srt file"
        );
        assert!(st(NTBTLOG_TXT).is_file());
        assert!(st("logs/Panther/setupact.log").is_file());
        assert!(st("logs/Panther/cbs.log").is_file());
        assert!(!st("logs/Panther/Appraiser.xml").exists());
        assert!(st("logs/Panther/UnattendGC/setupact.log").is_file());
        assert!(!st("logs/Panther/UnattendGC/diag.log").exists());
        assert!(st("logs/Panther/Rollback/setuperr.log").is_file());
        assert!(st("logs/Panther/$WINDOWS.~BT/setupact.log").is_file());
        assert!(st("logs/Panther/$WINDOWS.~BT/NewOs/setuperr.log").is_file());
        assert!(st(REAGENT_XML).is_file());

        let parsed: SrtTrail =
            serde_json::from_str(&fs::read_to_string(st(SRT_SESSIONS_JSON)).unwrap()).unwrap();
        assert_eq!(parsed.sessions.len(), 3);
        assert_eq!(parsed.repair_attempts, Some(3));

        let inv: Vec<FileInventoryEntry> =
            serde_json::from_str(&fs::read_to_string(st(BOOTSTAT_JSON)).unwrap()).unwrap();
        let find = |suffix: &str| {
            inv.iter()
                .find(|e| e.source.ends_with(suffix))
                .unwrap_or_else(|| panic!("{suffix} not in {inv:#?}"))
        };
        assert_eq!(find("bootstat.dat").bytes, 64);
        assert!(!find("bootstat.dat").modified.is_empty());
        assert!(find(r"config\SYSTEM").note.contains("likely corrupt"));
        assert_eq!(find(r"config\SOFTWARE").bytes, 5 * 1024 * 1024);
        assert!(find(r"config\SOFTWARE").note.is_empty());
        assert!(find(r"config\SYSTEM.LOG1").note.is_empty());
        assert!(find(r"RegBack\SYSTEM").note.contains("normal"));
        assert_eq!(find(r"config\SAM").note, "not found");
        assert!(
            r.notes.iter().any(|n| n.contains("likely corrupt")),
            "{:?}",
            r.notes
        );
        assert!(
            r.notes.iter().any(|n| n.contains("SrtTrail: 3 session(s)")),
            "{:?}",
            r.notes
        );

        // Everything written is attributed to the collector's scope.
        let files = ctx.files_of("boot-test");
        assert!(
            files.iter().any(|f| f.path == "logs/srt/SrtTrail.txt"),
            "{files:?}"
        );
        assert!(files.iter().any(|f| f.path == BOOTSTAT_JSON));

        // An empty root: only notes, no warnings, no panic.
        let empty_root = base.join("empty");
        fs::create_dir_all(&empty_root).unwrap();
        let ctx2 = offline_ctx(&empty_root, &base.join("staging2"));
        let r2 = BootFiles.run(&ctx2).unwrap();
        assert!(r2.warnings.is_empty(), "{:?}", r2.warnings);
        assert!(r2.notes.iter().any(|n| n.contains("not found")));
        assert!(!base.join(r"staging2\boot\srt_sessions.json").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn disk_check_applicability() {
        let base = std::env::temp_dir().join(format!("crashlogs-boot-chk-{}", std::process::id()));
        let ctx = offline_ctx(&base.join("r"), &base.join("s"));
        assert_eq!(
            DiskCheck.applies(&ctx),
            Applicability::Skip("skipped with --lite".into())
        );
        let _ = fs::remove_dir_all(&base);

        // Only a drive root qualifies (review #13: `--offline D:\some\dir`).
        assert_eq!(
            disk_check_applies(true, Path::new(r"D:\")),
            Applicability::Yes
        );
        assert_eq!(
            disk_check_applies(true, Path::new(r"\\?\e:\")),
            Applicability::Yes
        );
        assert!(matches!(
            disk_check_applies(true, Path::new(r"D:\some\dir")),
            Applicability::Skip(s) if s.contains("not a drive root")
        ));
        assert!(matches!(
            disk_check_applies(false, Path::new(r"D:\")),
            Applicability::Skip(s) if s == "skipped with --lite"
        ));
    }

    #[test]
    fn drive_root_rule() {
        for (p, want) in [
            (r"D:\", Some('D')),
            (r"e:\", Some('E')),
            ("E:/", Some('E')),
            (r"\\?\F:\", Some('F')),
            (r"D:\.", Some('D')),
            (r"D:\some\dir", None),
            (r"D:\Windows", None),
            (r"\\?\F:\x", None),
            ("D:", None),
            ("D:relative", None),
            (r"\\server\share\", None),
            (r"\\?\Volume{0b1c2d3e-0000-0000-0000-000000000000}\", None),
            (r"\Windows", None),
            ("relative", None),
            ("", None),
        ] {
            assert_eq!(drive_root_letter(Path::new(p)), want, "{p:?}");
        }
    }

    #[test]
    fn disk_check_command_lines_are_read_only() {
        let cmds = disk_check_commands('d');
        let lines: Vec<(&str, Vec<&str>)> = cmds
            .iter()
            .map(|c| (c.program, c.args.iter().map(String::as_str).collect()))
            .collect();
        assert_eq!(
            lines,
            vec![
                ("fsutil", vec!["dirty", "query", "D:"]),
                ("fsutil", vec!["repair", "state", "D:"]),
                ("chkdsk", vec!["D:"]),
            ]
        );
        assert_eq!(cmds[2].display(), "chkdsk D:");
        assert_eq!(cmds[2].timeout, CHKDSK_TIMEOUT);
        // No switch that repairs, schedules a repair, or sets state may ever appear.
        const FORBIDDEN: &[&str] = &[
            "/f",
            "/r",
            "/x",
            "/b",
            "/i",
            "/c",
            "/l",
            "/scan",
            "/spotfix",
            "/sdcleanup",
            "/offlinescanandfix",
            "/forceofflinefix",
            "/perf",
            "/markclean",
            "/freeorphanedchains",
            "set",
            "initiate",
            "wait",
            "enumerate",
        ];
        for c in &cmds {
            for a in &c.args {
                let a = a.to_ascii_lowercase();
                assert!(
                    !FORBIDDEN
                        .iter()
                        .any(|f| a == *f || a.starts_with(&format!("{f}:"))),
                    "{} has forbidden arg {a}",
                    c.display()
                );
            }
        }
        assert!(DiskCheck.budget() > CHKDSK_TIMEOUT + 2 * FSUTIL_TIMEOUT);
    }

    #[test]
    fn chkdsk_exit_codes() {
        let ctx_base =
            std::env::temp_dir().join(format!("crashlogs-boot-exit-{}", std::process::id()));
        let ctx = offline_ctx(&ctx_base.join("r"), &ctx_base.join("s"));
        let chk = &disk_check_commands('C')[2];
        let out = |status, stdout: &str| crate::ctx::CmdOutput {
            status,
            stdout: stdout.into(),
            stderr: String::new(),
            timed_out: false,
            duration: Duration::ZERO,
        };
        let mut r = CollectorReport::default();
        report_disk_command(
            &ctx,
            &mut r,
            chk,
            &out(
                Some(3),
                "Windows has found problems with the file system.\nRun CHKDSK with the /F (fix) option to correct these.\n",
            ),
        );
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert!(r.notes[0].contains("exit 3") && r.notes[0].contains("found problems"));
        report_disk_command(
            &ctx,
            &mut r,
            chk,
            &out(
                Some(3),
                "Access Denied as you do not have sufficient privileges or\nthe disk may be locked by another process.\n",
            ),
        );
        assert_eq!(r.warnings.len(), 1);
        let dirty = &disk_check_commands('C')[0];
        report_disk_command(
            &ctx,
            &mut r,
            dirty,
            &out(Some(1), "Error 5: Access is denied.\r\n"),
        );
        assert_eq!(r.warnings.len(), 2);
        assert!(
            r.warnings[1].contains("Error 5: Access is denied."),
            "{:?}",
            r.warnings
        );
        report_disk_command(
            &ctx,
            &mut r,
            dirty,
            &out(Some(0), "Volume - C: is NOT Dirty\r\n"),
        );
        assert!(r.notes.last().unwrap().ends_with("is NOT Dirty"));
        let _ = fs::remove_dir_all(&ctx_base);
    }

    #[test]
    fn bcd_store_is_copied_not_used_in_place() {
        let base = std::env::temp_dir().join(format!(
            "crashlogs-boot-bcd-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let boot = base.join(r"root\Boot");
        put(&boot.join("BCD"), b"regf-hive");
        put(&boot.join("BCD.LOG"), b"log0");
        put(&boot.join("BCD.LOG1"), b"log1");
        put(&boot.join("BCD.LOG2"), b"log2");
        put(&boot.join("bootmgr.efi"), b"not wanted");
        put(&boot.join(r"BCD.LOG.dir\x"), b"dir, not a file");

        let files = bcd_store_files(&boot);
        let names: Vec<String> = files
            .iter()
            .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["BCD", "BCD.LOG", "BCD.LOG1", "BCD.LOG2"]);
        assert!(bcd_store_files(&base.join("nope")).is_empty());

        let staging = base.join("staging");
        let ctx = offline_ctx(&base.join("root"), &staging);
        let scratch = bcd_scratch_dir(&ctx).unwrap();
        let dir = scratch.0.clone();
        assert!(!dir.starts_with(&staging), "{}", dir.display());
        let copy = copy_bcd_store(&files, &dir).unwrap();
        assert_eq!(copy, dir.join("BCD"));
        assert_eq!(fs::read(&copy).unwrap(), b"regf-hive");
        assert_eq!(fs::read(dir.join("BCD.LOG2")).unwrap(), b"log2");

        // bcdedit only ever sees the copy.
        let args = bcdedit_store_args(&copy);
        assert_eq!(args[0], "/store");
        assert_eq!(Path::new(&args[1]), copy.as_path());
        assert_eq!(&args[2..], ["/enum", "all", "/v"]);
        assert!(!args.iter().any(|a| Path::new(a).starts_with(&boot)));

        drop(scratch);
        assert!(!dir.exists(), "scratch copy not deleted");
        assert_eq!(fs::read(boot.join("BCD")).unwrap(), b"regf-hive");
        assert!(!staging.join("boot").exists(), "hive must never be staged");
        let _ = fs::remove_dir_all(&base);
    }
}
