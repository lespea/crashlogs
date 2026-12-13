//! Boot evidence → `logs/srt/`, `logs/ntbtlog.txt`, `logs/Panther/`, `boot/` (see the
//! `model` consts `SRT_DIR`, `NTBTLOG_TXT`, `PANTHER_DIR`, `BCDEDIT_ENUM_ALL_TXT`,
//! `REAGENTC_INFO_TXT`, `BOOTSTAT_JSON`, `CHKDSK_SCAN_TXT`, plus [`SRT_SESSIONS_JSON`] and
//! [`REAGENT_XML`] defined here). Works live and offline: files come from `ctx.target`, tools
//! (`bcdedit`, `reagentc`, `chkdsk`) from the running OS via `ctx.tool(..)`.
//!
//! Three collectors:
//! - [`BootFiles`] (both modes): Startup Repair logs (+ parsed [`SrtTrail`]), ntbtlog,
//!   Panther setup logs, `bootstat.dat`/registry hive metadata, `ReAgent.xml`.
//! - [`BootConfig`] (both modes): `bcdedit /enum all /v`; `reagentc /info` live only.
//! - [`ChkdskScan`] (only with `--deep`): `chkdsk <drive>: /scan` (read-only online scan).
//!
//! `boot/bootstat.json` ([`BOOTSTAT_JSON`]) is a JSON array of `FileInventoryEntry`, one per
//! path checked: `<windows>\bootstat.dat`, then for each hive in [`HIVES`]
//! `<system32>\config\<HIVE>`, `<HIVE>.LOG1`, `<HIVE>.LOG2`, then `config\RegBack\<HIVE>` for
//! the first five. `copied_to` is always `null`. `bytes`/`modified` are only meaningful when
//! `note` does not start with `not found` or `metadata unavailable:`. Corruption hints are in
//! `note`: `0 bytes: hive is empty, likely corrupt`, `only N bytes: unusually small ...`,
//! `0 bytes: bootstat.dat is empty (suspicious)`, `modified in the future ...`,
//! `modified before 2000 ...`; RegBack files of 0 bytes get a `0 bytes (normal: ...)` note.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::ctx::{CopyLimits, Ctx, MB, Oversize, TreeLimits, decode_text, rfc3339};
use crate::model::{
    BCDEDIT_ENUM_ALL_TXT, BOOTSTAT_JSON, CHKDSK_SCAN_TXT, FileInventoryEntry, NTBTLOG_TXT,
    PANTHER_DIR, REAGENTC_INFO_TXT, SRT_DIR,
};
use crate::runner::{Applicability, Collector, CollectorReport};

/// contract: boot.rs. [`SrtTrail`] as pretty JSON: `SrtTrail.txt` parsed into sessions.
/// Only written when an SrtTrail file was copied (it may hold zero sessions if the file is
/// empty or not in English).
pub const SRT_SESSIONS_JSON: &str = "boot/srt_sessions.json";
/// contract: boot.rs. Verbatim copy of `<system32>\Recovery\ReAgent.xml` of the target
/// (WinRE configuration: `WinreLocation`, `ImageLocation`, `InstallState`), both modes.
pub const REAGENT_XML: &str = "boot/ReAgent.xml";
/// contract: boot.rs (offline only). `bcdedit /store <root>\Boot\BCD /enum all /v` when the
/// target volume has its own BCD store (legacy BIOS/MBR installs without a separate system
/// partition).
pub const BCDEDIT_TARGET_STORE_TXT: &str = "boot/bcdedit_store_target_root.txt";

/// Total cap for `logs/srt/`.
const SRT_TOTAL_CAP: u64 = 50 * MB;
/// Per-file cap for Panther logs (keep the tail).
const PANTHER_FILE_CAP: u64 = 20 * MB;
/// Cap for ntbtlog.txt (it grows by one boot's worth of lines every boot; keep the tail).
const NTBTLOG_CAP: u64 = 20 * MB;
const BCDEDIT_TIMEOUT: Duration = Duration::from_secs(60);
const REAGENTC_TIMEOUT: Duration = Duration::from_secs(90);
const CHKDSK_TIMEOUT: Duration = Duration::from_secs(20 * 60);

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(BootFiles),
        Box::new(BootConfig),
        Box::new(ChkdskScan),
    ]
}

// =============================================================================================
// SrtTrail.txt model + parser
// =============================================================================================

/// `boot/srt_sessions.json` ([`SRT_SESSIONS_JSON`]): `SrtTrail.txt` (Startup Repair log)
/// parsed into sessions. JSON shape (every key always present; `null` when the file did not
/// say):
///
/// ```json
/// {
///   "last_successful_boot": "12/1/2026 8:14:22 PM (GMT)" | null,
///   "repair_attempts": 3 | null,
///   "sessions": [
///     {
///       "system_disk": "\\Device\\Harddisk0" | null,
///       "windows_dir": "E:\\WINDOWS" | null,
///       "autochk_run": "0" | null,
///       "root_cause_count": 1 | null,
///       "tests": [
///         {"name": "System disk test", "result": "Completed successfully", "error_code": "0x0" | null}
///       ],
///       "root_causes": ["Boot critical file e:\\windows\\system32\\drivers\\xyz.sys is corrupt."],
///       "repair_actions": [
///         {"name": "File repair", "result": "Failed", "error_code": "0x2" | null}
///       ]
///     }
///   ]
/// }
/// ```
///
/// - Strings are copied from the log as written (trimmed). `last_successful_boot` is the raw
///   text (locale-dependent date, usually `M/D/YYYY h:mm:ss AM (GMT)`); if the header appears
///   several times the last one wins.
/// - `result` is the text before `Error code =` with the trailing `.` removed (e.g.
///   `Completed successfully`, `Failed`); `error_code` is the text after it (`0x0`, `0x2`,
///   ...), `null` if the line had none.
/// - `root_causes` holds the text under each `Root cause found:` header (multi-line text
///   joined with single spaces); empty when none was found.
/// - Sessions are in file order (oldest first, so the last one is the most recent attempt).
/// - A truncated file yields the sessions/tests read so far; a test cut off before its
///   `Result:` line has `result: ""`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtTrail {
    pub last_successful_boot: Option<String>,
    pub repair_attempts: Option<u32>,
    pub sessions: Vec<SrtSession>,
}

/// One `Session details` block of [`SrtTrail`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtSession {
    pub system_disk: Option<String>,
    pub windows_dir: Option<String>,
    pub autochk_run: Option<String>,
    pub root_cause_count: Option<u32>,
    pub tests: Vec<SrtStep>,
    pub root_causes: Vec<String>,
    pub repair_actions: Vec<SrtStep>,
}

/// A `Test Performed` or `Repair action` entry of an [`SrtSession`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtStep {
    pub name: String,
    pub result: String,
    pub error_code: Option<String>,
}

impl SrtStep {
    /// `Completed successfully` (any case) counts as success; anything else does not.
    pub fn succeeded(&self) -> bool {
        self.result
            .to_ascii_lowercase()
            .starts_with("completed successfully")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrtState {
    None,
    Test,
    Repair,
    RootCause,
}

/// `Key: value` / `Key = value` with a case-insensitive key; returns the trimmed value.
/// The key must be followed by optional spaces and then `:` or `=` (or the end of line).
fn srt_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let head = line.get(..key.len())?;
    if !head.eq_ignore_ascii_case(key) {
        return None;
    }
    let rest = line[key.len()..].trim_start();
    if rest.is_empty() {
        return Some("");
    }
    let rest = rest.strip_prefix([':', '='])?;
    Some(rest.trim())
}

/// `Completed successfully. Error code =  0x0` → (`Completed successfully`, `Some("0x0")`).
fn split_result(v: &str) -> (String, Option<String>) {
    const KEY: &str = "error code";
    // ASCII lowercase keeps byte offsets intact.
    match v.to_ascii_lowercase().find(KEY) {
        Some(i) => {
            let result = v[..i].trim().trim_end_matches(['.', ',', ';']).trim();
            let code = v[i + KEY.len()..]
                .trim_start()
                .trim_start_matches([':', '='])
                .trim();
            (
                result.to_string(),
                (!code.is_empty()).then(|| code.to_string()),
            )
        }
        None => (v.trim().trim_end_matches('.').trim().to_string(), None),
    }
}

/// Parse SrtTrail.txt text (already decoded, see [`decode_text`]). Never fails: unknown
/// lines are ignored, truncated input yields what was read so far.
pub fn parse_srt_trail(text: &str) -> SrtTrail {
    let mut out = SrtTrail::default();
    let mut state = SrtState::None;
    let mut root_buf: Vec<String> = Vec::new();

    fn session(out: &mut SrtTrail) -> &mut SrtSession {
        if out.sessions.is_empty() {
            out.sessions.push(SrtSession::default());
        }
        let last = out.sessions.len() - 1;
        &mut out.sessions[last]
    }
    fn flush_root(out: &mut SrtTrail, buf: &mut Vec<String>) {
        if !buf.is_empty() {
            let text = buf.join(" ");
            buf.clear();
            session(out).root_causes.push(text);
        }
    }

    for raw in text.lines() {
        let line = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0' || c == '\u{feff}');
        if line.is_empty() {
            if state == SrtState::RootCause && !root_buf.is_empty() {
                flush_root(&mut out, &mut root_buf);
                state = SrtState::None;
            }
            continue;
        }
        if line.chars().all(|c| c == '-' || c == '=') {
            continue;
        }

        // Headers (checked first so they also end a root-cause block).
        if let Some(v) = srt_field(line, "Last successful boot time") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            if !v.is_empty() {
                out.last_successful_boot = Some(v.to_string());
            }
            continue;
        }
        if let Some(v) = srt_field(line, "Number of repair attempts") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            if let Ok(n) = v.parse() {
                out.repair_attempts = Some(n);
            }
            continue;
        }
        if line.eq_ignore_ascii_case("Startup Repair diagnosis and repair log") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            continue;
        }
        if srt_field(line, "Session details").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            out.sessions.push(SrtSession::default());
            continue;
        }
        if let Some(v) = srt_field(line, "System Disk") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).system_disk = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "Windows directory") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).windows_dir = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "AutoChk Run") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).autochk_run = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "Number of root causes") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).root_cause_count = v.parse().ok();
            continue;
        }
        if srt_field(line, "Test Performed").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::Test;
            session(&mut out).tests.push(SrtStep::default());
            continue;
        }
        if srt_field(line, "Root cause found").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::RootCause;
            session(&mut out);
            continue;
        }
        if let Some(v) = srt_field(line, "Repair action") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::Repair;
            session(&mut out).repair_actions.push(SrtStep {
                name: v.to_string(),
                ..SrtStep::default()
            });
            continue;
        }
        if srt_field(line, "Time taken").is_some() {
            continue;
        }
        if state != SrtState::RootCause {
            if let Some(v) = srt_field(line, "Name") {
                let s = session(&mut out);
                // A `Name:` without a preceding `Test Performed:` (file cut at the top)
                // or a second one for the same test starts a new test.
                match s.tests.last_mut() {
                    Some(t) if state == SrtState::Test && t.name.is_empty() => {
                        t.name = v.to_string()
                    }
                    _ => s.tests.push(SrtStep {
                        name: v.to_string(),
                        ..SrtStep::default()
                    }),
                }
                state = SrtState::Test;
                continue;
            }
            if let Some(v) = srt_field(line, "Result") {
                let (result, code) = split_result(v);
                let s = session(&mut out);
                let step = match state {
                    SrtState::Repair => s.repair_actions.last_mut(),
                    _ => s.tests.last_mut(),
                };
                if let Some(step) = step {
                    step.result = result;
                    step.error_code = code;
                }
                continue;
            }
        }
        if state == SrtState::RootCause {
            root_buf.push(line.to_string());
        }
    }
    flush_root(&mut out, &mut root_buf);
    for s in &mut out.sessions {
        s.tests
            .retain(|t| !(t.name.is_empty() && t.result.is_empty()));
    }
    out
}

/// One-line summary of a parsed SrtTrail for the manifest notes.
fn srt_summary(t: &SrtTrail) -> String {
    let mut s = format!(
        "SrtTrail: {} session(s), repair attempts {}, last successful boot {}",
        t.sessions.len(),
        t.repair_attempts
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".into()),
        t.last_successful_boot.as_deref().unwrap_or("?")
    );
    if let Some(last) = t.sessions.last() {
        if last.root_causes.is_empty() {
            s.push_str("; latest session: no root cause found");
        } else {
            s.push_str(&format!(
                "; latest root cause: {}",
                last.root_causes.join(" | ")
            ));
        }
        let failed: Vec<String> = last
            .tests
            .iter()
            .filter(|t| !t.result.is_empty() && !t.succeeded())
            .map(|t| {
                format!(
                    "{} ({}{})",
                    t.name,
                    t.result,
                    t.error_code
                        .as_deref()
                        .map(|c| format!(" {c}"))
                        .unwrap_or_default()
                )
            })
            .collect();
        if !failed.is_empty() {
            s.push_str(&format!("; failed tests: {}", failed.join(", ")));
        }
        for a in &last.repair_actions {
            s.push_str(&format!(
                "; repair '{}': {}{}",
                a.name,
                a.result,
                a.error_code
                    .as_deref()
                    .map(|c| format!(" {c}"))
                    .unwrap_or_default()
            ));
        }
    }
    s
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
            let store = ctx.target.root().join(r"Boot\BCD");
            if store.is_file() {
                let s = store.display().to_string();
                run_bcdedit(
                    ctx,
                    &mut r,
                    BCDEDIT_TARGET_STORE_TXT,
                    &["/store", &s, "/enum", "all", "/v"],
                    "bcdedit /store <target>\\Boot\\BCD",
                );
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

// =============================================================================================
// Collector 3: chkdsk /scan (--deep)
// =============================================================================================

struct ChkdskScan;

impl Collector for ChkdskScan {
    fn name(&self) -> &'static str {
        "chkdsk /scan"
    }

    fn applies(&self, ctx: &Ctx) -> Applicability {
        if !ctx.flags.deep {
            Applicability::Skip("needs --deep".into())
        } else if ctx.target.drive_letter().is_none() {
            Applicability::Skip(format!(
                "target {} is not a drive root",
                ctx.target.root().display()
            ))
        } else {
            Applicability::Yes
        }
    }

    fn budget(&self) -> Duration {
        CHKDSK_TIMEOUT + Duration::from_secs(60)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let Some(letter) = ctx.target.drive_letter() else {
            r.note("no drive letter for the target; chkdsk skipped");
            return Ok(r);
        };
        let drive = format!("{letter}:");
        // Read-only online scan: no /f, /r, /spotfix or /offlinescanandfix.
        let mut out = ctx.run_cmd(
            "chkdsk",
            "chkdsk",
            &[drive.as_str(), "/scan"],
            CHKDSK_TIMEOUT,
        )?;
        out.stdout = collapse_progress(&out.stdout);
        ctx.write_text(CHKDSK_SCAN_TXT, &out.to_file_text(CHKDSK_TIMEOUT))?;
        // chkdsk: 0 = clean, 1 = errors found and fixed, 2 = cleanup, 3 = could not run or
        // errors found (not fixed).
        let verdict = chkdsk_verdict(&out.stdout, &out.stderr);
        if out.success() {
            r.note(format!("chkdsk {drive} /scan: {verdict}"));
        } else {
            r.warn(format!(
                "chkdsk {drive} /scan: {}{}: {verdict}",
                exit_text(&out),
                deny_hint(ctx),
            ));
        }
        Ok(r)
    }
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

    const SESSION_HEADER: &str = "Startup Repair diagnosis and repair log
---------------------------
Last successful boot time: 12/1/2026 8:14:22 PM (GMT)
Number of repair attempts: 3
";

    const SESSION_1: &str = "
Session details
---------------------------
System Disk = \\Device\\Harddisk0
Windows directory = E:\\WINDOWS
AutoChk Run = 0
Number of root causes = 1

Test Performed:
---------------------------
Name: Check for updates
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: System disk test
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Disk failure diagnosis
Result: Completed successfully. Error code =  0x0
Time taken = 15 ms

Test Performed:
---------------------------
Name: Boot manager diagnosis
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Registry hives test
Result: Failed. Error code =  0x490
Time taken = 47 ms

Root cause found:
---------------------------
Boot critical file e:\\windows\\system32\\drivers\\xyz.sys is corrupt.

Repair action: File repair
Result: Failed. Error code =  0x2
Time taken = 7656 ms

---------------------------
---------------------------
";

    const SESSION_2_NO_ROOT: &str = "Session details
---------------------------
System Disk = \\Device\\Harddisk0
Windows directory = E:\\WINDOWS
AutoChk Run = 0
Number of root causes = 0

Test Performed:
---------------------------
Name: Check for pending package install
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Setup state check
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

---------------------------
---------------------------
";

    const SESSION_3_TWO_ROOTS: &str = "Session details
---------------------------
System Disk = \\Device\\Harddisk1
Windows directory = E:\\WINDOWS
AutoChk Run = 1
Number of root causes = 2

Test Performed:
---------------------------
Name: Volume content check
Result: Completed successfully. Error code =  0x0
Time taken = 3 ms

Root cause found:
---------------------------
A patch is preventing the system from starting.

Repair action: Uninstall latest cumulative update
Result: Failed. Error code =  0x1f
Time taken = 1203 ms

Root cause found:
---------------------------
Startup Repair has tried several times but still cannot determine the cause of the problem.

---------------------------
---------------------------
";

    fn multi() -> String {
        format!("{SESSION_HEADER}{SESSION_1}{SESSION_2_NO_ROOT}{SESSION_3_TWO_ROOTS}")
    }

    fn utf16le_bom(s: &str) -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b
    }

    #[test]
    fn parses_multi_session() {
        let t = parse_srt_trail(&multi());
        assert_eq!(
            t.last_successful_boot.as_deref(),
            Some("12/1/2026 8:14:22 PM (GMT)")
        );
        assert_eq!(t.repair_attempts, Some(3));
        assert_eq!(t.sessions.len(), 3, "{t:#?}");

        let s1 = &t.sessions[0];
        assert_eq!(s1.system_disk.as_deref(), Some(r"\Device\Harddisk0"));
        assert_eq!(s1.windows_dir.as_deref(), Some(r"E:\WINDOWS"));
        assert_eq!(s1.autochk_run.as_deref(), Some("0"));
        assert_eq!(s1.root_cause_count, Some(1));
        assert_eq!(s1.tests.len(), 5);
        assert_eq!(
            s1.tests[0],
            SrtStep {
                name: "Check for updates".into(),
                result: "Completed successfully".into(),
                error_code: Some("0x0".into()),
            }
        );
        assert!(s1.tests[0].succeeded());
        assert_eq!(s1.tests[4].name, "Registry hives test");
        assert_eq!(s1.tests[4].result, "Failed");
        assert_eq!(s1.tests[4].error_code.as_deref(), Some("0x490"));
        assert!(!s1.tests[4].succeeded());
        assert_eq!(
            s1.root_causes,
            vec![r"Boot critical file e:\windows\system32\drivers\xyz.sys is corrupt.".to_string()]
        );
        assert_eq!(
            s1.repair_actions,
            vec![SrtStep {
                name: "File repair".into(),
                result: "Failed".into(),
                error_code: Some("0x2".into()),
            }]
        );

        let s2 = &t.sessions[1];
        assert_eq!(s2.root_cause_count, Some(0));
        assert!(s2.root_causes.is_empty());
        assert!(s2.repair_actions.is_empty());
        assert_eq!(s2.tests.len(), 2);

        let s3 = &t.sessions[2];
        assert_eq!(s3.system_disk.as_deref(), Some(r"\Device\Harddisk1"));
        assert_eq!(s3.autochk_run.as_deref(), Some("1"));
        assert_eq!(s3.root_causes.len(), 2);
        assert_eq!(
            s3.root_causes[0],
            "A patch is preventing the system from starting."
        );
        assert!(s3.root_causes[1].starts_with("Startup Repair has tried several times"));
        assert_eq!(s3.repair_actions.len(), 1);
        assert_eq!(s3.repair_actions[0].error_code.as_deref(), Some("0x1f"));

        let summary = srt_summary(&t);
        assert!(summary.contains("3 session(s)"), "{summary}");
        assert!(summary.contains("A patch is preventing"), "{summary}");
    }

    #[test]
    fn utf16le_with_bom_and_crlf() {
        let text = multi().replace('\n', "\r\n");
        let bytes = utf16le_bom(&text);
        let t = parse_srt_trail(&decode_text(&bytes));
        assert_eq!(t, parse_srt_trail(&multi()));
        assert_eq!(t.sessions.len(), 3);
        // UTF-16LE without BOM is detected too.
        let t2 = parse_srt_trail(&decode_text(&bytes[2..]));
        assert_eq!(t2, t);
    }

    #[test]
    fn crlf_utf8() {
        let text = format!("{SESSION_HEADER}{SESSION_1}").replace('\n', "\r\n");
        let t = parse_srt_trail(&text);
        assert_eq!(t.sessions.len(), 1);
        assert_eq!(t.sessions[0].windows_dir.as_deref(), Some(r"E:\WINDOWS"));
        assert_eq!(t.sessions[0].tests[1].error_code.as_deref(), Some("0x0"));
        assert!(!t.sessions[0].root_causes[0].contains('\r'));
    }

    #[test]
    fn no_root_cause() {
        let t = parse_srt_trail(&format!("{SESSION_HEADER}\n{SESSION_2_NO_ROOT}"));
        assert_eq!(t.sessions.len(), 1);
        assert!(t.sessions[0].root_causes.is_empty());
        assert!(srt_summary(&t).contains("no root cause found"));
    }

    #[test]
    fn truncated() {
        let full = multi();
        // Cut in the middle of session 1's fifth test result line.
        let cut = full.find("Result: Failed. Error code =  0x490").unwrap() + "Result: Fa".len();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(t.sessions.len(), 1);
        let s = &t.sessions[0];
        assert_eq!(s.tests.len(), 5);
        assert_eq!(s.tests[4].name, "Registry hives test");
        assert_eq!(s.tests[4].result, "Fa");
        assert_eq!(s.tests[4].error_code, None);
        assert!(s.root_causes.is_empty());

        // Cut right after a "Test Performed:" header: the empty test is dropped.
        let cut = full.find("Name: Boot manager diagnosis").unwrap();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(t.sessions[0].tests.len(), 3);

        // Cut inside a root cause, with no trailing newline.
        let cut = full.find("xyz.sys").unwrap();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(
            t.sessions[0].root_causes,
            vec![r"Boot critical file e:\windows\system32\drivers\".to_string()]
        );

        // Starts mid-session (head cut off): an implicit session is created.
        let start = full.find("Name: System disk test").unwrap();
        let t = parse_srt_trail(&full[start..]);
        assert!(t.last_successful_boot.is_none());
        assert_eq!(t.sessions.len(), 3);
        assert_eq!(t.sessions[0].tests[0].name, "System disk test");

        // Garbage / empty input.
        assert_eq!(parse_srt_trail(""), SrtTrail::default());
        assert!(parse_srt_trail("\0\0\u{fffd}junk").sessions.is_empty());
    }

    #[test]
    fn json_shape() {
        let t = parse_srt_trail(&multi());
        let v = serde_json::to_value(&t).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["last_successful_boot", "repair_attempts", "sessions"]
        );
        let s = &v["sessions"][0];
        let mut skeys: Vec<&String> = s.as_object().unwrap().keys().collect();
        skeys.sort();
        assert_eq!(
            skeys,
            [
                "autochk_run",
                "repair_actions",
                "root_cause_count",
                "root_causes",
                "system_disk",
                "tests",
                "windows_dir"
            ]
        );
        assert_eq!(s["root_cause_count"], 1);
        assert_eq!(s["tests"][0]["error_code"], "0x0");
        assert!(
            v["sessions"][1]["root_causes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let empty = serde_json::to_value(SrtTrail::default()).unwrap();
        assert!(empty["last_successful_boot"].is_null());
        assert!(empty["repair_attempts"].is_null());
        // Round trip.
        let back: SrtTrail = serde_json::from_value(v).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn helpers() {
        assert_eq!(srt_field("Name: X", "Name"), Some("X"));
        assert_eq!(srt_field("name : X", "Name"), Some("X"));
        assert_eq!(
            srt_field("Number of root causes = 2", "Number of root causes"),
            Some("2")
        );
        assert_eq!(srt_field("Names: X", "Name"), None);
        assert_eq!(srt_field("Number: X", "Name"), None);
        assert_eq!(
            split_result("Completed successfully. Error code =  0x0"),
            ("Completed successfully".into(), Some("0x0".into()))
        );
        assert_eq!(split_result("Failed."), ("Failed".into(), None));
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
    fn chkdsk_applicability() {
        let base = std::env::temp_dir().join(format!("crashlogs-boot-chk-{}", std::process::id()));
        let ctx = offline_ctx(&base.join("r"), &base.join("s"));
        assert_eq!(
            ChkdskScan.applies(&ctx),
            Applicability::Skip("needs --deep".into())
        );
        let _ = fs::remove_dir_all(&base);
    }
}
