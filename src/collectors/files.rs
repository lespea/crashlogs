//! Files → `dumps/`, `wer/`, `logs/` (setupapi, CBS, dism), live and offline.
//!
//! Every source path is rooted at `ctx.target.windows_dir()` / `ctx.target.root()`, so the
//! same code reads `C:\` live and e.g. `E:\` from WinRE. Four collectors, so the runner
//! reports each part on its own:
//!
//! - **Crash dumps**: `<win>\Minidump\*.dmp` (all), `<win>\LiveKernelReports\**` (newest 10,
//!   each <= 512 MB), `<win>\MEMORY.DMP` metadata, and [`DUMP_INVENTORY_JSON`].
//! - **Full memory dump**: copies `<win>\MEMORY.DMP`, only with `--include-full-dump` (own
//!   collector with a long budget; checks free space in staging first).
//! - **Windows Error Reporting**: `<root>\ProgramData\Microsoft\Windows\WER\Report{Archive,Queue}`
//!   (small files; dumps newest 20, each <= 256 MB) and `CrashDumps` of every profile (newest
//!   20 per profile, each <= 256 MB; plus the systemprofile/LocalService/NetworkService
//!   profiles that service crashes write to). WER dumps are listed in [`WER_DUMP_INVENTORY_JSON`].
//! - **Setup/servicing logs**: setupapi.dev/app.log, CBS.log (last 50 MB), dism.log (last 20 MB).
//!
//! Missing sources are notes; access denied and files locked by another process are warnings;
//! one unreadable file never stops the rest.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;

use crate::ctx::{CopyLimits, Ctx, MB, rfc3339};
use crate::model::{
    CBS_LOG, DISM_LOG, DUMP_INVENTORY_JSON, FileInventoryEntry, LIVE_KERNEL_REPORTS_DIR,
    MEMORY_DMP, MINIDUMP_DIR, SETUPAPI_APP_LOG, SETUPAPI_DEV_LOG, WER_CRASHDUMPS_DIR,
    WER_REPORT_ARCHIVE_DIR, WER_REPORT_QUEUE_DIR,
};
use crate::runner::{Applicability, Collector, CollectorReport};

/// files.rs (not yet a `model` const). JSON array of [`FileInventoryEntry`] for every WER dump
/// found (ReportArchive/ReportQueue `.dmp/.mdmp/.hdmp/.kdmp` and every profile's CrashDumps),
/// whether or not it was copied. Same format as [`DUMP_INVENTORY_JSON`].
pub const WER_DUMP_INVENTORY_JSON: &str = "wer/inventory.json";

const GB: u64 = 1024 * MB;

const CRASH_DUMPS: &str = "Crash dumps";
const FULL_MEMORY_DUMP: &str = "Full memory dump";
const WER: &str = "Windows Error Reporting";
const LOGS: &str = "Setup/servicing logs";

/// Extensions WER uses for dump files (mini, heap, kernel).
const WER_DUMP_EXTS: &[&str] = &["dmp", "mdmp", "hdmp", "kdmp"];

/// `Users\*` entries that are not real people (template / shared profiles).
const SKIP_PROFILES: &[&str] = &["Default", "Default User", "Public", "All Users"];

/// Size and count caps (PLAN.md "Archive layout"). A struct so tests can scale them down.
#[derive(Debug, Clone, Copy)]
struct Caps {
    lkr_newest: usize,
    lkr_max_bytes: u64,
    wer_dump_newest: usize,
    wer_dump_max_bytes: u64,
    /// Report.wer, WERInternalMetadata.xml, *.txt, ... per file and in total.
    wer_small_max_bytes: u64,
    wer_small_total_bytes: u64,
    crashdumps_newest: usize,
    crashdumps_max_bytes: u64,
    setupapi_max_bytes: u64,
    cbs_max_bytes: u64,
    dism_max_bytes: u64,
    /// Free space that must remain in staging after copying MEMORY.DMP (it is also
    /// compressed into the archive afterwards).
    full_dump_free_margin: u64,
}

impl Caps {
    const DEFAULT: Caps = Caps {
        lkr_newest: 10,
        lkr_max_bytes: 512 * MB,
        wer_dump_newest: 20,
        wer_dump_max_bytes: 256 * MB,
        wer_small_max_bytes: 16 * MB,
        wer_small_total_bytes: 256 * MB,
        crashdumps_newest: 20,
        crashdumps_max_bytes: 256 * MB,
        setupapi_max_bytes: 64 * MB,
        cbs_max_bytes: 50 * MB,
        dism_max_bytes: 20 * MB,
        full_dump_free_margin: 2 * GB,
    };
}

pub fn collectors() -> Vec<Box<dyn Collector>> {
    let caps = Caps::DEFAULT;
    vec![
        Box::new(CrashDumps { caps }),
        Box::new(FullMemoryDump { caps }),
        Box::new(Wer { caps }),
        Box::new(Logs { caps }),
    ]
}

// ---------------------------------------------------------------------------------------------
// Crash dumps: Minidump, LiveKernelReports, MEMORY.DMP metadata, dumps/inventory.json
// ---------------------------------------------------------------------------------------------

struct CrashDumps {
    caps: Caps,
}

impl Collector for CrashDumps {
    fn name(&self) -> &'static str {
        CRASH_DUMPS
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(900)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let win = ctx.target.windows_dir();
        let mut inventory = Vec::new();

        // Minidump\*.dmp: all of them (they are small).
        let mut probs = Problems::default();
        let dir = win.join("Minidump");
        match scan(ctx, &dir, MINIDUMP_DIR, 1, &has_ext(&["dmp"]), &mut probs) {
            None => r.note(format!("Minidump: {} not present", dir.display())),
            // Empty with problems: the warning says why (e.g. access denied).
            Some(found) if found.is_empty() => {
                if probs.is_empty() {
                    r.note(format!("Minidump: no .dmp files in {}", dir.display()))
                }
            }
            Some(found) => {
                let out = execute(
                    ctx,
                    select(found, Select::default()),
                    CopyLimits::UNLIMITED,
                    &mut probs,
                );
                r.note(out.summary("Minidump"));
                inventory.extend(out.entries);
            }
        }
        probs.report("Minidump", ctx, &mut r);

        // MEMORY.DMP: metadata only here; the copy is the "Full memory dump" collector's.
        let mut probs = Problems::default();
        let mem = win.join("MEMORY.DMP");
        match fs::metadata(&mem) {
            Ok(m) if m.is_file() => {
                let f = Found {
                    src: mem.clone(),
                    dst: MEMORY_DMP.into(),
                    bytes: m.len(),
                    modified: m.modified().ok(),
                };
                let note = if ctx.flags.include_full_dump {
                    format!("copied by the \"{FULL_MEMORY_DUMP}\" collector to {MEMORY_DMP}")
                } else {
                    "not copied: full memory dump (use --include-full-dump to include it)".into()
                };
                r.note(format!(
                    "MEMORY.DMP: {}, modified {}; {note}",
                    human(f.bytes),
                    f.modified.map(rfc3339).unwrap_or_default()
                ));
                inventory.push(f.entry(None, note));
            }
            Ok(_) => r.note(format!("MEMORY.DMP: {} not present", mem.display())),
            Err(e) if io_kind(&e) == IoKind::Missing => {
                r.note(format!("MEMORY.DMP: {} not present", mem.display()))
            }
            Err(e) => probs.record_io(&mem, &e),
        }
        probs.report("MEMORY.DMP", ctx, &mut r);

        // LiveKernelReports\**: newest N among the files under the per-file cap.
        let mut probs = Problems::default();
        let dir = win.join("LiveKernelReports");
        match scan(
            ctx,
            &dir,
            LIVE_KERNEL_REPORTS_DIR,
            4,
            &all_files,
            &mut probs,
        ) {
            None => r.note(format!("LiveKernelReports: {} not present", dir.display())),
            Some(found) if found.is_empty() => {
                if probs.is_empty() {
                    r.note(format!("LiveKernelReports: no files in {}", dir.display()))
                }
            }
            Some(found) => {
                let sel = Select {
                    newest: Some(self.caps.lkr_newest),
                    max_bytes: Some(self.caps.lkr_max_bytes),
                    total_bytes: None,
                };
                let out = execute(ctx, select(found, sel), CopyLimits::UNLIMITED, &mut probs);
                r.note(out.summary("LiveKernelReports"));
                inventory.extend(out.entries);
            }
        }
        probs.report("LiveKernelReports", ctx, &mut r);

        ctx.write_json(DUMP_INVENTORY_JSON, &inventory)?;
        Ok(r)
    }
}

// ---------------------------------------------------------------------------------------------
// Full memory dump (only with --include-full-dump)
// ---------------------------------------------------------------------------------------------

struct FullMemoryDump {
    caps: Caps,
}

impl Collector for FullMemoryDump {
    fn name(&self) -> &'static str {
        FULL_MEMORY_DUMP
    }

    fn applies(&self, ctx: &Ctx) -> Applicability {
        if ctx.flags.include_full_dump {
            Applicability::Yes
        } else {
            Applicability::Skip("needs --include-full-dump".into())
        }
    }

    /// MEMORY.DMP can be tens of GB on a slow or failing disk.
    fn budget(&self) -> Duration {
        Duration::from_secs(3600)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let mut probs = Problems::default();
        let mem = ctx.target.windows_dir().join("MEMORY.DMP");
        let len = match fs::metadata(&mem) {
            Ok(m) if m.is_file() => m.len(),
            Ok(_) => {
                r.note(format!("{} not present", mem.display()));
                return Ok(r);
            }
            Err(e) if io_kind(&e) == IoKind::Missing => {
                r.note(format!("{} not present", mem.display()));
                return Ok(r);
            }
            Err(e) => {
                probs.record_io(&mem, &e);
                probs.report("MEMORY.DMP", ctx, &mut r);
                return Ok(r);
            }
        };
        if let Some(free) = free_bytes(&ctx.staging) {
            let needed = len.saturating_add(self.caps.full_dump_free_margin);
            if free < needed {
                r.warn(format!(
                    "MEMORY.DMP ({}) not copied: only {} free in {} (needs {})",
                    human(len),
                    human(free),
                    ctx.staging.display(),
                    human(needed)
                ));
                return Ok(r);
            }
        }
        match ctx.copy_capped(&mem, MEMORY_DMP, CopyLimits::UNLIMITED) {
            Ok(c) => r.note(format!(
                "MEMORY.DMP: {} copied to {MEMORY_DMP}",
                human(c.copied_bytes)
            )),
            Err(e) => probs.record_any(&mem, &e),
        }
        probs.report("MEMORY.DMP", ctx, &mut r);
        Ok(r)
    }
}

/// Free bytes available to this user on the volume holding `dir`.
fn free_bytes(dir: &Path) -> Option<u64> {
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::HSTRING;
    let mut free = 0u64;
    // SAFETY: the out-pointer references a live local; the string outlives the call.
    unsafe { GetDiskFreeSpaceExW(&HSTRING::from(dir), Some(&mut free), None, None) }.ok()?;
    Some(free)
}

// ---------------------------------------------------------------------------------------------
// Windows Error Reporting: ReportArchive, ReportQueue, CrashDumps of every profile
// ---------------------------------------------------------------------------------------------

struct Wer {
    caps: Caps,
}

impl Collector for Wer {
    fn name(&self) -> &'static str {
        WER
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(900)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let mut inventory = Vec::new();
        self.reports(ctx, &mut r, &mut inventory);
        self.crash_dumps(ctx, &mut r, &mut inventory);
        ctx.write_json(WER_DUMP_INVENTORY_JSON, &inventory)?;
        Ok(r)
    }
}

impl Wer {
    /// ReportArchive + ReportQueue: every small file, and the newest N dumps of both together.
    fn reports(&self, ctx: &Ctx, r: &mut CollectorReport, inventory: &mut Vec<FileInventoryEntry>) {
        let wer = ctx.target.root().join(r"ProgramData\Microsoft\Windows\WER");
        let mut probs = Problems::default();
        let (mut dumps, mut small) = (Vec::new(), Vec::new());
        let mut any_present = false;
        for (sub, dst) in [
            ("ReportArchive", WER_REPORT_ARCHIVE_DIR),
            ("ReportQueue", WER_REPORT_QUEUE_DIR),
        ] {
            let dir = wer.join(sub);
            let problems_before = probs.len();
            match scan(ctx, &dir, dst, 6, &all_files, &mut probs) {
                None => r.note(format!("WER {sub}: {} not present", dir.display())),
                Some(found) => {
                    any_present = true;
                    if found.is_empty() && probs.len() == problems_before {
                        r.note(format!("WER {sub}: no files in {}", dir.display()));
                    }
                    for f in found {
                        if has_ext(WER_DUMP_EXTS)(&f.src) {
                            dumps.push(f);
                        } else {
                            small.push(f);
                        }
                    }
                }
            }
        }
        if any_present && !(small.is_empty() && dumps.is_empty()) {
            let sel = Select {
                newest: None,
                max_bytes: Some(self.caps.wer_small_max_bytes),
                total_bytes: Some(self.caps.wer_small_total_bytes),
            };
            let out = execute(ctx, select(small, sel), CopyLimits::UNLIMITED, &mut probs);
            r.note(out.summary("WER report files"));
            let sel = Select {
                newest: Some(self.caps.wer_dump_newest),
                max_bytes: Some(self.caps.wer_dump_max_bytes),
                total_bytes: None,
            };
            let out = execute(ctx, select(dumps, sel), CopyLimits::UNLIMITED, &mut probs);
            r.note(out.summary("WER report dumps"));
            inventory.extend(out.entries);
        }
        probs.report("WER reports", ctx, r);
    }

    /// `%LOCALAPPDATA%\CrashDumps` of every profile: newest N per profile.
    fn crash_dumps(
        &self,
        ctx: &Ctx,
        r: &mut CollectorReport,
        inventory: &mut Vec<FileInventoryEntry>,
    ) {
        let mut probs = Problems::default();
        let mut without = 0usize;
        let profiles = profiles(ctx, &mut probs);
        let total = profiles.len();
        for (name, local) in profiles {
            if ctx.is_cancelled() {
                break;
            }
            let dir = local.join("CrashDumps");
            let dst = format!("{WER_CRASHDUMPS_DIR}/{name}");
            match scan(ctx, &dir, &dst, 3, &all_files, &mut probs) {
                None => without += 1,
                Some(found) if found.is_empty() => without += 1,
                Some(found) => {
                    let sel = Select {
                        newest: Some(self.caps.crashdumps_newest),
                        max_bytes: Some(self.caps.crashdumps_max_bytes),
                        total_bytes: None,
                    };
                    let out = execute(ctx, select(found, sel), CopyLimits::UNLIMITED, &mut probs);
                    r.note(out.summary(&format!("CrashDumps ({name})")));
                    inventory.extend(out.entries);
                }
            }
        }
        r.note(format!(
            "CrashDumps: {total} profile(s) checked, {without} without crash dumps \
             (or not readable)"
        ));
        probs.report("CrashDumps", ctx, r);
    }
}

/// (profile name, its `AppData\Local`) for every real user profile under `<root>\Users`, plus
/// the service profiles (services' crash dumps land there).
fn profiles(ctx: &Ctx, probs: &mut Problems) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let users = ctx.target.root().join("Users");
    match fs::read_dir(&users) {
        Ok(rd) => {
            for ent in rd {
                let ent = match ent {
                    Ok(e) => e,
                    Err(e) => {
                        probs.record_io(&users, &e);
                        continue;
                    }
                };
                let name = ent.file_name().to_string_lossy().into_owned();
                // Junctions ("All Users", "Default User") report as symlinks, not dirs.
                let is_dir = ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink());
                if !is_dir || SKIP_PROFILES.iter().any(|s| s.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                out.push((name, ent.path().join(r"AppData\Local")));
            }
        }
        Err(e) if io_kind(&e) == IoKind::Missing => {}
        Err(e) => probs.record_io(&users, &e),
    }
    out.sort();
    let win = ctx.target.windows_dir();
    for (name, rel) in [
        (
            "systemprofile",
            r"System32\config\systemprofile\AppData\Local",
        ),
        (
            "LocalService",
            r"ServiceProfiles\LocalService\AppData\Local",
        ),
        (
            "NetworkService",
            r"ServiceProfiles\NetworkService\AppData\Local",
        ),
    ] {
        out.push((name.to_string(), win.join(rel)));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Setup/servicing logs
// ---------------------------------------------------------------------------------------------

struct Logs {
    caps: Caps,
}

impl Collector for Logs {
    fn name(&self) -> &'static str {
        LOGS
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }

    /// Up to ~200 MB of reads; on a failing disk that should not hold up the fast queue.
    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let mut probs = Problems::default();
        let win = ctx.target.windows_dir();
        let c = self.caps;
        for (src, dst, cap) in [
            (
                r"INF\setupapi.dev.log",
                SETUPAPI_DEV_LOG,
                c.setupapi_max_bytes,
            ),
            (
                r"INF\setupapi.app.log",
                SETUPAPI_APP_LOG,
                c.setupapi_max_bytes,
            ),
            (r"Logs\CBS\CBS.log", CBS_LOG, c.cbs_max_bytes),
            (r"Logs\DISM\dism.log", DISM_LOG, c.dism_max_bytes),
        ] {
            if ctx.is_cancelled() {
                break;
            }
            let src = win.join(src);
            let name = file_name(&src);
            match src.try_exists() {
                Ok(false) => {
                    r.note(format!("{name}: {} not present", src.display()));
                    continue;
                }
                Ok(true) => {}
                // Can't even stat it: try the copy anyway, it reports the real error.
                Err(_) => {}
            }
            match ctx.copy_capped(&src, dst, CopyLimits::tail(cap)) {
                Ok(c) if c.truncated => r.note(format!(
                    "{name}: last {} of {} copied",
                    human(c.copied_bytes),
                    human(c.source_bytes)
                )),
                Ok(c) => r.note(format!("{name}: {} copied", human(c.copied_bytes))),
                Err(e) => match error_io(&e).map(io_kind) {
                    Some(IoKind::Missing) => {
                        r.note(format!("{name}: {} not present", src.display()))
                    }
                    _ => probs.record_any(&src, &e),
                },
            }
        }
        probs.report("Logs", ctx, &mut r);
        Ok(r)
    }
}

// ---------------------------------------------------------------------------------------------
// Scanning, selecting and copying with an inventory
// ---------------------------------------------------------------------------------------------

/// A file found on the target, and where it would go in the archive.
#[derive(Debug, Clone)]
struct Found {
    src: PathBuf,
    /// Archive-relative destination.
    dst: String,
    bytes: u64,
    modified: Option<SystemTime>,
}

impl Found {
    fn entry(&self, copied_to: Option<String>, note: impl Into<String>) -> FileInventoryEntry {
        FileInventoryEntry {
            source: self.src.display().to_string(),
            bytes: self.bytes,
            modified: self.modified.map(rfc3339).unwrap_or_default(),
            copied_to,
            note: note.into(),
        }
    }
}

fn all_files(_: &Path) -> bool {
    true
}

fn has_ext(exts: &'static [&'static str]) -> impl Fn(&Path) -> bool {
    move |p| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|x| x.eq_ignore_ascii_case(e)))
    }
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// Files below `dir` for which `keep` is true, `max_depth` levels deep (1 = only files directly
/// in `dir`), with `dst` = `<dst_prefix>/<relative path>`. Reparse points (junctions, symlinks)
/// are not followed. `None` if `dir` does not exist; unreadable entries go to `probs`.
fn scan(
    ctx: &Ctx,
    dir: &Path,
    dst_prefix: &str,
    max_depth: usize,
    keep: &dyn Fn(&Path) -> bool,
    probs: &mut Problems,
) -> Option<Vec<Found>> {
    match fs::metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return None,
        Err(e) if io_kind(&e) == IoKind::Missing => return None,
        Err(e) => {
            probs.record_io(dir, &e);
            return Some(Vec::new());
        }
    }
    let mut walker = Walker {
        ctx,
        max_depth,
        keep,
        probs,
        out: Vec::new(),
    };
    walker.walk(dir, dst_prefix, 1);
    Some(walker.out)
}

struct Walker<'a> {
    ctx: &'a Ctx,
    max_depth: usize,
    keep: &'a dyn Fn(&Path) -> bool,
    probs: &'a mut Problems,
    out: Vec<Found>,
}

impl Walker<'_> {
    fn walk(&mut self, dir: &Path, dst: &str, depth: usize) {
        if self.ctx.is_cancelled() {
            return;
        }
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) => {
                self.ctx.log(format!("cannot list {}: {e}", dir.display()));
                self.probs.record_io(dir, &e);
                return;
            }
        };
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(e) => {
                    self.probs.record_io(dir, &e);
                    continue;
                }
            };
            let path = ent.path();
            let child_dst = format!("{dst}/{}", ent.file_name().to_string_lossy());
            let ft = match ent.file_type() {
                Ok(t) => t,
                Err(e) => {
                    self.probs.record_io(&path, &e);
                    continue;
                }
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth < self.max_depth {
                    self.walk(&path, &child_dst, depth + 1);
                }
                continue;
            }
            if !ft.is_file() || !(self.keep)(&path) {
                continue;
            }
            // From the directory listing: works even for files we cannot open.
            match ent.metadata() {
                Ok(m) => self.out.push(Found {
                    src: path,
                    dst: child_dst,
                    bytes: m.len(),
                    modified: m.modified().ok(),
                }),
                Err(e) => self.probs.record_io(&path, &e),
            }
        }
    }
}

/// Which files to copy. Files over `max_bytes` are skipped (a truncated dump is useless),
/// then the newest `newest` of the rest are kept, while their sum stays under `total_bytes`.
#[derive(Debug, Clone, Copy, Default)]
struct Select {
    newest: Option<usize>,
    max_bytes: Option<u64>,
    total_bytes: Option<u64>,
}

#[derive(Debug, Default)]
struct Plan {
    /// Newest first.
    copy: Vec<Found>,
    skip: Vec<(Found, String)>,
}

fn select(mut found: Vec<Found>, s: Select) -> Plan {
    // Newest first (unknown mtimes last), ties by path for a stable order.
    found.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.src.cmp(&b.src)));
    let mut plan = Plan::default();
    let mut total = 0u64;
    for f in found {
        if let Some(max) = s.max_bytes
            && f.bytes > max
        {
            let why = format!(
                "not copied: {} is over the {} per-file cap",
                human(f.bytes),
                human(max)
            );
            plan.skip.push((f, why));
            continue;
        }
        if let Some(n) = s.newest
            && plan.copy.len() >= n
        {
            plan.skip
                .push((f, format!("not copied: not among the newest {n}")));
            continue;
        }
        if let Some(t) = s.total_bytes
            && total.saturating_add(f.bytes) > t
        {
            let why = format!("not copied: total size cap of {} reached", human(t));
            plan.skip.push((f, why));
            continue;
        }
        total += f.bytes;
        plan.copy.push(f);
    }
    plan
}

#[derive(Debug, Default)]
struct Outcome {
    entries: Vec<FileInventoryEntry>,
    copied: usize,
    bytes: u64,
    skipped: usize,
    failed: usize,
}

impl Outcome {
    fn summary(&self, area: &str) -> String {
        let mut s = format!("{area}: {} copied ({})", self.copied, human(self.bytes));
        if self.skipped > 0 {
            s.push_str(&format!(", {} skipped by size/count caps", self.skipped));
        }
        if self.failed > 0 {
            s.push_str(&format!(", {} could not be read", self.failed));
        }
        s
    }
}

/// Copy the planned files; one inventory entry per file (copied, skipped or failed).
fn execute(ctx: &Ctx, plan: Plan, limits: CopyLimits, probs: &mut Problems) -> Outcome {
    let mut out = Outcome::default();
    for f in plan.copy {
        if ctx.is_cancelled() {
            out.entries
                .push(f.entry(None, "not copied: run is shutting down"));
            out.skipped += 1;
            continue;
        }
        match ctx.copy_capped(&f.src, &f.dst, limits) {
            Ok(c) => {
                let note = if c.truncated {
                    format!(
                        "truncated: kept the {} {} of {}",
                        if limits.tail { "last" } else { "first" },
                        human(c.copied_bytes),
                        human(c.source_bytes)
                    )
                } else {
                    String::new()
                };
                out.bytes += c.copied_bytes;
                out.copied += 1;
                let mut e = f.entry(Some(c.rel), note);
                e.bytes = c.source_bytes;
                out.entries.push(e);
            }
            Err(e) => {
                let why = error_io(&e)
                    .map(|io| io.to_string())
                    .unwrap_or_else(|| format!("{e:#}"));
                probs.record_any(&f.src, &e);
                out.entries
                    .push(f.entry(None, format!("copy failed: {why}")));
                out.failed += 1;
            }
        }
    }
    for (f, why) in plan.skip {
        out.entries.push(f.entry(None, why));
        out.skipped += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Error classification → warnings
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoKind {
    Missing,
    Denied,
    Locked,
    Other,
}

fn io_kind(e: &io::Error) -> IoKind {
    // ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ACCESS_DENIED,
    // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION.
    match e.raw_os_error() {
        Some(2 | 3) => IoKind::Missing,
        Some(5) => IoKind::Denied,
        Some(32 | 33) => IoKind::Locked,
        _ => match e.kind() {
            io::ErrorKind::NotFound => IoKind::Missing,
            io::ErrorKind::PermissionDenied => IoKind::Denied,
            _ => IoKind::Other,
        },
    }
}

fn error_io(e: &anyhow::Error) -> Option<&io::Error> {
    e.chain().find_map(|c| c.downcast_ref::<io::Error>())
}

/// Problems of one area, turned into at most one warning per kind.
#[derive(Debug, Default)]
struct Problems {
    denied: Vec<String>,
    locked: Vec<String>,
    other: Vec<String>,
}

impl Problems {
    fn len(&self) -> usize {
        self.denied.len() + self.locked.len() + self.other.len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn record_io(&mut self, path: &Path, e: &io::Error) {
        let item = format!("{} ({e})", path.display());
        match io_kind(e) {
            IoKind::Denied => self.denied.push(item),
            IoKind::Locked => self.locked.push(item),
            IoKind::Missing => self
                .other
                .push(format!("{} (vanished: {e})", path.display())),
            IoKind::Other => self.other.push(item),
        }
    }

    fn record_any(&mut self, path: &Path, e: &anyhow::Error) {
        match error_io(e) {
            Some(io) => self.record_io(path, io),
            None => self.other.push(format!("{} ({e:#})", path.display())),
        }
    }

    fn report(&self, area: &str, ctx: &Ctx, r: &mut CollectorReport) {
        if let Some(first) = self.denied.first() {
            let hint = if ctx.elevated {
                ""
            } else {
                " (not running as administrator)"
            };
            r.warn(format!(
                "{area}: access denied to {} item(s){hint}, e.g. {first}",
                self.denied.len()
            ));
        }
        if let Some(first) = self.locked.first() {
            r.warn(format!(
                "{area}: {} file(s) locked by another process, e.g. {first}",
                self.locked.len()
            ));
        }
        if let Some(first) = self.other.first() {
            r.warn(format!(
                "{area}: {} item(s) could not be read, e.g. {first}",
                self.other.len()
            ));
        }
        for item in self.denied.iter().chain(&self.locked).chain(&self.other) {
            ctx.log(format!("{area}: problem: {item}"));
        }
    }
}

fn human(b: u64) -> String {
    const KB: u64 = 1024;
    match b {
        b if b >= GB => format!("{:.1} GB", b as f64 / GB as f64),
        b if b >= MB => format!("{:.1} MB", b as f64 / MB as f64),
        b if b >= KB => format!("{:.1} KB", b as f64 / KB as f64),
        b => format!("{b} B"),
    }
}

// ---------------------------------------------------------------------------------------------
// Tests: a fake offline Windows root in a temp dir
// ---------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;
    use crate::ctx::{Flags, Settings, Since};
    use crate::target::{Detection, Target};

    /// Small caps with the same shape as the real ones.
    const TEST_CAPS: Caps = Caps {
        lkr_newest: 10,
        lkr_max_bytes: 1000,
        wer_dump_newest: 20,
        wer_dump_max_bytes: 1000,
        wer_small_max_bytes: 100,
        wer_small_total_bytes: 10_000,
        crashdumps_newest: 20,
        crashdumps_max_bytes: 1000,
        setupapi_max_bytes: 1000,
        cbs_max_bytes: 50,
        dism_max_bytes: 20,
        full_dump_free_margin: 0,
    };

    struct Fixture {
        base: PathBuf,
        root: PathBuf,
        ctx: Ctx,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn fixture(name: &str, flags: Flags) -> Fixture {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!(
            "crashlogs-files-{name}-{}-{nanos}",
            std::process::id()
        ));
        let root = base.join("root");
        fs::create_dir_all(&root).unwrap();
        let target = Target::Offline { root: root.clone() };
        let ctx = Ctx::new(Settings {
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
            flags,
            staging: base.join("staging"),
            elevated: false,
            winpe: false,
            hostname: "TEST".into(),
            host_windows_dir: crate::target::host_windows_dir(),
            host_system32: crate::target::host_system32(),
        })
        .unwrap();
        Fixture { base, root, ctx }
    }

    /// Create `root\rel` with `bytes` bytes, last modified `age_secs` ago.
    fn file(root: &Path, rel: &str, bytes: usize, age_secs: u64) -> PathBuf {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, vec![b'x'; bytes]).unwrap();
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
            .unwrap();
        p
    }

    fn staged(fx: &Fixture, rel: &str) -> bool {
        fx.ctx.staging.join(rel.replace('/', "\\")).is_file()
    }

    fn inventory(fx: &Fixture, rel: &str) -> Vec<FileInventoryEntry> {
        let text = fs::read_to_string(fx.ctx.staging.join(rel.replace('/', "\\"))).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn entry<'a>(inv: &'a [FileInventoryEntry], suffix: &str) -> &'a FileInventoryEntry {
        inv.iter()
            .find(|e| e.source.ends_with(suffix))
            .unwrap_or_else(|| panic!("{suffix} not in inventory: {inv:#?}"))
    }

    #[test]
    fn default_caps_match_plan() {
        let c = Caps::DEFAULT;
        assert_eq!((c.lkr_newest, c.lkr_max_bytes), (10, 512 * MB));
        assert_eq!((c.wer_dump_newest, c.wer_dump_max_bytes), (20, 256 * MB));
        assert_eq!(
            (c.crashdumps_newest, c.crashdumps_max_bytes),
            (20, 256 * MB)
        );
        assert_eq!((c.cbs_max_bytes, c.dism_max_bytes), (50 * MB, 20 * MB));
        let names: Vec<&str> = collectors().iter().map(|c| c.name()).collect();
        let mut dedup = names.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(names.len(), dedup.len(), "{names:?}");
    }

    #[test]
    fn crash_dumps_offline() {
        let fx = fixture("dumps", Flags::default());
        let r = &fx.root;
        file(r, r"Windows\Minidump\120126-1.dmp", 100, 100);
        file(r, r"Windows\Minidump\120226-2.dmp", 200, 50);
        file(r, r"Windows\Minidump\readme.txt", 10, 10);
        file(r, r"Windows\MEMORY.DMP", 5000, 30);
        for i in 0..12u64 {
            // w0 newest ... w11 oldest
            file(
                r,
                &format!(r"Windows\LiveKernelReports\WATCHDOG\w{i}.dmp"),
                100,
                1000 + i * 10,
            );
        }
        // Newest of all, but over the per-file cap.
        file(r, r"Windows\LiveKernelReports\USBHUB3\big.dmp", 2000, 1);

        let ctx = fx.ctx.scoped(CRASH_DUMPS);
        let rep = CrashDumps { caps: TEST_CAPS }.run(&ctx).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

        assert!(staged(&fx, "dumps/minidump/120126-1.dmp"));
        assert!(staged(&fx, "dumps/minidump/120226-2.dmp"));
        assert!(!staged(&fx, "dumps/minidump/readme.txt"));
        assert!(
            !staged(&fx, MEMORY_DMP),
            "MEMORY.DMP copied without the flag"
        );
        for i in 0..10 {
            assert!(
                staged(&fx, &format!("dumps/LiveKernelReports/WATCHDOG/w{i}.dmp")),
                "w{i}"
            );
        }
        assert!(!staged(&fx, "dumps/LiveKernelReports/WATCHDOG/w10.dmp"));
        assert!(!staged(&fx, "dumps/LiveKernelReports/WATCHDOG/w11.dmp"));
        assert!(!staged(&fx, "dumps/LiveKernelReports/USBHUB3/big.dmp"));

        let inv = inventory(&fx, DUMP_INVENTORY_JSON);
        assert_eq!(inv.len(), 2 + 1 + 13, "{inv:#?}");
        let mem = entry(&inv, r"Windows\MEMORY.DMP");
        assert_eq!((mem.bytes, mem.copied_to.as_deref()), (5000, None));
        assert!(mem.note.contains("--include-full-dump"), "{}", mem.note);
        assert!(!mem.modified.is_empty());
        let big = entry(&inv, r"USBHUB3\big.dmp");
        assert!(
            big.copied_to.is_none() && big.note.contains("cap"),
            "{big:?}"
        );
        assert_eq!(big.bytes, 2000);
        let old = entry(&inv, r"WATCHDOG\w11.dmp");
        assert!(
            old.copied_to.is_none() && old.note.contains("newest 10"),
            "{old:?}"
        );
        let w0 = entry(&inv, r"WATCHDOG\w0.dmp");
        assert_eq!(
            w0.copied_to.as_deref(),
            Some("dumps/LiveKernelReports/WATCHDOG/w0.dmp")
        );
        assert!(w0.note.is_empty());
        let md = entry(&inv, "120226-2.dmp");
        assert_eq!(md.copied_to.as_deref(), Some("dumps/minidump/120226-2.dmp"));

        let files = fx.ctx.files_of(CRASH_DUMPS);
        assert!(
            files.iter().any(|f| f.path == DUMP_INVENTORY_JSON),
            "{files:?}"
        );
        assert_eq!(files.len(), 2 + 10 + 1, "{files:?}");
    }

    #[test]
    fn locked_file_is_a_warning_not_a_failure() {
        let fx = fixture("locked", Flags::default());
        file(&fx.root, r"Windows\Minidump\ok.dmp", 10, 20);
        let locked = file(&fx.root, r"Windows\Minidump\locked.dmp", 10, 10);
        // No sharing at all: even FILE_SHARE_READ|WRITE|DELETE opens fail.
        let _hold: File = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let rep = CrashDumps { caps: TEST_CAPS }
            .run(&fx.ctx.scoped(CRASH_DUMPS))
            .unwrap();
        assert_eq!(rep.warnings.len(), 1, "{:?}", rep.warnings);
        assert!(rep.warnings[0].contains("locked"), "{:?}", rep.warnings);
        assert!(staged(&fx, "dumps/minidump/ok.dmp"));
        let inv = inventory(&fx, DUMP_INVENTORY_JSON);
        let e = entry(&inv, "locked.dmp");
        assert!(
            e.copied_to.is_none() && e.note.starts_with("copy failed"),
            "{e:?}"
        );
    }

    #[test]
    fn wer_reports_and_profiles_offline() {
        let fx = fixture("wer", Flags::default());
        let r = &fx.root;
        let wer = r"ProgramData\Microsoft\Windows\WER";
        file(
            r,
            &format!(r"{wer}\ReportArchive\AppCrash_a_1\Report.wer"),
            50,
            500,
        );
        file(
            r,
            &format!(r"{wer}\ReportArchive\AppCrash_a_1\big.txt"),
            500,
            500,
        );
        file(
            r,
            &format!(r"{wer}\ReportQueue\Kernel_1\Report.wer"),
            40,
            400,
        );
        // 22 dumps across both folders: q0..q9 newest, then a0..a11.
        for i in 0..10u64 {
            file(
                r,
                &format!(r"{wer}\ReportQueue\Kernel_1\q{i}.mdmp"),
                100,
                1000 + i,
            );
        }
        for i in 0..12u64 {
            file(
                r,
                &format!(r"{wer}\ReportArchive\AppCrash_a_1\a{i}.hdmp"),
                100,
                2000 + i,
            );
        }
        file(
            r,
            &format!(r"{wer}\ReportArchive\AppCrash_a_1\huge.dmp"),
            5000,
            1,
        );

        let cd = r"AppData\Local\CrashDumps";
        for i in 0..22u64 {
            file(r, &format!(r"Users\Bob\{cd}\app.exe.{i}.dmp"), 100, 100 + i);
        }
        file(r, &format!(r"Users\Bob\{cd}\huge.dmp"), 5000, 1);
        file(r, &format!(r"Users\Public\{cd}\p.dmp"), 10, 1);
        file(r, &format!(r"Users\Default\{cd}\d.dmp"), 10, 1);
        file(r, &format!(r"Users\All Users\{cd}\au.dmp"), 10, 1);
        fs::create_dir_all(r.join(r"Users\Alice")).unwrap(); // no CrashDumps
        file(
            r,
            &format!(r"Windows\System32\config\systemprofile\{cd}\svc.dmp"),
            10,
            1,
        );

        let rep = Wer { caps: TEST_CAPS }.run(&fx.ctx.scoped(WER)).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);

        // Report files: small ones copied, oversize non-dump skipped.
        assert!(staged(&fx, "wer/ReportArchive/AppCrash_a_1/Report.wer"));
        assert!(staged(&fx, "wer/ReportQueue/Kernel_1/Report.wer"));
        assert!(!staged(&fx, "wer/ReportArchive/AppCrash_a_1/big.txt"));
        // Dumps: newest 20 of both folders together, oversize skipped.
        for i in 0..10 {
            assert!(
                staged(&fx, &format!("wer/ReportQueue/Kernel_1/q{i}.mdmp")),
                "q{i}"
            );
            assert!(
                staged(&fx, &format!("wer/ReportArchive/AppCrash_a_1/a{i}.hdmp")),
                "a{i}"
            );
        }
        assert!(!staged(&fx, "wer/ReportArchive/AppCrash_a_1/a10.hdmp"));
        assert!(!staged(&fx, "wer/ReportArchive/AppCrash_a_1/a11.hdmp"));
        assert!(!staged(&fx, "wer/ReportArchive/AppCrash_a_1/huge.dmp"));

        // Profiles: Bob newest 20, oversize skipped; template profiles ignored.
        for i in 0..20 {
            assert!(
                staged(&fx, &format!("wer/CrashDumps/Bob/app.exe.{i}.dmp")),
                "{i}"
            );
        }
        assert!(!staged(&fx, "wer/CrashDumps/Bob/app.exe.20.dmp"));
        assert!(!staged(&fx, "wer/CrashDumps/Bob/app.exe.21.dmp"));
        assert!(!staged(&fx, "wer/CrashDumps/Bob/huge.dmp"));
        assert!(staged(&fx, "wer/CrashDumps/systemprofile/svc.dmp"));
        for skipped in ["Public", "Default", "All Users"] {
            assert!(
                !fx.ctx
                    .staging
                    .join(format!(r"wer\CrashDumps\{skipped}"))
                    .exists(),
                "{skipped} profile was collected"
            );
        }

        let inv = inventory(&fx, WER_DUMP_INVENTORY_JSON);
        // 23 report dumps + 23 of Bob + svc; no small files, nothing from skipped profiles.
        assert_eq!(inv.len(), 23 + 23 + 1, "{inv:#?}");
        assert!(!inv.iter().any(|e| e.source.contains(r"\Public\")
            || e.source.contains(r"\Default\")
            || e.source.contains(r"\All Users\")
            || e.source.ends_with("Report.wer")));
        let huge = entry(&inv, r"Bob\AppData\Local\CrashDumps\huge.dmp");
        assert!(
            huge.copied_to.is_none() && huge.note.contains("cap"),
            "{huge:?}"
        );
        let old = entry(&inv, "app.exe.21.dmp");
        assert!(old.note.contains("newest 20"), "{old:?}");
        assert_eq!(
            inv.iter().filter(|e| e.copied_to.is_some()).count(),
            20 + 20 + 1
        );
    }

    #[test]
    fn empty_root_gives_notes_only() {
        let fx = fixture("empty", Flags::default());
        for c in collectors() {
            let ctx = fx.ctx.scoped(c.name());
            if c.applies(&ctx) != Applicability::Yes {
                continue;
            }
            let rep = c.run(&ctx).unwrap();
            assert!(rep.warnings.is_empty(), "{}: {:?}", c.name(), rep.warnings);
            assert!(!rep.notes.is_empty(), "{}", c.name());
        }
        assert!(inventory(&fx, DUMP_INVENTORY_JSON).is_empty());
        assert!(inventory(&fx, WER_DUMP_INVENTORY_JSON).is_empty());
    }

    #[test]
    fn logs_are_tailed() {
        let fx = fixture("logs", Flags::default());
        let cbs = fx.root.join(r"Windows\Logs\CBS\CBS.log");
        fs::create_dir_all(cbs.parent().unwrap()).unwrap();
        let text: String = (0..200)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        fs::write(&cbs, &text).unwrap();
        fs::create_dir_all(fx.root.join(r"Windows\INF")).unwrap();
        fs::write(fx.root.join(r"Windows\INF\setupapi.dev.log"), "dev log").unwrap();

        let rep = Logs { caps: TEST_CAPS }.run(&fx.ctx.scoped(LOGS)).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        let got = fs::read_to_string(fx.ctx.staging.join(r"logs\CBS.log")).unwrap();
        assert_eq!(got, text[150..]);
        let dev = fs::read_to_string(fx.ctx.staging.join(r"logs\setupapi.dev.log")).unwrap();
        assert_eq!(dev, "dev log");
        assert!(!staged(&fx, DISM_LOG));
        assert!(
            rep.notes
                .iter()
                .any(|n| n.contains("dism.log") && n.contains("not present"))
        );
        assert!(
            rep.notes
                .iter()
                .any(|n| n.contains("CBS.log") && n.contains("last"))
        );
    }

    #[test]
    fn full_memory_dump_only_with_flag() {
        let off = fixture("nofull", Flags::default());
        let c = FullMemoryDump { caps: TEST_CAPS };
        assert!(matches!(c.applies(&off.ctx), Applicability::Skip(_)));

        let flags = Flags {
            include_full_dump: true,
            ..Flags::default()
        };
        let fx = fixture("full", flags);
        file(&fx.root, r"Windows\MEMORY.DMP", 3000, 5);
        assert_eq!(c.applies(&fx.ctx), Applicability::Yes);
        let rep = c.run(&fx.ctx.scoped(FULL_MEMORY_DUMP)).unwrap();
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_eq!(
            fs::metadata(fx.ctx.staging.join(r"dumps\MEMORY.DMP"))
                .unwrap()
                .len(),
            3000
        );
        // The dump inventory still lists it (metadata), pointing at the other collector.
        CrashDumps { caps: TEST_CAPS }
            .run(&fx.ctx.scoped(CRASH_DUMPS))
            .unwrap();
        let inv = inventory(&fx, DUMP_INVENTORY_JSON);
        assert!(entry(&inv, "MEMORY.DMP").note.contains(FULL_MEMORY_DUMP));
    }

    #[test]
    fn select_order_and_caps() {
        let now = SystemTime::now();
        let mk = |name: &str, bytes: u64, age: u64| Found {
            src: PathBuf::from(name),
            dst: name.into(),
            bytes,
            modified: Some(now - Duration::from_secs(age)),
        };
        let plan = select(
            vec![
                mk("old", 10, 30),
                mk("big", 99, 1),
                mk("new", 10, 2),
                mk("mid", 10, 10),
            ],
            Select {
                newest: Some(2),
                max_bytes: Some(50),
                total_bytes: None,
            },
        );
        let copy: Vec<_> = plan.copy.iter().map(|f| f.dst.as_str()).collect();
        assert_eq!(copy, ["new", "mid"]);
        assert_eq!(plan.skip.len(), 2);
        let plan = select(
            vec![mk("a", 40, 1), mk("b", 40, 2), mk("c", 10, 3)],
            Select {
                total_bytes: Some(60),
                ..Select::default()
            },
        );
        let copy: Vec<_> = plan.copy.iter().map(|f| f.dst.as_str()).collect();
        assert_eq!(copy, ["a", "c"]);
    }
}
