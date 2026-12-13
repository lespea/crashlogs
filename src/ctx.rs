//! `Ctx`: everything a collector needs (target, options, staging dir, log) plus the shared
//! helpers for running commands, copying files and writing outputs.
//!
//! A `Ctx` is cheap to clone (an `Arc` plus a scope name). The runner hands every collector a
//! copy scoped to the collector's name: log lines are tagged with it and every path obtained
//! through [`Ctx::path`] / [`Ctx::dir`] (and therefore every helper below) is attributed to
//! it in the manifest.
//!
//! Disk safety: once a scope is handed off to the archive writer ([`Ctx::hand_off`]) or the
//! whole staging is sealed ([`Ctx::seal_all`]), writes are refused; copies run in chunks
//! that stop on cancel/seal and respect a staging byte budget plus a free-space reserve.
//! [`Ctx::scratch_dir`] gives temp dirs outside staging (never archived).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Deref;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use jiff::{SignedDuration, Timestamp, Unit};
use serde::Serialize;

use crate::model::{COLLECTOR_LOG, FileEntry};
use crate::target::{Detection, Target};

/// Command-line switches that change what is collected.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Flags {
    pub include_full_dump: bool,
    pub include_security: bool,
    pub deep: bool,
}

/// Read-only run settings, reachable from a `Ctx` through `Deref` (`ctx.target`, `ctx.days`, ...).
#[derive(Debug, Clone)]
pub struct Settings {
    pub target: Target,
    pub detection: Detection,
    /// `--days`.
    pub days: u32,
    /// Time window derived from `days`.
    pub since: Since,
    pub flags: Flags,
    /// Root of the staging dir (= archive root).
    pub staging: PathBuf,
    /// Running elevated (admin). WinPE always is.
    pub elevated: bool,
    /// Running inside WinPE/WinRE.
    pub winpe: bool,
    /// Computer name of the machine running the tool.
    pub hostname: String,
    /// Windows / System32 of the *running* OS: run tools from here, read data from `target`.
    pub host_windows_dir: PathBuf,
    pub host_system32: PathBuf,
}

struct Inner {
    settings: Settings,
    log_file: Mutex<Option<File>>,
    log_lines: Mutex<Vec<String>>,
    /// scope → archive-relative paths handed out by `path()` (files) / `dir()` (ending in `/`).
    outputs: Mutex<BTreeMap<String, BTreeSet<String>>>,
    cancelled: AtomicBool,
    /// Scopes whose files were handed to the archive writer: no more writes.
    sealed: Mutex<HashSet<String>>,
    /// Whole staging sealed (manifest written): no more writes from any scope.
    sealed_all: AtomicBool,
    /// scope → rel → bytes, as handed to the archive writer (the files may be gone since).
    handed: Mutex<BTreeMap<String, BTreeMap<String, u64>>>,
    /// rel → note for the manifest (`truncated: ...`, `possibly incomplete: ...`).
    file_notes: Mutex<BTreeMap<String, String>>,
    budget: Mutex<Budget>,
    /// Where the archive goes plus the fallback output dirs (set by main; see
    /// [`Ctx::set_output_dirs`]).
    output_dirs: Mutex<Vec<PathBuf>>,
}

/// Staging byte accounting. Counts bytes written through the helpers (`copy_*`, `write_*`)
/// that are still in staging; the archive writer reports deletions via
/// [`Ctx::staging_removed`]. Files written by external tools into a `path()` are not counted
/// (the free-space reserve check still protects the volume).
#[derive(Debug)]
struct Budget {
    limit: u64,
    reserve: u64,
    used: u64,
    peak: u64,
    files: HashMap<String, u64>,
}

/// Default staging budget cap (min with 25% of the free space).
pub const DEFAULT_STAGING_BUDGET: u64 = 4 * GB;
/// Free space always left on the staging volume: min(1 GiB, 5% of the volume).
pub const MAX_FREE_RESERVE: u64 = GB;
/// Copy chunk size; cancellation and sealing are checked per chunk.
pub const COPY_CHUNK: usize = 1 << 20;
pub const GB: u64 = 1024 * 1024 * 1024;

/// Error returned (inside `anyhow::Error`) when a copy is refused for lack of staging space.
/// Its text starts with "skipped: staging budget exhausted". See [`is_budget_exhausted`].
#[derive(Debug, Clone)]
pub struct BudgetExhausted(pub String);

impl std::fmt::Display for BudgetExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "skipped: staging budget exhausted ({})", self.0)
    }
}

impl std::error::Error for BudgetExhausted {}

/// Was this copy refused because the staging budget / free-space reserve is exhausted?
pub fn is_budget_exhausted(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<BudgetExhausted>())
}

/// (free, total) bytes of the volume holding `path`.
pub fn free_space(path: &Path) -> Option<(u64, u64)> {
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::HSTRING;
    let mut free = 0u64;
    let mut total = 0u64;
    // SAFETY: the out-pointers reference live locals; the string outlives the call.
    unsafe {
        GetDiskFreeSpaceExW(
            &HSTRING::from(path),
            Some(&mut free),
            Some(&mut total),
            None,
        )
    }
    .ok()?;
    Some((free, total))
}

/// Human-readable size (`1.5 GiB`, `20.0 MiB`, `512 B`).
pub fn human_bytes(b: u64) -> String {
    const U: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if b < 1024 {
        return format!("{b} B");
    }
    let mut v = b as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    format!("{v:.1} {}", U[i])
}

/// Shared context handed to every collector. `Send + Sync + Clone`.
#[derive(Clone)]
pub struct Ctx {
    inner: Arc<Inner>,
    scope: &'static str,
}

// Collectors share a Ctx across threads: keep it Send + Sync (compile-time check).
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Ctx>();
};

impl Deref for Ctx {
    type Target = Settings;
    fn deref(&self) -> &Settings {
        &self.inner.settings
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Ctx {
    /// Creates the staging dir and opens `collector.log` in it.
    pub fn new(settings: Settings) -> Result<Ctx> {
        fs::create_dir_all(&settings.staging)
            .with_context(|| format!("creating staging dir {}", settings.staging.display()))?;
        let log_path = settings.staging.join(COLLECTOR_LOG);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .with_context(|| format!("creating {}", log_path.display()))?;
        let (limit, reserve) = default_budget(&settings.staging);
        Ok(Ctx {
            inner: Arc::new(Inner {
                settings,
                log_file: Mutex::new(Some(file)),
                log_lines: Mutex::new(Vec::new()),
                outputs: Mutex::new(BTreeMap::new()),
                cancelled: AtomicBool::new(false),
                sealed: Mutex::new(HashSet::new()),
                sealed_all: AtomicBool::new(false),
                handed: Mutex::new(BTreeMap::new()),
                file_notes: Mutex::new(BTreeMap::new()),
                budget: Mutex::new(Budget {
                    limit,
                    reserve,
                    used: 0,
                    peak: 0,
                    files: HashMap::new(),
                }),
                output_dirs: Mutex::new(Vec::new()),
            }),
            scope: "main",
        })
    }

    /// main.rs: the chosen output dir first, then the fallback output locations. Read by
    /// collectors that look for files crashlogs wrote on earlier runs (`*-stress.txt`).
    pub fn set_output_dirs(&self, dirs: Vec<PathBuf>) {
        *lock(&self.inner.output_dirs) = dirs;
    }

    /// See [`Ctx::set_output_dirs`]; empty unless main set it.
    pub fn output_dirs(&self) -> Vec<PathBuf> {
        lock(&self.inner.output_dirs).clone()
    }

    /// A copy of this context whose logs and outputs are attributed to `scope`.
    pub fn scoped(&self, scope: &'static str) -> Ctx {
        Ctx {
            inner: Arc::clone(&self.inner),
            scope,
        }
    }

    pub fn scope(&self) -> &'static str {
        self.scope
    }

    // ---- log ------------------------------------------------------------------------------

    /// Append `<time> [<scope>] <msg>` to collector.log (and the in-memory copy).
    pub fn log(&self, msg: impl AsRef<str>) {
        let line = format!("{} [{}] {}", now_rfc3339(), self.scope, msg.as_ref());
        if let Some(f) = lock(&self.inner.log_file).as_mut() {
            let _ = writeln!(f, "{line}");
        }
        lock(&self.inner.log_lines).push(line);
    }

    /// All log lines so far (every scope).
    pub fn log_lines(&self) -> Vec<String> {
        lock(&self.inner.log_lines).clone()
    }

    /// Flush and close collector.log; later `log()` calls only go to memory.
    pub fn close_log(&self) {
        if let Some(mut f) = lock(&self.inner.log_file).take() {
            let _ = f.flush();
        }
    }

    // ---- cancellation -----------------------------------------------------------------------

    /// True once the run has moved on to archiving: abandon work. `run_cmd` refuses to start
    /// and kills running commands; long loops in collectors should check this too.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Relaxed)
    }

    /// Called by main before archiving.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::Relaxed);
    }

    // ---- sealing ---------------------------------------------------------------------------------

    /// No more writes for `scope`: `path`/`dir`/`scratch_dir` return `Err` and running copies
    /// stop at the next chunk. Used once a collector's files went to the archive writer.
    pub fn seal_scope(&self, scope: &str) {
        lock(&self.inner.sealed).insert(scope.to_string());
    }

    /// No more writes for any scope (after manifest.json is written).
    pub fn seal_all(&self) {
        self.inner.sealed_all.store(true, Ordering::Relaxed);
    }

    /// Is this Ctx's scope sealed (or the whole staging)?
    pub fn is_sealed(&self) -> bool {
        self.inner.sealed_all.load(Ordering::Relaxed)
            || lock(&self.inner.sealed).contains(self.scope)
    }

    fn check_writable(&self) -> Result<()> {
        if self.inner.sealed_all.load(Ordering::Relaxed) {
            bail!(
                "[{}] staging is sealed: the archive is being finalized, no more writes",
                self.scope
            );
        }
        if lock(&self.inner.sealed).contains(self.scope) {
            bail!(
                "[{}] this collector's files were already handed to the archive writer; no more writes",
                self.scope
            );
        }
        Ok(())
    }

    /// Seal `scope` and return its files (as [`Ctx::files_of`]), remembering them so that
    /// `files_of` still lists them after the archive writer deleted them from staging.
    pub fn hand_off(&self, scope: &str) -> Vec<FileEntry> {
        self.seal_scope(scope);
        let files = self.files_of(scope);
        let mut handed = lock(&self.inner.handed);
        let rec = handed.entry(scope.to_string()).or_default();
        for f in &files {
            rec.insert(f.path.clone(), f.bytes);
        }
        files
    }

    /// Attach a note to a staged file for the manifest (shown by `files_of`).
    pub fn note_file(&self, rel: &str, note: impl Into<String>) {
        lock(&self.inner.file_notes).insert(rel.to_string(), note.into());
    }

    // ---- staging budget ----------------------------------------------------------------------

    /// Override the staging byte budget (`--max-bytes`).
    pub fn set_staging_budget(&self, bytes: u64) {
        lock(&self.inner.budget).limit = bytes;
    }

    /// Staging byte budget (bytes present in staging at once).
    pub fn staging_budget(&self) -> u64 {
        lock(&self.inner.budget).limit
    }

    /// Free space every copy leaves on the staging volume.
    pub fn free_reserve(&self) -> u64 {
        lock(&self.inner.budget).reserve
    }

    /// Budgeted bytes currently in staging, and the peak so far.
    pub fn staged_bytes(&self) -> (u64, u64) {
        let b = lock(&self.inner.budget);
        (b.used, b.peak)
    }

    /// The archive writer deleted `rel` from staging: give its bytes back to the budget.
    pub fn staging_removed(&self, rel: &str) {
        let mut b = lock(&self.inner.budget);
        if let Some(n) = b.files.remove(rel) {
            b.used = b.used.saturating_sub(n);
        }
    }

    /// Reserve `n` bytes for a copy, or explain why there is no room.
    fn reserve_bytes(&self, n: u64) -> std::result::Result<(), BudgetExhausted> {
        let reserve = lock(&self.inner.budget).reserve;
        if let Some((free, _)) = free_space(&self.staging)
            && free < n.saturating_add(reserve)
        {
            return Err(BudgetExhausted(format!(
                "staging volume has {} free, {} needed plus a {} reserve",
                human_bytes(free),
                human_bytes(n),
                human_bytes(reserve)
            )));
        }
        let mut b = lock(&self.inner.budget);
        if b.used.saturating_add(n) > b.limit {
            return Err(BudgetExhausted(format!(
                "{} needed, {} of the {} budget in use",
                human_bytes(n),
                human_bytes(b.used),
                human_bytes(b.limit)
            )));
        }
        b.used += n;
        b.peak = b.peak.max(b.used);
        Ok(())
    }

    /// Turn a reservation of `reserved` bytes into the real size of `rel` (0 = release only).
    fn commit_bytes(&self, rel: Option<&str>, reserved: u64, actual: u64) {
        let mut b = lock(&self.inner.budget);
        b.used = b.used.saturating_sub(reserved);
        if let Some(rel) = rel {
            if let Some(old) = b.files.insert(rel.to_string(), actual) {
                b.used = b.used.saturating_sub(old);
            }
            b.used += actual;
        }
        b.peak = b.peak.max(b.used);
    }

    // ---- scratch -------------------------------------------------------------------------------

    /// Root of the per-run scratch area: `<staging>.scratch`, a SIBLING of staging (never
    /// archived), removed by [`Ctx::remove_scratch`] at the end of the run.
    pub fn scratch_root(&self) -> PathBuf {
        let name = self
            .staging
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "crashlogs".into());
        self.staging.with_file_name(format!("{name}.scratch"))
    }

    /// A private scratch directory `<scratch_root>\<name>` (created), for temporary files that
    /// must not end up in the archive (e.g. hive copies to load). Refused once sealed.
    pub fn scratch_dir(&self, name: &str) -> Result<PathBuf> {
        self.check_writable()?;
        let rel = normalize_rel(name)?;
        let p = self.scratch_root().join(rel.replace('/', "\\"));
        fs::create_dir_all(&p).with_context(|| format!("creating {}", p.display()))?;
        Ok(p)
    }

    /// Delete the scratch area (main, at the end). Best effort.
    pub fn remove_scratch(&self) {
        let root = self.scratch_root();
        if root.exists()
            && let Err(e) = fs::remove_dir_all(&root)
        {
            self.log(format!("could not remove scratch {}: {e}", root.display()));
        }
    }

    // ---- staging paths ------------------------------------------------------------------------

    /// Staging path for an archive-relative path like `events/raw/System.evtx`; creates the
    /// parent dirs and records the file as an output of this scope. `/` or `\` separators;
    /// `..`, absolute paths and characters invalid in file names are rejected/replaced.
    /// `Err` once this scope is sealed (its files were handed to the archive writer).
    pub fn path(&self, rel: &str) -> Result<PathBuf> {
        self.check_writable()?;
        let rel = normalize_rel(rel)?;
        let p = self.staging.join(rel.replace('/', "\\"));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        self.record_output(rel);
        Ok(p)
    }

    /// Like [`Ctx::path`] for a directory: creates it; every file later found below it is
    /// attributed to this scope (for tools that write into a directory themselves), except
    /// files another scope got through `path()`. Use a directory of your own.
    pub fn dir(&self, rel: &str) -> Result<PathBuf> {
        self.check_writable()?;
        let rel = normalize_rel(rel)?;
        let p = self.staging.join(rel.replace('/', "\\"));
        fs::create_dir_all(&p).with_context(|| format!("creating {}", p.display()))?;
        self.record_output(format!("{rel}/"));
        Ok(p)
    }

    fn record_output(&self, rel: String) {
        lock(&self.inner.outputs)
            .entry(self.scope.to_string())
            .or_default()
            .insert(rel);
    }

    /// Files (with sizes) attributed to `scope`: those in staging right now plus those
    /// already handed to the archive writer (and maybe deleted from staging since), with
    /// their notes.
    pub fn files_of(&self, scope: &str) -> Vec<FileEntry> {
        let (recorded, others): (Vec<String>, HashSet<String>) = {
            let outputs = lock(&self.inner.outputs);
            let recorded = outputs
                .get(scope)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let others = outputs
                .iter()
                .filter(|(s, _)| s.as_str() != scope)
                .flat_map(|(_, set)| set.iter().filter(|r| !r.ends_with('/')).cloned())
                .collect();
            (recorded, others)
        };
        let mut files: BTreeMap<String, u64> = lock(&self.inner.handed)
            .get(scope)
            .cloned()
            .unwrap_or_default();
        for rel in recorded {
            let abs = self
                .staging
                .join(rel.trim_end_matches('/').replace('/', "\\"));
            if rel.ends_with('/') {
                for (r, bytes) in walk_files(&abs) {
                    let joined = format!("{}/{}", rel.trim_end_matches('/'), r);
                    if !others.contains(&joined) {
                        files.insert(joined, bytes);
                    }
                }
            } else if let Ok(m) = fs::metadata(&abs)
                && m.is_file()
            {
                files.insert(rel, m.len());
            }
        }
        let notes = lock(&self.inner.file_notes);
        files
            .into_iter()
            .map(|(path, bytes)| FileEntry {
                note: notes.get(&path).cloned(),
                path,
                bytes,
            })
            .collect()
    }

    // ---- writing outputs ------------------------------------------------------------------------

    /// Write `value` as pretty JSON (UTF-8, no BOM) to `rel`.
    pub fn write_json(&self, rel: &str, value: &impl Serialize) -> Result<PathBuf> {
        let bytes = serde_json::to_vec_pretty(value).context("serializing JSON")?;
        self.write_bytes(rel, &bytes)
    }

    /// Write UTF-8 text (no BOM) to `rel`.
    pub fn write_text(&self, rel: &str, text: &str) -> Result<PathBuf> {
        self.write_bytes(rel, text.as_bytes())
    }

    /// Small outputs are counted in the staging budget but never refused for it.
    fn write_bytes(&self, rel: &str, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.path(rel)?;
        fs::write(&p, bytes).with_context(|| format!("writing {}", p.display()))?;
        if let Ok(r) = normalize_rel(rel) {
            self.commit_bytes(Some(&r), 0, bytes.len() as u64);
        }
        Ok(p)
    }

    // ---- commands ------------------------------------------------------------------------------

    /// Resolve a bare tool name (`bcdedit`, `reagentc.exe`) to the running OS: System32, then
    /// System32\Wbem, System32\WindowsPowerShell\v1.0, then SysWOW64. Never a PATH search
    /// (that could run a planted exe from the exe's own folder, elevated). If the tool is
    /// nowhere, returns the (missing) System32 path, so starting it fails. Paths are returned
    /// unchanged. See [`Ctx::try_tool`].
    pub fn tool(&self, exe: &str) -> PathBuf {
        match self.try_tool(exe) {
            Ok(p) => p,
            Err(_) => self.host_system32.join(with_exe_ext(exe)),
        }
    }

    /// Like [`Ctx::tool`], but `Err("<exe> not available ...")` when a bare name is not found.
    pub fn try_tool(&self, exe: &str) -> Result<PathBuf> {
        let p = Path::new(exe);
        if p.components().count() > 1 || p.is_absolute() {
            return Ok(p.to_path_buf());
        }
        let name = with_exe_ext(exe);
        let dirs = [
            self.host_system32.clone(),
            self.host_system32.join("Wbem"),
            self.host_system32.join(r"WindowsPowerShell\v1.0"),
            self.host_windows_dir.join("SysWOW64"),
        ];
        for d in &dirs {
            let cand = d.join(&name);
            if cand.is_file() {
                return Ok(cand);
            }
        }
        bail!(
            "{name} not available (not in {} or its Wbem/PowerShell/SysWOW64 folders)",
            self.host_system32.display()
        )
    }

    /// Run `program args...` (bare names resolved with [`Ctx::try_tool`]), capturing output,
    /// killing the process tree after `timeout`. `Err` if it could not be started (including
    /// "not available"); a non-zero exit or timeout is reported in [`CmdOutput`].
    pub fn run_cmd<S: AsRef<OsStr>>(
        &self,
        name: &str,
        program: &str,
        args: &[S],
        timeout: Duration,
    ) -> Result<CmdOutput> {
        let exe = self.try_tool(program).with_context(|| name.to_string())?;
        let mut cmd = Command::new(exe);
        cmd.args(args);
        self.run_command(name, cmd, timeout)
    }

    /// Run a GUI tool (msinfo32, dxdiag) on an invisible desktop so no window appears (and
    /// nobody can close it by accident). No output is captured. Falls back to [`Ctx::run_cmd`]
    /// (visible window) if the hidden desktop cannot be created.
    pub fn run_gui_hidden(
        &self,
        name: &str,
        program: &str,
        args: &[&OsStr],
        timeout: Duration,
    ) -> Result<CmdOutput> {
        if self.is_cancelled() {
            bail!("{name}: not started, run is shutting down");
        }
        let exe = self.try_tool(program).with_context(|| name.to_string())?;
        let Some(desktop) = hidden_desktop() else {
            self.log(format!("{name}: no hidden desktop, running visibly"));
            return self.run_cmd(name, program, args, timeout);
        };
        let mut cmdline: Vec<u16> = Vec::new();
        for (i, a) in std::iter::once(exe.as_os_str())
            .chain(args.iter().copied())
            .enumerate()
        {
            if i > 0 {
                cmdline.push(u16::from(b' '));
            }
            cmdline.push(u16::from(b'"'));
            cmdline.extend(a.encode_wide());
            cmdline.push(u16::from(b'"'));
        }
        cmdline.push(0);
        self.log(format!(
            "run {name} on a hidden desktop: {} (timeout {}s)",
            String::from_utf16_lossy(&cmdline[..cmdline.len() - 1]),
            timeout.as_secs()
        ));
        let start = Instant::now();
        let mut desk: Vec<u16> = desktop.encode_utf16().chain([0]).collect();
        let exe_w: Vec<u16> = exe.as_os_str().encode_wide().chain([0]).collect();
        let (status, timed_out) = {
            use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
            use windows::Win32::System::Threading::{
                CREATE_SUSPENDED, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION,
                ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
            };
            use windows::core::{PCWSTR, PWSTR};
            let si = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                lpDesktop: PWSTR(desk.as_mut_ptr()),
                ..Default::default()
            };
            let mut pi = PROCESS_INFORMATION::default();
            // SAFETY: all buffers are NUL-terminated and outlive the calls; handles from
            // CreateProcessW are closed below.
            unsafe {
                CreateProcessW(
                    PCWSTR(exe_w.as_ptr()),
                    Some(PWSTR(cmdline.as_mut_ptr())),
                    None,
                    None,
                    false,
                    CREATE_SUSPENDED,
                    None,
                    PCWSTR::null(),
                    &si,
                    &mut pi,
                )
                .with_context(|| format!("{name}: failed to start {}", exe.display()))?;
                let job = Job::for_handle(pi.hProcess);
                ResumeThread(pi.hThread);
                let mut timed_out = false;
                loop {
                    if WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0 {
                        break;
                    }
                    if start.elapsed() >= timeout || self.is_cancelled() {
                        timed_out = true;
                        match &job {
                            Some(j) => j.terminate(),
                            None => {
                                let _ = TerminateProcess(pi.hProcess, 1);
                            }
                        }
                        WaitForSingleObject(pi.hProcess, 5000);
                        break;
                    }
                }
                let mut code = 0u32;
                let status = GetExitCodeProcess(pi.hProcess, &mut code)
                    .ok()
                    .map(|_| code as i32);
                drop(job);
                let _ = CloseHandle(pi.hThread);
                let _ = CloseHandle(pi.hProcess);
                (status, timed_out)
            }
        };
        let output = CmdOutput {
            status,
            stdout: String::new(),
            stderr: String::new(),
            timed_out,
            duration: start.elapsed(),
        };
        self.log(format!(
            "{name}: exit {:?}{} after {:.1}s (hidden desktop)",
            output.status,
            if timed_out {
                " (TIMED OUT, killed)"
            } else {
                ""
            },
            output.duration.as_secs_f64()
        ));
        Ok(output)
    }

    /// [`Ctx::run_cmd`] for a prepared `Command` (e.g. one using `raw_arg` or `current_dir`).
    /// stdin is set to null and stdout/stderr to pipes here.
    pub fn run_command(
        &self,
        name: &str,
        mut cmd: Command,
        timeout: Duration,
    ) -> Result<CmdOutput> {
        if self.is_cancelled() {
            bail!("{name}: not started, run is shutting down");
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !crate::ui::has_console() {
            // Progress window, no console of our own: without this every console tool
            // would open its own console window.
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        self.log(format!(
            "run {name}: {cmd:?} (timeout {}s)",
            timeout.as_secs()
        ));
        let start = Instant::now();
        let mut child = cmd
            .spawn()
            .with_context(|| format!("{name}: failed to start {:?}", cmd.get_program()))?;
        let job = Job::for_child(&child);
        let out = PipeReader::spawn(child.stdout.take());
        let err = PipeReader::spawn(child.stderr.take());

        let mut timed_out = false;
        let mut poll = Duration::from_millis(5);
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st.code(),
                Ok(None) => {}
                Err(e) => {
                    self.log(format!("{name}: wait failed: {e}"));
                    kill_tree(job.as_ref(), &mut child);
                    break None;
                }
            }
            if start.elapsed() >= timeout || self.is_cancelled() {
                timed_out = true;
                kill_tree(job.as_ref(), &mut child);
                break wait_briefly(&mut child, Duration::from_secs(5));
            }
            thread::sleep(poll);
            poll = (poll * 2).min(Duration::from_millis(100));
        };

        // The pipes close when the last process holding them exits; don't wait forever for a
        // stray grandchild (the job kills it when dropped).
        let grace = Instant::now() + Duration::from_secs(if timed_out { 2 } else { 5 });
        while !(out.is_done() && err.is_done()) && Instant::now() < grace {
            thread::sleep(Duration::from_millis(10));
        }
        drop(job);
        let output = CmdOutput {
            status,
            stdout: decode_text(&out.take()),
            stderr: decode_text(&err.take()),
            timed_out,
            duration: start.elapsed(),
        };
        self.log(format!(
            "{name}: exit {:?}{} after {:.1}s, {} bytes stdout, {} bytes stderr",
            output.status,
            if timed_out {
                " (TIMED OUT, killed)"
            } else {
                ""
            },
            output.duration.as_secs_f64(),
            output.stdout.len(),
            output.stderr.len()
        ));
        Ok(output)
    }

    /// Run a command and write its stdout to `rel` (UTF-8). If stderr is non-empty it is
    /// appended after a `----- stderr -----` line; a timeout or non-zero exit adds a final
    /// `[crashlogs] ...` line. The file is written even on timeout (partial output).
    pub fn run_cmd_to_file<S: AsRef<OsStr>>(
        &self,
        rel: &str,
        program: &str,
        args: &[S],
        timeout: Duration,
    ) -> Result<CmdOutput> {
        let out = self.run_cmd(rel, program, args, timeout)?;
        self.write_text(rel, &out.to_file_text(timeout))?;
        Ok(out)
    }

    /// Run a PowerShell script and store its result as JSON at `rel`. The script's output
    /// objects are wrapped as `ConvertTo-Json -Depth 4 -InputObject @(<script>)`, so the
    /// file is ALWAYS a JSON array (UTF-8). For CIM objects add
    /// `| Select-Object -Property * -ExcludeProperty Cim*` to avoid bloat.
    /// Not for offline mode (PowerShell may be absent in WinPE). Errors if PowerShell is
    /// missing, times out, or the output is not JSON (raw output then goes to `<rel>.error.txt`).
    pub fn powershell_json(&self, rel: &str, script: &str, timeout: Duration) -> Result<CmdOutput> {
        let ps = self
            .host_system32
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        if !ps.is_file() {
            bail!("PowerShell not available ({} missing)", ps.display());
        }
        let wrapped = format!(
            "$ErrorActionPreference='Continue'; $ProgressPreference='SilentlyContinue'; \
             [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; \
             ConvertTo-Json -Depth 4 -InputObject @(& {{\n{script}\n}})"
        );
        // -EncodedCommand (base64 of UTF-16LE) sidesteps all command-line quoting problems.
        let encoded = base64(
            &wrapped
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>(),
        );
        let mut cmd = Command::new(&ps);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-OutputFormat",
            "Text",
            "-EncodedCommand",
            &encoded,
        ]);
        let out = self.run_command(rel, cmd, timeout)?;
        let json = out.stdout.trim();
        let parsed_ok = !json.is_empty() && serde_json::from_str::<serde_json::Value>(json).is_ok();
        if parsed_ok && !out.timed_out {
            self.write_text(rel, json)?;
            return Ok(out);
        }
        if json.is_empty() && out.status == Some(0) {
            self.write_text(rel, "[]")?;
            return Ok(out);
        }
        let err_rel = format!("{rel}.error.txt");
        let _ = self.write_text(&err_rel, &out.to_file_text(timeout));
        let first_err = out
            .stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim();
        Err(anyhow!(
            "powershell for {rel} failed (exit {:?}{}): {first_err}",
            out.status,
            if out.timed_out { ", timed out" } else { "" }
        ))
    }

    // ---- copying ---------------------------------------------------------------------------------

    /// Copy one file into staging, keeping at most `limits.max_file_bytes` (the head, or the
    /// tail if `limits.tail`). Opens with full sharing + backup semantics so files in use
    /// can be read; keeps the source mtime. Errors are logged and returned.
    ///
    /// Copies in [`COPY_CHUNK`] pieces, stopping when the run is cancelled or the scope
    /// sealed. Refused with `Err` ("skipped: staging budget exhausted (...)", see
    /// [`is_budget_exhausted`]) when the bytes to copy would exceed the staging budget or
    /// leave less than the free-space reserve on the staging volume.
    pub fn copy_capped(&self, src: &Path, rel_dst: &str, limits: CopyLimits) -> Result<CopyResult> {
        let res = self.copy_capped_inner(src, rel_dst, limits);
        match &res {
            Ok(r) if r.truncated => self.log(format!(
                "copied {} -> {rel_dst} (truncated {} of {} bytes, {})",
                src.display(),
                r.copied_bytes,
                r.source_bytes,
                if limits.tail { "tail" } else { "head" }
            )),
            Ok(r) => self.log(format!(
                "copied {} -> {rel_dst} ({} bytes)",
                src.display(),
                r.copied_bytes
            )),
            Err(e) => self.log(format!("copy {} failed: {e:#}", src.display())),
        }
        res
    }

    fn copy_capped_inner(
        &self,
        src: &Path,
        rel_dst: &str,
        limits: CopyLimits,
    ) -> Result<CopyResult> {
        let mut f = open_shared(src).with_context(|| format!("opening {}", src.display()))?;
        let meta = f
            .metadata()
            .with_context(|| format!("stat {}", src.display()))?;
        if !meta.is_file() {
            bail!("{} is not a file", src.display());
        }
        let len = meta.len();
        let modified = meta.modified().ok();
        let (offset, take) = if len <= limits.max_file_bytes {
            (0, len)
        } else if limits.tail {
            // Even offset so UTF-16 text stays decodable.
            let off = (len - limits.max_file_bytes).next_multiple_of(2);
            (off, len - off)
        } else {
            (0, limits.max_file_bytes)
        };
        if offset > 0 {
            f.seek(SeekFrom::Start(offset))?;
        }
        self.check_writable()?;
        let rel = normalize_rel(rel_dst)?;
        self.reserve_bytes(take)
            .map_err(|e| anyhow::Error::new(e).context(format!("copying {}", src.display())))?;
        let dst = match self.path(rel_dst) {
            Ok(d) => d,
            Err(e) => {
                self.commit_bytes(None, take, 0);
                return Err(e);
            }
        };
        let result = self.copy_chunks(&mut f, &dst, take, modified);
        match result {
            Ok(n) => {
                self.commit_bytes(Some(&rel), take, n);
                Ok(CopyResult {
                    dst,
                    rel,
                    source_bytes: len,
                    copied_bytes: n,
                    truncated: take < len,
                    modified,
                })
            }
            Err(e) => {
                let _ = fs::remove_file(&dst);
                self.commit_bytes(None, take, 0);
                Err(e.context(format!("copying {}", src.display())))
            }
        }
    }

    /// Copy up to `take` bytes from `f` to a new file `dst` in [`COPY_CHUNK`] pieces,
    /// stopping when the run is cancelled or this scope sealed. A short source is fine.
    fn copy_chunks(
        &self,
        f: &mut File,
        dst: &Path,
        take: u64,
        modified: Option<SystemTime>,
    ) -> Result<u64> {
        let mut out = File::create(dst)?;
        let mut buf = vec![0u8; COPY_CHUNK.min(take.max(1) as usize)];
        let mut done = 0u64;
        while done < take {
            if self.is_cancelled() {
                bail!("cancelled: the run is shutting down");
            }
            if self.is_sealed() {
                bail!("cancelled: staging sealed for this collector");
            }
            let want = (take - done).min(buf.len() as u64) as usize;
            let n = match f.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            out.write_all(&buf[..n])?;
            done += n as u64;
        }
        out.flush()?;
        if let Some(m) = modified {
            let _ = out.set_modified(m);
        }
        Ok(done)
    }

    /// Copy a directory tree into staging under `rel_dst`, applying `limits`. Locked,
    /// denied or unreadable entries are logged and listed in `failed`; the copy goes on.
    /// A missing `src_dir` is not an error (`source_missing` is set).
    pub fn copy_tree_capped(
        &self,
        src_dir: &Path,
        rel_dst: &str,
        limits: &TreeLimits,
    ) -> Result<TreeCopyResult> {
        let mut res = TreeCopyResult::default();
        if !src_dir.is_dir() {
            self.log(format!("copy tree: {} not found", src_dir.display()));
            res.source_missing = true;
            return Ok(res);
        }
        let rel_dst = normalize_rel(rel_dst)?;
        let mut walk = walkdir::WalkDir::new(src_dir);
        if let Some(d) = limits.max_depth {
            walk = walk.max_depth(d);
        }
        // (abs, relative with '/', len, mtime)
        let mut found: Vec<(PathBuf, String, u64, SystemTime)> = Vec::new();
        for entry in walk {
            if self.is_cancelled() {
                break;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    let p = e
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| src_dir.to_path_buf());
                    self.log(format!("copy tree: cannot read {}: {e}", p.display()));
                    res.failed.push((p, e.to_string()));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path().to_path_buf();
            if let Some(filter) = &limits.filter
                && !filter(&path)
            {
                continue;
            }
            let (len, mtime) = match entry.metadata() {
                Ok(m) => (m.len(), m.modified().unwrap_or(SystemTime::UNIX_EPOCH)),
                Err(e) => {
                    res.failed.push((path, e.to_string()));
                    continue;
                }
            };
            let rel = entry.relative_path().to_string_lossy().replace('\\', "/");
            found.push((path, rel, len, mtime));
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.3));
        if let Some(n) = limits.newest_n
            && found.len() > n
        {
            for (p, ..) in found.drain(n..) {
                res.skipped.push((p, format!("not among the newest {n}")));
            }
        }
        let cap = if limits.max_file_bytes == 0 {
            u64::MAX
        } else {
            limits.max_file_bytes
        };
        for (path, rel, len, _) in found {
            if self.is_cancelled() || self.is_sealed() {
                res.skipped.push((path, "run is shutting down".into()));
                continue;
            }
            let copy_limits = if len <= cap {
                CopyLimits::UNLIMITED
            } else {
                match limits.oversize {
                    Oversize::Skip => {
                        let why = format!("{len} bytes > cap {}", limits.max_file_bytes);
                        self.log(format!("copy tree: skipped {}: {why}", path.display()));
                        res.skipped.push((path, why));
                        continue;
                    }
                    Oversize::KeepHead => CopyLimits::head(limits.max_file_bytes),
                    Oversize::KeepTail => CopyLimits::tail(limits.max_file_bytes),
                }
            };
            match self.copy_capped(&path, &format!("{rel_dst}/{rel}"), copy_limits) {
                Ok(c) => {
                    res.bytes += c.copied_bytes;
                    res.copied.push(c);
                }
                // Text starts with "skipped: staging budget exhausted (...)".
                Err(e) if is_budget_exhausted(&e) => res.skipped.push((
                    path,
                    e.chain()
                        .find(|c| c.is::<BudgetExhausted>())
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| format!("{e:#}")),
                )),
                Err(e) => res.failed.push((path, format!("{e:#}"))),
            }
        }
        Ok(res)
    }
}

// ---------------------------------------------------------------------------------------------
// Types used by the helpers
// ---------------------------------------------------------------------------------------------

/// Result of a command. `stdout`/`stderr` are decoded with [`decode_text`].
#[derive(Debug, Clone)]
pub struct CmdOutput {
    /// Exit code; `None` if killed or unknown.
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub duration: Duration,
}

impl CmdOutput {
    /// Exit code 0 and no timeout.
    pub fn success(&self) -> bool {
        !self.timed_out && self.status == Some(0)
    }

    /// The text `run_cmd_to_file` writes.
    pub fn to_file_text(&self, timeout: Duration) -> String {
        let mut text = self.stdout.clone();
        if !self.stderr.trim().is_empty() {
            text.push_str("\n\n----- stderr -----\n");
            text.push_str(&self.stderr);
        }
        if self.timed_out {
            text.push_str(&format!(
                "\n\n[crashlogs] timed out after {}s and was killed; output above is partial\n",
                timeout.as_secs()
            ));
        } else if self.status != Some(0) {
            text.push_str(&format!("\n\n[crashlogs] exit code {:?}\n", self.status));
        }
        text
    }
}

/// Size cap for [`Ctx::copy_capped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyLimits {
    pub max_file_bytes: u64,
    /// Keep the last `max_file_bytes` instead of the first (for logs that grow at the end).
    pub tail: bool,
}

impl CopyLimits {
    pub const UNLIMITED: CopyLimits = CopyLimits {
        max_file_bytes: u64::MAX,
        tail: false,
    };
    pub const fn head(max_file_bytes: u64) -> Self {
        CopyLimits {
            max_file_bytes,
            tail: false,
        }
    }
    pub const fn tail(max_file_bytes: u64) -> Self {
        CopyLimits {
            max_file_bytes,
            tail: true,
        }
    }
}

pub const MB: u64 = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CopyResult {
    pub dst: PathBuf,
    /// Archive-relative destination.
    pub rel: String,
    pub source_bytes: u64,
    pub copied_bytes: u64,
    pub truncated: bool,
    pub modified: Option<SystemTime>,
}

/// What to do with files above `TreeLimits::max_file_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Oversize {
    /// Don't copy (for dumps: a truncated dump is useless).
    #[default]
    Skip,
    KeepHead,
    KeepTail,
}

/// Limits for [`Ctx::copy_tree_capped`]. `TreeLimits::default()` copies everything.
#[derive(Default)]
pub struct TreeLimits {
    /// Keep only the newest N files (by mtime) of the whole tree, after filtering.
    pub newest_n: Option<usize>,
    /// Per-file cap; files above it are handled per `oversize`. 0 means "no cap".
    pub max_file_bytes: u64,
    pub oversize: Oversize,
    /// Walk depth (1 = only files directly in `src_dir`).
    pub max_depth: Option<usize>,
    /// Only files for which this returns true are considered (gets the absolute path).
    #[allow(clippy::type_complexity)]
    pub filter: Option<Box<dyn Fn(&Path) -> bool + Send + Sync>>,
}

impl TreeLimits {
    /// Same as `default()`: no limits.
    pub fn new() -> Self {
        Self::default()
    }
    pub fn newest(mut self, n: usize) -> Self {
        self.newest_n = Some(n);
        self
    }
    pub fn max_file_bytes(mut self, bytes: u64, oversize: Oversize) -> Self {
        self.max_file_bytes = bytes;
        self.oversize = oversize;
        self
    }
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = Some(depth);
        self
    }
    pub fn filter(mut self, f: impl Fn(&Path) -> bool + Send + Sync + 'static) -> Self {
        self.filter = Some(Box::new(f));
        self
    }
    /// Filter on lower-cased file extensions, e.g. `&["dmp", "wer"]`.
    pub fn extensions(self, exts: &'static [&'static str]) -> Self {
        self.filter(move |p| {
            p.extension()
                .and_then(OsStr::to_str)
                .is_some_and(|e| exts.iter().any(|x| x.eq_ignore_ascii_case(e)))
        })
    }
}

#[derive(Debug, Default)]
pub struct TreeCopyResult {
    pub copied: Vec<CopyResult>,
    /// Not copied on purpose (cap, newest_n), with the reason.
    pub skipped: Vec<(PathBuf, String)>,
    /// Could not be read (locked, access denied, ...), with the error.
    pub failed: Vec<(PathBuf, String)>,
    pub bytes: u64,
    pub source_missing: bool,
}

/// The `--days` window.
#[derive(Debug, Clone, Copy)]
pub struct Since {
    pub days: u32,
    /// now - days.
    pub cutoff: Timestamp,
}

impl Since {
    pub fn new(days: u32) -> Since {
        let now = Timestamp::now();
        let cutoff = now
            .checked_sub(SignedDuration::from_hours(i64::from(days) * 24))
            .unwrap_or(Timestamp::UNIX_EPOCH);
        Since { days, cutoff }
    }

    /// Window length in milliseconds (for `timediff`).
    pub fn window_ms(&self) -> u64 {
        u64::from(self.days) * 86_400_000
    }

    /// `TimeCreated[timediff(@SystemTime) <= MS]`, to combine with other System conditions.
    pub fn time_condition(&self) -> String {
        format!("TimeCreated[timediff(@SystemTime) <= {}]", self.window_ms())
    }

    /// Complete XPath query: `*[System[TimeCreated[timediff(@SystemTime) <= MS]]]`.
    pub fn xpath(&self) -> String {
        format!("*[System[{}]]", self.time_condition())
    }

    pub fn contains(&self, t: Timestamp) -> bool {
        t >= self.cutoff
    }

    pub fn contains_system_time(&self, t: SystemTime) -> bool {
        Timestamp::try_from(t).is_ok_and(|t| self.contains(t))
    }

    pub fn cutoff_system_time(&self) -> SystemTime {
        SystemTime::try_from(self.cutoff).unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

// ---------------------------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------------------------

/// Current time as RFC3339 UTC with millisecond precision.
pub fn now_rfc3339() -> String {
    let now = Timestamp::now();
    now.round(Unit::Millisecond).unwrap_or(now).to_string()
}

/// A `SystemTime` (file times) as RFC3339 UTC, seconds precision; "" if out of range.
pub fn rfc3339(t: SystemTime) -> String {
    Timestamp::try_from(t)
        .map(|ts| ts.round(Unit::Second).unwrap_or(ts).to_string())
        .unwrap_or_default()
}

/// Open a file for reading with FILE_SHARE_READ|WRITE|DELETE and FILE_FLAG_BACKUP_SEMANTICS
/// (lets an elevated process with SeBackupPrivilege read files its ACL would deny).
pub fn open_shared(path: &Path) -> io::Result<File> {
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

/// Decode command output or a text file: UTF-16LE (BOM or NUL-heavy), UTF-8 (BOM stripped),
/// else the OEM code page (what console tools write when redirected).
pub fn decode_text(b: &[u8]) -> String {
    if let Some(rest) = b.strip_prefix(&[0xFF, 0xFE]) {
        return utf16le(rest);
    }
    if let Some(rest) = b.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    if looks_utf16le(b) {
        return utf16le(b);
    }
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => oem_to_string(b),
    }
}

fn looks_utf16le(b: &[u8]) -> bool {
    if b.len() < 2 {
        return false;
    }
    let pairs = b.len() / 2;
    let odd_nuls = b.iter().skip(1).step_by(2).filter(|&&c| c == 0).count();
    odd_nuls * 10 >= pairs * 3
}

fn utf16le(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

fn oem_to_string(b: &[u8]) -> String {
    use windows::Win32::Globalization::{
        GetOEMCP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS, MultiByteToWideChar,
    };
    if b.is_empty() || b.len() > i32::MAX as usize / 2 {
        return String::from_utf8_lossy(b).into_owned();
    }
    // SAFETY: slices are valid for their lengths; the first call only measures.
    unsafe {
        let cp = GetOEMCP();
        let n = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, None);
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        let mut buf = vec![0u16; n as usize];
        let n = MultiByteToWideChar(cp, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), b, Some(&mut buf));
        if n <= 0 {
            return String::from_utf8_lossy(b).into_owned();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

/// `a\b/c` → `a/b/c`; rejects empty, absolute and `..`; replaces `<>:"|?*` and control chars.
fn normalize_rel(rel: &str) -> Result<String> {
    let mut parts = Vec::new();
    for part in rel.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => bail!("invalid staging path {rel:?}: '..' not allowed"),
            p => parts.push(
                p.chars()
                    .map(|c| {
                        if c.is_control() || "<>:\"|?*".contains(c) {
                            '_'
                        } else {
                            c
                        }
                    })
                    .collect::<String>(),
            ),
        }
    }
    if parts.is_empty() || rel.starts_with(['/', '\\']) || rel.get(1..2) == Some(":") {
        bail!("invalid staging path {rel:?}: must be relative");
    }
    Ok(parts.join("/"))
}

fn with_exe_ext(exe: &str) -> String {
    if Path::new(exe).extension().is_some() {
        exe.to_string()
    } else {
        format!("{exe}.exe")
    }
}

/// (budget, reserve) for a staging dir: budget = min(4 GiB, 25% of the free space),
/// reserve = min(1 GiB, 5% of the volume).
fn default_budget(staging: &Path) -> (u64, u64) {
    match free_space(staging) {
        Some((free, total)) => (
            DEFAULT_STAGING_BUDGET.min(free / 4),
            MAX_FREE_RESERVE.min(total / 20),
        ),
        None => (DEFAULT_STAGING_BUDGET, MAX_FREE_RESERVE),
    }
}

/// All files below `dir` as (relative path with `/`, size).
pub(crate) fn walk_files(dir: &Path) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for e in walkdir::WalkDir::new(dir).into_iter().flatten() {
        if e.file_type().is_file() {
            let len = e.metadata().map(|m| m.len()).unwrap_or(0);
            out.push((e.relative_path().to_string_lossy().replace('\\', "/"), len));
        }
    }
    out
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// Is this process elevated (admin token)?
pub fn is_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: out-pointers reference live locals of the right size; handle closed below.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut TOKEN_ELEVATION as *mut core::ffi::c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

/// Enable a privilege (e.g. `SeBackupPrivilege`) in this process's token.
pub fn enable_privilege(name: &str) -> Result<()> {
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID,
    };
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::core::{HSTRING, PCWSTR};
    // SAFETY: out-pointers reference live locals; handle closed below.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )?;
        let result = (|| -> Result<()> {
            let mut luid = LUID::default();
            LookupPrivilegeValueW(PCWSTR::null(), &HSTRING::from(name), &mut luid)?;
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None)?;
            if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                bail!("{name} is not held by this token");
            }
            Ok(())
        })();
        let _ = CloseHandle(token);
        result
    }
}

/// `"<window station>\<desktop>"` of a desktop that is never shown, created once per process
/// and kept open until exit (a desktop object lives as long as a handle to it). `None` if it
/// cannot be created (e.g. a service session); callers then run tools visibly.
fn hidden_desktop() -> Option<&'static str> {
    static DESK: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    DESK.get_or_init(|| {
        use windows::Win32::Foundation::GENERIC_ALL;
        use windows::Win32::System::StationsAndDesktops::{
            CreateDesktopW, DESKTOP_CONTROL_FLAGS, GetProcessWindowStation,
            GetUserObjectInformationW, UOI_NAME,
        };
        use windows::core::{HSTRING, PCWSTR};
        let name = format!("crashlogs-hidden-{}", std::process::id());
        // SAFETY: plain Win32 calls with valid, NUL-terminated buffers; the desktop handle is
        // deliberately leaked so the desktop lives until the process exits.
        unsafe {
            let station = GetProcessWindowStation().ok()?;
            let mut buf = [0u16; 256];
            let mut needed = 0u32;
            GetUserObjectInformationW(
                windows::Win32::Foundation::HANDLE(station.0),
                UOI_NAME,
                Some(buf.as_mut_ptr().cast()),
                (buf.len() * 2) as u32,
                Some(&mut needed),
            )
            .ok()?;
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let station_name = String::from_utf16_lossy(&buf[..len]);
            let _desk = CreateDesktopW(
                &HSTRING::from(name.as_str()),
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                GENERIC_ALL.0,
                None,
            )
            .ok()?;
            Some(format!("{station_name}\\{name}"))
        }
    })
    .as_deref()
}

/// Job object that kills the whole process tree when terminated or dropped.
struct Job(windows::Win32::Foundation::HANDLE);

// SAFETY: a job handle can be used from any thread.
unsafe impl Send for Job {}

impl Job {
    /// Best effort: `None` if job objects are unavailable (the child is then killed alone).
    fn for_child(child: &Child) -> Option<Job> {
        Self::for_handle(windows::Win32::Foundation::HANDLE(child.as_raw_handle()))
    }

    /// [`Job::for_child`] for a raw process handle (valid for the duration of the call).
    fn for_handle(process: windows::Win32::Foundation::HANDLE) -> Option<Job> {
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        use windows::core::PCWSTR;
        // SAFETY: the info struct outlives the call; the process handle is valid per contract.
        unsafe {
            let job = Job(CreateJobObjectW(None, PCWSTR::null()).ok()?);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .ok()?;
            AssignProcessToJobObject(job.0, process).ok()?;
            Some(job)
        }
    }

    fn terminate(&self) {
        // SAFETY: valid job handle.
        unsafe {
            let _ = windows::Win32::System::JobObjects::TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: we own the handle. KILL_ON_JOB_CLOSE ends any leftover grandchildren.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

fn kill_tree(job: Option<&Job>, child: &mut Child) {
    if let Some(j) = job {
        j.terminate();
    }
    let _ = child.kill();
}

fn wait_briefly(child: &mut Child, max: Duration) -> Option<i32> {
    let end = Instant::now() + max;
    while Instant::now() < end {
        if let Ok(Some(st)) = child.try_wait() {
            return st.code();
        }
        thread::sleep(Duration::from_millis(20));
    }
    None
}

/// Drains a pipe on its own thread so a full pipe never blocks the child.
struct PipeReader {
    buf: Arc<Mutex<Vec<u8>>>,
    done: Arc<AtomicBool>,
}

/// Output beyond this is drained but dropped.
const MAX_CAPTURE: usize = 256 * 1024 * 1024;

impl PipeReader {
    fn spawn<R: Read + Send + 'static>(reader: Option<R>) -> PipeReader {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let done = Arc::new(AtomicBool::new(false));
        let Some(mut reader) = reader else {
            done.store(true, Ordering::Release);
            return PipeReader { buf, done };
        };
        let (b, d) = (Arc::clone(&buf), Arc::clone(&done));
        let spawned = thread::Builder::new()
            .name("pipe-reader".into())
            .spawn(move || {
                let mut chunk = [0u8; 16 * 1024];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            let mut g = lock(&b);
                            if g.len() < MAX_CAPTURE {
                                g.extend_from_slice(&chunk[..n]);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                d.store(true, Ordering::Release);
            });
        if spawned.is_err() {
            done.store(true, Ordering::Release);
        }
        PipeReader { buf, done }
    }

    fn is_done(&self) -> bool {
        self.done.load(Ordering::Acquire)
    }

    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *lock(&self.buf))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::target::Target;

    /// Name prefixes of the temp dirs the unit tests create (never a real run's staging,
    /// which is `crashlogs-<digits>`).
    const TEST_DIR_PREFIXES: &[&str] = &[
        "crashlogs-test-",
        "crashlogs-files-",
        "crashlogs-evt-",
        "crashlogs-boot-",
        "crashlogs-target-test-",
    ];

    /// Tests run in parallel and some leave their dirs behind (detached threads, panics), so
    /// once per test process delete test dirs older than an hour from %TEMP%.
    fn prune_old_test_dirs() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let Ok(rd) = fs::read_dir(std::env::temp_dir()) else {
                return;
            };
            let hour = std::time::Duration::from_secs(3600);
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let old = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > hour);
                if old && TEST_DIR_PREFIXES.iter().any(|p| name.starts_with(p)) {
                    let _ = fs::remove_dir_all(e.path());
                }
            }
        });
    }

    pub(crate) fn test_ctx(name: &str) -> Ctx {
        prune_old_test_dirs();
        let staging = std::env::temp_dir().join(format!(
            "crashlogs-test-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        Ctx::new(Settings {
            target: Target::Live,
            detection: Detection {
                target: Target::Live,
                reason: "test".into(),
                other_candidates: vec![],
                winpe: false,
                error: None,
            },
            days: 30,
            since: Since::new(30),
            flags: Flags::default(),
            staging,
            elevated: false,
            winpe: false,
            hostname: "TEST".into(),
            host_windows_dir: crate::target::host_windows_dir(),
            host_system32: crate::target::host_system32(),
        })
        .expect("ctx")
    }

    #[test]
    fn decode_variants() {
        assert_eq!(decode_text(b"hello"), "hello");
        assert_eq!(decode_text(&[0xEF, 0xBB, 0xBF, b'h', b'i']), "hi");
        assert_eq!(decode_text(&[0xFF, 0xFE, b'h', 0, b'i', 0]), "hi");
        assert_eq!(decode_text(&[b'h', 0, b'i', 0]), "hi");
        // 0x81 is invalid UTF-8; OEM decoding must not panic and must keep the ASCII.
        assert!(decode_text(&[b'a', 0x81, b'b']).starts_with('a'));
    }

    #[test]
    fn rel_paths() {
        assert_eq!(normalize_rel(r"a\b/c.txt").unwrap(), "a/b/c.txt");
        assert_eq!(
            normalize_rel("cim/Win32:X?.json").unwrap(),
            "cim/Win32_X_.json"
        );
        assert!(normalize_rel("../x").is_err());
        assert!(normalize_rel("/x").is_err());
        assert!(normalize_rel("C:/x").is_err());
        assert!(normalize_rel("").is_err());
    }

    #[test]
    fn base64_known() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn since_xpath() {
        let s = Since::new(30);
        assert_eq!(
            s.xpath(),
            "*[System[TimeCreated[timediff(@SystemTime) <= 2592000000]]]"
        );
        assert!(s.contains(Timestamp::now()));
    }

    #[test]
    fn run_cmd_and_timeout() {
        let ctx = test_ctx("cmd").scoped("t");
        let out = ctx
            .run_cmd(
                "echo",
                "cmd",
                &["/c", "echo hello"],
                Duration::from_secs(20),
            )
            .unwrap();
        assert!(out.success(), "{out:?}");
        assert_eq!(out.stdout.trim(), "hello");

        let out = ctx
            .run_cmd(
                "sleep",
                "ping",
                &["-n", "30", "127.0.0.1"],
                Duration::from_millis(500),
            )
            .unwrap();
        assert!(out.timed_out);
        assert!(out.duration < Duration::from_secs(10), "{out:?}");

        ctx.run_cmd_to_file(
            "system/x.txt",
            "cmd",
            &["/c", "echo out & echo err 1>&2"],
            Duration::from_secs(20),
        )
        .unwrap();
        let text = fs::read_to_string(ctx.staging.join(r"system\x.txt")).unwrap();
        assert!(
            text.contains("out") && text.contains("----- stderr -----"),
            "{text}"
        );
        assert_eq!(ctx.files_of("t").len(), 1);
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn powershell_json_is_array() {
        let ctx = test_ctx("ps").scoped("p");
        let script = "Get-CimInstance Win32_OperatingSystem | Select-Object Caption, BuildNumber";
        ctx.powershell_json("system/cim/os.json", script, Duration::from_secs(120))
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(ctx.staging.join(r"system\cim\os.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
        assert!(v[0]["BuildNumber"].is_string(), "{v}");
        // Quotes and a single scalar survive the -EncodedCommand round trip.
        ctx.powershell_json(
            "q.json",
            r#"'a "quoted" ''string'''"#,
            Duration::from_secs(120),
        )
        .unwrap();
        let q = fs::read_to_string(ctx.staging.join("q.json")).unwrap();
        let q: serde_json::Value = serde_json::from_str(&q).unwrap();
        assert_eq!(q, serde_json::json!(["a \"quoted\" 'string'"]));
        assert!(
            ctx.powershell_json("bad.json", "throw 'boom'", Duration::from_secs(120))
                .is_err()
                || fs::read_to_string(ctx.staging.join("bad.json")).is_ok_and(|s| s.trim() == "[]")
        );
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn copy_helpers() {
        let ctx = test_ctx("copy").scoped("c");
        let src = ctx.staging.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("a.log"), b"0123456789").unwrap();
        fs::write(src.join(r"sub\b.dmp"), vec![1u8; 100]).unwrap();
        fs::write(src.join(r"sub\c.txt"), b"small").unwrap();

        let r = ctx
            .copy_capped(&src.join("a.log"), "logs/a.log", CopyLimits::tail(4))
            .unwrap();
        assert!(r.truncated);
        assert_eq!(fs::read(&r.dst).unwrap(), b"6789");
        let r = ctx
            .copy_capped(&src.join("a.log"), "logs/h.log", CopyLimits::head(4))
            .unwrap();
        assert_eq!(fs::read(&r.dst).unwrap(), b"0123");
        assert!(
            ctx.copy_capped(&src.join("missing"), "x", CopyLimits::UNLIMITED)
                .is_err()
        );

        let t = ctx
            .copy_tree_capped(
                &src,
                "tree",
                &TreeLimits::new().max_file_bytes(50, Oversize::Skip),
            )
            .unwrap();
        assert_eq!(t.copied.len(), 2, "{t:?}");
        assert_eq!(t.skipped.len(), 1);
        let t = ctx
            .copy_tree_capped(&src, "dumps", &TreeLimits::new().extensions(&["dmp"]))
            .unwrap();
        assert_eq!(t.copied.len(), 1);
        assert_eq!(t.copied[0].rel, "dumps/sub/b.dmp");
        assert!(
            ctx.copy_tree_capped(&src.join("nope"), "n", &TreeLimits::new())
                .unwrap()
                .source_missing
        );
        assert!(
            ctx.files_of("c")
                .iter()
                .any(|f| f.path == "dumps/sub/b.dmp")
        );
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn sealed_scope_refuses_writes() {
        let root = test_ctx("seal");
        let a = root.scoped("a");
        let b = root.scoped("b");
        a.write_text("a/one.txt", "1").unwrap();
        let src = root.staging.join("src.bin");
        fs::write(&src, vec![7u8; 3000]).unwrap();

        let handed = root.hand_off("a");
        assert_eq!(handed.len(), 1);
        assert!(a.is_sealed() && !b.is_sealed());
        let e = a.path("a/two.txt").unwrap_err();
        assert!(
            format!("{e:#}").contains("handed to the archive writer"),
            "{e:#}"
        );
        assert!(a.dir("a/d").is_err());
        assert!(a.write_text("a/three.txt", "3").is_err());
        assert!(
            a.copy_capped(&src, "a/src.bin", CopyLimits::UNLIMITED)
                .is_err()
        );
        assert!(a.scratch_dir("x").is_err());
        assert!(!root.staging.join(r"a\src.bin").exists());
        // Other scopes still work.
        b.write_text("b/one.txt", "1").unwrap();
        b.copy_capped(&src, "b/src.bin", CopyLimits::UNLIMITED)
            .unwrap();
        // files_of keeps listing handed-off files after they are gone from staging.
        fs::remove_file(root.staging.join(r"a\one.txt")).unwrap();
        root.note_file("a/one.txt", "truncated: test");
        let f = root.files_of("a");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].note.as_deref(), Some("truncated: test"));

        // Scratch is a sibling of staging, not inside it.
        let s = b.scratch_dir("hives").unwrap();
        assert!(!s.starts_with(&root.staging) && s.is_dir());
        assert_eq!(s.parent().unwrap().parent(), root.staging.parent());

        root.seal_all();
        assert!(b.path("b/two.txt").is_err() && root.path("x.txt").is_err());
        assert!(b.scratch_dir("more").is_err());
        root.remove_scratch();
        assert!(!root.scratch_root().exists());
        let _ = fs::remove_dir_all(&root.staging);
    }

    #[test]
    fn budget_exhausted_skips() {
        let ctx = test_ctx("budget").scoped("c");
        let src = ctx.staging.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("small.bin"), vec![1u8; 50]).unwrap();
        fs::write(src.join("big.bin"), vec![2u8; 80]).unwrap();
        ctx.set_staging_budget(100);
        assert_eq!(ctx.staging_budget(), 100);

        ctx.copy_capped(&src.join("small.bin"), "s/small.bin", CopyLimits::UNLIMITED)
            .unwrap();
        assert_eq!(ctx.staged_bytes().0, 50);
        let e = ctx
            .copy_capped(&src.join("big.bin"), "s/big.bin", CopyLimits::UNLIMITED)
            .unwrap_err();
        assert!(is_budget_exhausted(&e));
        assert!(
            format!("{e:#}").contains("skipped: staging budget exhausted"),
            "{e:#}"
        );
        assert!(!ctx.staging.join(r"s\big.bin").exists());
        let t = ctx
            .copy_tree_capped(&src, "t", &TreeLimits::new().extensions(&["bin"]))
            .unwrap();
        // 50 bytes left: big (80) is skipped with the phrase, small (50) fits.
        assert_eq!(t.copied.len(), 1, "{t:?}");
        assert_eq!(t.skipped.len(), 1, "{t:?}");
        assert!(
            t.skipped[0]
                .1
                .starts_with("skipped: staging budget exhausted")
        );
        assert!(t.failed.is_empty());

        // The archive writer deleting files gives the bytes back.
        ctx.staging_removed("s/small.bin");
        ctx.staging_removed("t/small.bin");
        assert_eq!(ctx.staged_bytes().0, 0);
        assert_eq!(ctx.staged_bytes().1, 100);
        ctx.copy_capped(&src.join("big.bin"), "s/big.bin", CopyLimits::UNLIMITED)
            .unwrap();
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn tools_never_bare_names() {
        let ctx = test_ctx("tool");
        assert!(ctx.try_tool("cmd").unwrap().starts_with(&ctx.host_system32));
        assert!(ctx.try_tool("wmic").is_ok() || !ctx.host_system32.join(r"wbem\wmic.exe").exists());
        let e = ctx.try_tool("definitely-not-a-tool-xyz").unwrap_err();
        assert!(format!("{e}").contains("not available"));
        assert!(ctx.tool("definitely-not-a-tool-xyz").is_absolute());
        let e = ctx
            .run_cmd(
                "x",
                "definitely-not-a-tool-xyz",
                &["/?"],
                Duration::from_secs(5),
            )
            .unwrap_err();
        assert!(format!("{e:#}").contains("not available"), "{e:#}");
        let _ = fs::remove_dir_all(&ctx.staging);
    }
}
