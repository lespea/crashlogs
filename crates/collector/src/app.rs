//! crashlogs.exe: CLI, banner, orchestration, final prompt. See PLAN.md "Behaviour".
//!
//! Flow: detect target → output dir → staging (+ sibling scratch) → start the archive
//! writer thread → run collectors (each finished collector's files are streamed into the
//! archive and deleted from staging, analysis inputs excepted) → analysis → cancel, grace
//! period, timed-out collectors' files → sweep leftovers → manifest.json → seal staging →
//! SUMMARY.txt, summary.json, manifest.json, collector.log as the last entries → rename.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use jiff::{Timestamp, ZonedDateTime};

use crashlogs::archive::{self, ArchiveWriter, Batch, BatchFile, WriterOptions};
use crashlogs::cli::{Cli, Cmd};
use crashlogs::ctx::{self, Ctx, Settings, Since, human_bytes};
use crashlogs::model::{
    self, ArchiveMeta, CollectorEntry, FINAL_ENTRIES, MANIFEST_JSON, Manifest, ManifestFile,
    Options, RunInfo, SUMMARY_JSON, SUMMARY_TXT, StagingInfo, Status, Totals,
};
use crashlogs::runner::{self, CollectorReport};
use crashlogs::sensors::Sampler;
use crashlogs::target::{self, Detection, StagingCandidate};
use crashlogs::ui::{self, UiEvent};
use crashlogs::{analysis, collectors, stress};
use crashlogs::{errln, outln};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ANALYSIS_BUDGET: Duration = Duration::from_secs(180);
/// How long timed-out collectors get to return after `cancel()` before their files are
/// archived as they are.
const DETACH_GRACE: Duration = Duration::from_secs(5);
/// Row interval of `system/sensors.csv`.
const SENSOR_INTERVAL: Duration = Duration::from_secs(2);

pub fn main() -> ExitCode {
    runner::install_panic_hook();
    target::suppress_error_dialogs();
    let cli = Cli::parse();
    if let Some(Cmd::Unpack { file, dir }) = &cli.command {
        return unpack(file, dir.as_deref());
    }
    if let Some(Cmd::Stress { minutes }) = &cli.command {
        let code = stress::standalone(&cli, *minutes);
        if !cli.no_pause {
            outln!("\nPress Enter to close...");
            let _ = io::stdin().lock().read_line(&mut String::new());
        }
        return code;
    }

    // Window or console: see ui::choose_mode. The window replaces the console only once it
    // is up; if it can't be created the run continues in the console.
    let procs = ui::console_processes();
    let mode = ui::choose_mode(cli.console, cli.gui || cli.gui_demo, false, procs);
    let gui = mode == ui::Mode::Gui && {
        let opts = ui::GuiOptions {
            version: VERSION.into(),
        };
        match ui::start_gui(opts, procs == 1) {
            Ok(()) => true,
            Err(e) => {
                errln!("note: the progress window could not be opened ({e}); using the console");
                false
            }
        }
    };
    if cli.gui_demo {
        ui::demo::run(ui::gui_hwnd(), cli.gui_screenshot.as_deref());
        ui::finish(cli.no_pause);
        return ExitCode::SUCCESS;
    }

    let (code, det) = collect(&cli);
    ui::emit(UiEvent::RunFinished {
        ok: code == ExitCode::SUCCESS,
    });
    if gui {
        // --no-pause: close the window by itself; otherwise wait for the Close button.
        ui::finish(cli.no_pause);
        return code;
    }
    if !cli.no_pause {
        if det.as_ref().is_some_and(|d| d.winpe) {
            outln!("\nWrite the path above down, then press Enter to close...");
        } else {
            outln!("\nPress Enter to close...");
        }
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
    }
    code
}

fn unpack(file: &Path, dir: Option<&Path>) -> ExitCode {
    match archive::unpack_report(file, dir) {
        Ok(r) => {
            if r.parts.len() > 1 {
                outln!("Archive has {} parts:", r.parts.len());
                for p in &r.parts {
                    outln!("  {}", p.display());
                }
            }
            for (p, why) in &r.skipped {
                outln!("skipped {p}: {why}");
            }
            for j in &r.joined {
                outln!("joined split pieces into {j}");
            }
            for e in &r.errors {
                errln!("ERROR: {e}");
            }
            outln!("Extracted {} files to {}", r.files, r.dir.display());
            if r.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            errln!("unpack failed: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Removes the scratch dir on every exit path (retrying briefly: a detached collector may
/// still hold a file in it for a moment).
struct ScratchGuard(Ctx);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        for _ in 0..3 {
            self.0.remove_scratch();
            if !self.0.scratch_root().exists() {
                return;
            }
            thread::sleep(Duration::from_millis(700));
        }
        outln!(
            "note: could not delete the scratch dir {}",
            self.0.scratch_root().display()
        );
    }
}

/// The whole collection run. Returns the exit code and the detection (for the final prompt).
fn collect(cli: &Cli) -> (ExitCode, Option<Detection>) {
    let t0 = Instant::now();
    let started = Timestamp::now();
    let stamp = ZonedDateTime::now().strftime("%Y%m%d-%H%M%S").to_string();

    let det = target::detect(cli.offline.as_deref());
    let elevated = ctx::is_elevated();
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    banner(&det, elevated, cli.days);
    ui::emit(UiEvent::RunStarted {
        mode: mode_label(&det, &hostname),
        admin: elevated,
        days: cli.days,
    });

    if elevated {
        // Backup only (read anything). SeRestorePrivilege (write anything) is not needed.
        let _ = ctx::enable_privilege("SeBackupPrivilege");
    }

    let out = match target::choose_output_dir(cli.out.as_deref(), &det) {
        Ok(o) => o,
        Err(e) => {
            errln!("ERROR: {e:#}");
            ui::emit(UiEvent::ArchiveFailed(format!("{e:#}")));
            return (ExitCode::FAILURE, Some(det));
        }
    };
    for w in &out.warnings {
        outln!("WARNING: {w}");
    }
    outln!(" Output:  {}  ({})", out.dir.display(), out.reason);

    let (staging, staging_cand) = match create_staging(&det, &out.dir, &stamp) {
        Ok(s) => s,
        Err(e) => {
            errln!("ERROR: cannot create a staging directory: {e:#}");
            ui::emit(UiEvent::ArchiveFailed(format!(
                "cannot create a staging directory: {e:#}"
            )));
            return (ExitCode::FAILURE, Some(det));
        }
    };
    if let Some(w) = &staging_cand.warning {
        outln!("\n !!! WARNING: {w}\n");
    }

    let flags = cli.flags();
    let ctx = match Ctx::new(Settings {
        target: det.target.clone(),
        detection: det.clone(),
        days: cli.days,
        since: Since::new(cli.days),
        flags,
        staging: staging.clone(),
        elevated,
        winpe: det.winpe,
        hostname: hostname.clone(),
        host_windows_dir: target::host_windows_dir(),
        host_system32: target::host_system32(),
    }) {
        Ok(c) => c,
        Err(e) => {
            errln!("ERROR: {e:#}");
            ui::emit(UiEvent::ArchiveFailed(format!("{e:#}")));
            return (ExitCode::FAILURE, Some(det));
        }
    };
    let _scratch = ScratchGuard(ctx.clone());
    // "Stop collecting" in the window: collectors stop early, nothing new starts, and the
    // archive is finished with what is there.
    let cancel_ctx = ctx.clone();
    ui::set_cancel_hook(move || cancel_ctx.cancel());
    if ui::collect_cancelled() {
        ctx.cancel();
    }
    // Where earlier runs left their files (previous stability tests).
    let mut out_dirs = vec![out.dir.clone()];
    out_dirs.extend(target::output_candidates(&det).into_iter().map(|(d, _)| d));
    out_dirs.dedup();
    ctx.set_output_dirs(out_dirs);
    if let Some(b) = cli.max_bytes {
        ctx.set_staging_budget(b);
    }
    outln!(
        " Staging: {}  (budget {}, keeps {} free)",
        staging.display(),
        human_bytes(ctx.staging_budget()),
        human_bytes(ctx.free_reserve())
    );
    ctx.log(format!(
        "crashlogs {VERSION}, args {:?}",
        std::env::args().collect::<Vec<_>>()
    ));
    ctx.log(format!("mode {}: {}", det.target.describe(), det.reason));
    if let Some(e) = &det.error {
        ctx.log(format!("detection error: {e}"));
    }
    ctx.log(format!(
        "elevated {elevated}, output {} ({}), staging {} ({}), budget {} bytes, reserve {} bytes",
        out.dir.display(),
        out.reason,
        staging.display(),
        staging_cand.reason,
        ctx.staging_budget(),
        ctx.free_reserve()
    ));
    if let Some(w) = &staging_cand.warning {
        ctx.log(format!("WARNING: {w}"));
    }

    // Archive writer (streams while collectors run).
    let host_part = match &det.target {
        target::Target::Live => hostname.clone(),
        target::Target::Offline { .. } => format!(
            "offline-{}",
            det.target
                .drive_letter()
                .map(String::from)
                .unwrap_or_else(|| "dir".into())
        ),
    };
    let file_name = archive::archive_file_name(&host_part, &stamp);
    let output_fs = target::volume_fs_name(&out.dir);
    let max_part = cli
        .max_part_bytes
        .or_else(|| output_fs.as_deref().and_then(target::max_part_bytes_for_fs));
    let opts = WriterOptions {
        level: cli.level,
        workers: archive::default_workers(),
        max_part_bytes: max_part,
        max_total_bytes: cli
            .max_archive_bytes
            .unwrap_or(archive::DEFAULT_MAX_ARCHIVE_BYTES),
    };
    if let Some(m) = max_part {
        outln!(
            " Archive: split into parts of at most {} ({} output volume)",
            human_bytes(m),
            output_fs.as_deref().unwrap_or("?")
        );
    }
    outln!();
    ctx.log(format!(
        "archive: zstd level {}, {} workers, output fs {:?}, max part {:?}, max total {}",
        opts.level, opts.workers, output_fs, opts.max_part_bytes, opts.max_total_bytes
    ));
    let mut dest = out.dir.join(&file_name);
    let mut writer = match spawn_writer(&ctx, &dest, &opts) {
        Ok(w) => Some(w),
        Err(e) => {
            outln!("WARNING: cannot start the archive yet ({e:#}); will retry at the end");
            ctx.log(format!("archive writer: {e:#}"));
            None
        }
    };

    // Collect, streaming each finished collector into the archive.
    let mut held: Vec<Batch> = Vec::new();
    let mut on_done = |e: &CollectorEntry, complete: bool| {
        let batch = batch_for(e, complete);
        match &writer {
            Some(w) => w.send(batch),
            None => held.push(batch),
        }
    };
    let sensors = start_sensors(&ctx);
    let (mut entries, detached) =
        runner::run_streaming(&ctx, collectors::all(), cli.jobs as usize, &mut on_done);
    // Appended last, so the indices `detached` uses stay valid.
    entries.push(stop_sensors(&ctx, sensors, &mut on_done));
    runner::fill_files(&ctx, &mut entries);

    let mut manifest = Manifest {
        tool: "crashlogs".into(),
        version: VERSION.into(),
        args: std::env::args().collect(),
        host: hostname.clone(),
        elevated,
        started: started.to_string(),
        finished: String::new(),
        duration_ms: 0,
        detection: det.clone(),
        options: Options {
            days: cli.days,
            level: cli.level,
            lite: cli.lite,
            include_full_dump: flags.include_full_dump,
            include_security: flags.include_security,
            deep: flags.deep,
        },
        output_dir: out.dir.display().to_string(),
        output_dir_reason: out.reason.clone(),
        collectors: entries,
        analysis: None,
        totals: Totals::default(),
    };

    // Analyse (its inputs are still in staging).
    ui::emit(UiEvent::Activity("Analysing what was collected...".into()));
    let snapshot = manifest.clone();
    let analysis_entry = runner::run_isolated(&ctx, "analysis", ANALYSIS_BUDGET, move |c| {
        analysis::run(c, &snapshot).map(|_| CollectorReport::default())
    });
    if !staging.join(SUMMARY_TXT).is_file() {
        write_fallback_summary(&ctx, &manifest, &analysis_entry);
    }
    manifest.analysis = Some(analysis_entry);

    // Stop background work; archive what the timed-out collectors left.
    ctx.cancel();
    if !detached.pending().is_empty() {
        outln!(
            "Waiting up to {}s for: {}",
            DETACH_GRACE.as_secs(),
            detached.pending().join(", ")
        );
        ui::emit(UiEvent::Activity(format!(
            "Waiting up to {}s for: {}",
            DETACH_GRACE.as_secs(),
            detached.pending().join(", ")
        )));
    }
    detached.settle(&ctx, DETACH_GRACE, &mut manifest.collectors, &mut on_done);

    if writer.is_none() {
        // The output was not writable at the start: try again, then the other locations.
        let mut dirs = vec![out.dir.clone()];
        dirs.extend(target::output_candidates(&det).into_iter().map(|(d, _)| d));
        for d in dirs {
            if !target::probe_writable(&d) {
                continue;
            }
            let cand = d.join(&file_name);
            if let Ok(w) = spawn_writer(&ctx, &cand, &opts) {
                dest = cand;
                for b in held.drain(..) {
                    w.send(b);
                }
                writer = Some(w);
                break;
            }
        }
    }
    let Some(writer) = writer else {
        errln!("\nERROR: no writable location for the archive.");
        errln!("The collected files were kept in:\n  {}", staging.display());
        ui::emit(UiEvent::ArchiveFailed(format!(
            "No writable location for the archive. The collected files were kept in {}",
            staging.display()
        )));
        return (ExitCode::FAILURE, Some(det));
    };

    // Leftovers nobody claimed, then everything the manifest needs to know.
    outln!("\nFinishing the archive (zstd level {})...", cli.level);
    ui::emit(UiEvent::Activity("Finishing the archive...".into()));
    writer.sweep(&FINAL_ENTRIES);
    let st = writer.sync();
    for (rel, note) in st.notes.iter().chain(st.skipped.iter()) {
        ctx.note_file(rel, note.clone());
    }
    runner::fill_files(&ctx, &mut manifest.collectors);
    if let Some(a) = &mut manifest.analysis {
        a.files = ctx.files_of("analysis");
    }
    let attributed: std::collections::HashSet<&str> = manifest
        .collectors
        .iter()
        .chain(manifest.analysis.iter())
        .flat_map(|c| c.files.iter().map(|f| f.path.as_str()))
        .collect();
    let unattributed: Vec<String> = st
        .swept
        .iter()
        .filter(|r| !attributed.contains(r.as_str()))
        .cloned()
        .collect();
    let (mut files, mut bytes) = (st.files, st.input_bytes);
    for f in [SUMMARY_TXT, SUMMARY_JSON] {
        if let Ok(m) = fs::metadata(staging.join(f)) {
            files += 1;
            bytes += m.len();
        }
    }
    manifest.totals = Totals { files, bytes };
    let run_info = RunInfo {
        staging: StagingInfo {
            dir: staging.display().to_string(),
            reason: staging_cand.reason.clone(),
            warning: staging_cand.warning.clone(),
            budget_bytes: ctx.staging_budget(),
            reserve_bytes: ctx.free_reserve(),
            peak_bytes: ctx.staged_bytes().1,
        },
        archive: ArchiveMeta {
            level: cli.level,
            max_part_bytes: opts.max_part_bytes,
            max_total_bytes: opts.max_total_bytes,
            output_fs: output_fs.clone(),
            parts: st
                .parts
                .iter()
                .map(|p| {
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                })
                .collect(),
            order: "each collector's files when it finished, then timed-out collectors' files, \
                    then unattributed leftovers, then SUMMARY.txt, summary.json, manifest.json, \
                    collector.log"
                .into(),
            skipped: st.skipped.clone(),
        },
        jobs: cli.jobs,
        unattributed_files: unattributed,
    };
    manifest.finished = Timestamp::now().to_string();
    manifest.duration_ms = t0.elapsed().as_millis() as u64;
    if let Err(e) = ctx.write_json(
        MANIFEST_JSON,
        &ManifestFile {
            manifest: &manifest,
            run: &run_info,
        },
    ) {
        errln!("WARNING: could not write manifest.json: {e:#}");
    }
    ctx.seal_all();
    ctx.log(format!(
        "archiving the final files; {} files ({}) archived so far, staging peak {}",
        st.files,
        human_bytes(st.input_bytes),
        human_bytes(ctx.staged_bytes().1)
    ));
    ctx.close_log();
    writer.send(Batch {
        label: "final".into(),
        files: FINAL_ENTRIES
            .iter()
            .map(|f| BatchFile {
                rel: f.to_string(),
                delete: false,
            })
            .collect(),
        ignore_cap: true,
    });

    match writer.finish() {
        Ok(info) => {
            if let Err(e) = fs::remove_dir_all(&staging) {
                outln!(
                    "note: could not delete staging dir {}: {e}",
                    staging.display()
                );
            }
            for (f, e) in &info.skipped {
                outln!("note: {f}: {e}");
            }
            for (f, n) in &info.notes {
                outln!("note: {f}: {n}");
            }
            final_message(&info.parts, info.bytes, t0.elapsed(), None);
            if !cli.no_open && !det.target.is_offline() && !det.winpe {
                ui::open_explorer(&info.path);
            }
            ui::set_cancel_hook(|| {});
            if ui::collect_cancelled() {
                // Stopped by the person: incomplete archive, no stability test.
                ui::emit(UiEvent::StressSkipped("collection was stopped".into()));
                return (ExitCode::FAILURE, Some(det));
            }
            // The archive is complete and synced (finish() fsyncs every part): only now
            // the optional stability test that may crash the PC.
            stress::after_archive(cli, &det, &info.parts);
            (ExitCode::SUCCESS, Some(det))
        }
        Err(fail) => {
            errln!("\nERROR: writing the archive failed: {}", fail.error);
            for p in &fail.status.parts {
                if p.is_file() {
                    errln!("(complete earlier part kept: {})", p.display());
                }
            }
            match write_minimal(&staging, &dest, &det, cli.level) {
                Some(info) => {
                    final_message(
                        std::slice::from_ref(&info.path),
                        info.bytes,
                        t0.elapsed(),
                        Some(
                            "Only a small fallback archive could be written (summary, manifest, logs).",
                        ),
                    );
                }
                None => {
                    errln!("The fallback archive could not be written either.");
                    ui::emit(UiEvent::ArchiveFailed(format!(
                        "Writing the archive failed: {}",
                        fail.error
                    )));
                }
            }
            errln!(
                "The collected files that were not archived yet are kept in:\n  {}",
                staging.display()
            );
            (ExitCode::FAILURE, Some(det))
        }
    }
}

/// Start the background sensor sampler (both modes; every source is optional) writing
/// `system/sensors.csv` under its own scope.
fn start_sensors(ctx: &Ctx) -> Result<(Sampler, Instant), String> {
    let sctx = ctx.scoped(model::SENSORS_SCOPE);
    let res = sctx
        .path(model::SENSORS_CSV)
        .map_err(|e| format!("{e:#}"))
        .and_then(|p| Sampler::start(&p, SENSOR_INTERVAL).map_err(|e| e.to_string()));
    match res {
        Ok(s) => {
            sctx.log(format!("started, every {}s", SENSOR_INTERVAL.as_secs()));
            ui::emit(UiEvent::CollectorStarted(model::SENSORS_SCOPE.into()));
            Ok((s, Instant::now()))
        }
        Err(e) => {
            sctx.log(format!("could not start: {e}"));
            Err(e)
        }
    }
}

/// Stop the sampler, write `system/sensors_summary.json`, hand both files to the archive
/// writer and return the sampler's manifest entry.
fn stop_sensors(
    ctx: &Ctx,
    started: Result<(Sampler, Instant), String>,
    on_done: runner::OnDone<'_>,
) -> CollectorEntry {
    let name = model::SENSORS_SCOPE;
    let sctx = ctx.scoped(name);
    let mut e = CollectorEntry {
        name: name.into(),
        status: Status::Ok,
        duration_ms: 0,
        notes: Vec::new(),
        warnings: Vec::new(),
        error: None,
        files: Vec::new(),
    };
    match started {
        Ok((sampler, t)) => {
            let sum = sampler.stop();
            e.duration_ms = t.elapsed().as_millis() as u64;
            let mhz = match (sum.min_effective_mhz, sum.max_effective_mhz) {
                (Some(lo), Some(hi)) => format!(", effective CPU clock {lo:.0}-{hi:.0} MHz"),
                _ => String::new(),
            };
            let temp = sum
                .max_thermal_c
                .map(|t| format!(", max thermal zone {t:.0} C"))
                .unwrap_or_default();
            e.notes.push(format!(
                "{} samples every {}s (sources: {}){mhz}{temp}",
                sum.samples,
                SENSOR_INTERVAL.as_secs(),
                if sum.sources.is_empty() {
                    "none".to_string()
                } else {
                    sum.sources.join(", ")
                }
            ));
            // Missing sources are expected (WinPE, VMs): notes, not warnings.
            e.notes.extend(sum.errors.iter().cloned());
            if let Err(err) = sctx.write_json(model::SENSORS_SUMMARY_JSON, &sum) {
                e.warnings.push(format!("{err:#}"));
            }
            if sum.samples == 0 {
                e.warnings.push("no samples taken".into());
            }
        }
        Err(why) => {
            e.status = Status::Fail;
            e.error = Some(why);
        }
    }
    if e.status == Status::Ok && !e.warnings.is_empty() {
        e.status = Status::Warn;
    }
    let secs = e.duration_ms as f64 / 1000.0;
    let (line, note) = match e.status {
        Status::Ok => (format!("[ok] {name} ({secs:.1}s)"), None),
        Status::Warn => (
            format!("[warn] {name} ({secs:.1}s): {}", e.warnings[0]),
            Some(e.warnings[0].clone()),
        ),
        _ => (
            format!("[fail] {name}: {}", e.error.as_deref().unwrap_or("")),
            e.error.clone(),
        ),
    };
    runner::report_done(name, e.status, secs, note, line);
    sctx.log(format!(
        "{:?}; error={:?}; warnings={:?}; notes={:?}",
        e.status, e.error, e.warnings, e.notes
    ));
    e.files = ctx.hand_off(name);
    on_done(&e, true);
    e
}

fn spawn_writer(ctx: &Ctx, dest: &Path, opts: &WriterOptions) -> anyhow::Result<ArchiveWriter> {
    let rctx = ctx.clone();
    ArchiveWriter::spawn(
        &ctx.staging,
        dest,
        opts.clone(),
        Some(Box::new(move |rel: &str| rctx.staging_removed(rel))),
    )
}

/// The batch for one collector: its files, deleted after archiving when the collector
/// completed, except analysis inputs (kept until the end) and the final entries.
fn batch_for(e: &CollectorEntry, complete: bool) -> Batch {
    Batch {
        label: e.name.clone(),
        files: e
            .files
            .iter()
            .filter(|f| !FINAL_ENTRIES.contains(&f.path.as_str()))
            .map(|f| BatchFile {
                rel: f.path.clone(),
                delete: complete && !model::is_analysis_input(&f.path),
            })
            .collect(),
        ignore_cap: false,
    }
}

/// `<name>-minimal.tar.zst` next to the failed archive, else in the next writable output
/// location.
fn write_minimal(
    staging: &Path,
    dest: &Path,
    det: &Detection,
    level: i32,
) -> Option<archive::ArchiveInfo> {
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.strip_suffix(".tar.zst").unwrap_or(&name).to_string();
    let min_name = format!("{stem}-minimal.tar.zst");
    let mut dirs: Vec<PathBuf> = dest.parent().map(Path::to_path_buf).into_iter().collect();
    for (d, _) in target::output_candidates(det) {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    for d in dirs {
        if !target::probe_writable(&d) {
            continue;
        }
        match archive::create_minimal(staging, &d.join(&min_name), level) {
            Ok(info) => return Some(info),
            Err(e) => errln!("fallback archive in {} failed: {e:#}", d.display()),
        }
    }
    None
}

fn banner(det: &Detection, elevated: bool, days: u32) {
    let line = "=".repeat(72);
    outln!("{line}");
    outln!(" crashlogs {VERSION} - Windows crash evidence collector");
    outln!("{line}");
    outln!(" Mode:    {}", det.target.describe());
    outln!(" Reason:  {}", det.reason);
    if !det.other_candidates.is_empty() {
        let others: Vec<String> = det
            .other_candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        outln!(
            " Other Windows installs found (not used): {}",
            others.join(", ")
        );
    }
    if let Some(e) = &det.error {
        outln!("\n !!! {e}\n");
    }
    outln!(
        " Admin:   {}",
        if elevated {
            "yes"
        } else {
            "NO - some data will be missing"
        }
    );
    outln!(" Window:  last {days} days");
}

/// Create the staging dir at the first workable location of
/// [`target::staging_candidates`] (live: `%TEMP%\crashlogs-<ts>`; offline/WinPE: next to
/// the output, never on the offline target unless nothing else is writable).
fn create_staging(
    det: &Detection,
    out_dir: &Path,
    stamp: &str,
) -> anyhow::Result<(PathBuf, StagingCandidate)> {
    let mut last_err = None;
    for cand in target::staging_candidates(det, out_dir) {
        let name = if cand.dot_staging {
            format!("crashlogs-{stamp}.staging")
        } else {
            format!("crashlogs-{stamp}")
        };
        for n in 0..100 {
            let dir = if n == 0 {
                cand.base.join(&name)
            } else {
                cand.base.join(format!("{name}-{n}"))
            };
            let d = dir.clone();
            match target::with_timeout(target::PROBE_TIMEOUT, move || fs::create_dir(&d)) {
                Some(Ok(())) => return Ok((dir, cand)),
                Some(Err(e)) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Some(Err(e)) => {
                    last_err = Some(anyhow::anyhow!("{}: {e}", dir.display()));
                    break;
                }
                None => {
                    last_err = Some(anyhow::anyhow!("{}: timed out", dir.display()));
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no free staging directory name")))
}

/// Used only if analysis did not produce SUMMARY.txt (failed, panicked or timed out).
fn write_fallback_summary(ctx: &Ctx, manifest: &Manifest, analysis: &CollectorEntry) {
    let mut s = format!(
        "crashlogs {VERSION} summary\n\nANALYSIS FAILED ({:?}): {}\nThe raw data is still in this archive.\n\n",
        analysis.status,
        analysis
            .error
            .as_deref()
            .unwrap_or("no SUMMARY.txt written")
    );
    s.push_str(&format!(
        "Mode:   {}\nReason: {}\n",
        ctx.target.describe(),
        ctx.detection.reason
    ));
    if let Some(e) = &ctx.detection.error {
        s.push_str(&format!("\n!!! ERROR: {e}\n"));
    }
    s.push_str("\nCollectors:\n");
    for c in &manifest.collectors {
        let st = match c.status {
            Status::Ok => "OK",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
            Status::Timeout => "TIMEOUT",
        };
        s.push_str(&format!(
            "  {st:<8} {}{}\n",
            c.name,
            c.error
                .as_deref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        ));
    }
    if let Err(e) = ctx.scoped("analysis").write_text(model::SUMMARY_TXT, &s) {
        errln!("WARNING: could not write SUMMARY.txt: {e:#}");
    }
}

/// The DONE box (console) / the "please send this file" panel (window).
fn final_message(parts: &[PathBuf], bytes: u64, elapsed: Duration, warning: Option<&str>) {
    ui::emit(UiEvent::ArchiveDone {
        files: parts.to_vec(),
        bytes,
        secs: elapsed.as_secs_f64(),
        warning: warning.map(String::from),
    });
}

/// "This PC (MYPC)" / "Offline Windows on E: (Windows Recovery)" for the window's header.
fn mode_label(det: &Detection, host: &str) -> String {
    match &det.target {
        target::Target::Live => format!("This PC ({host})"),
        target::Target::Offline { .. } => format!(
            "Offline Windows on {}{}",
            det.target
                .drive_letter()
                .map_or_else(|| "another drive".to_string(), |d| format!("{d}:")),
            if det.winpe { " (Windows Recovery)" } else { "" }
        ),
    }
}
