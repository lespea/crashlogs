//! crashlogs.exe: CLI, banner, orchestration, final prompt. See PLAN.md "Behaviour".

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use clap::Parser;
use jiff::{Timestamp, ZonedDateTime};

use crashlogs::cli::{Cli, Cmd};
use crashlogs::ctx::{self, Ctx, Flags, Settings, Since};
use crashlogs::model::{
    self, CollectorEntry, MANIFEST_JSON, Manifest, Options, SUMMARY_TXT, Status, Totals,
};
use crashlogs::runner::{self, CollectorReport};
use crashlogs::target::{self, Detection};
use crashlogs::{analysis, archive, collectors};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const ANALYSIS_BUDGET: Duration = Duration::from_secs(180);

fn main() -> ExitCode {
    runner::install_panic_hook();
    target::suppress_error_dialogs();
    let cli = Cli::parse();
    if let Some(Cmd::Unpack { file, dir }) = &cli.command {
        return match archive::unpack(file, dir.as_deref()) {
            Ok(d) => {
                println!("Extracted to {}", d.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("unpack failed: {e:#}");
                ExitCode::FAILURE
            }
        };
    }

    let (code, det) = collect(&cli);
    if !cli.no_pause {
        if det.as_ref().is_some_and(|d| d.winpe) {
            println!("\nWrite the path above down, then press Enter to close...");
        } else {
            println!("\nPress Enter to close...");
        }
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().lock().read_line(&mut line);
    }
    code
}

/// The whole collection run. Returns the exit code and the detection (for the final prompt).
fn collect(cli: &Cli) -> (ExitCode, Option<Detection>) {
    let t0 = Instant::now();
    let started = Timestamp::now();
    let stamp = ZonedDateTime::now().strftime("%Y%m%d-%H%M%S").to_string();

    let det = target::detect(cli.offline.as_deref());
    let elevated = ctx::is_elevated();
    banner(&det, elevated, cli.days);

    if elevated {
        for p in ["SeBackupPrivilege", "SeRestorePrivilege"] {
            let _ = ctx::enable_privilege(p);
        }
    }

    let out = match target::choose_output_dir(cli.out.as_deref(), &det) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ERROR: {e:#}");
            return (ExitCode::FAILURE, Some(det));
        }
    };
    for w in &out.warnings {
        println!("WARNING: {w}");
    }
    println!(" Output:  {}  ({})", out.dir.display(), out.reason);
    println!();

    let staging = match create_staging(&det, &out.dir, &stamp) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ERROR: cannot create a staging directory: {e:#}");
            return (ExitCode::FAILURE, Some(det));
        }
    };

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into());
    let flags = Flags {
        include_full_dump: cli.include_full_dump,
        include_security: cli.include_security,
        deep: cli.deep,
    };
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
            eprintln!("ERROR: {e:#}");
            return (ExitCode::FAILURE, Some(det));
        }
    };
    ctx.log(format!(
        "crashlogs {VERSION}, args {:?}",
        std::env::args().collect::<Vec<_>>()
    ));
    ctx.log(format!("mode {}: {}", det.target.describe(), det.reason));
    if let Some(e) = &det.error {
        ctx.log(format!("detection error: {e}"));
    }
    ctx.log(format!(
        "elevated {elevated}, output {} ({}), staging {}",
        out.dir.display(),
        out.reason,
        staging.display()
    ));

    // Collect.
    let mut entries = runner::run_all(&ctx, collectors::all());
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
            include_full_dump: cli.include_full_dump,
            include_security: cli.include_security,
            deep: cli.deep,
        },
        output_dir: out.dir.display().to_string(),
        output_dir_reason: out.reason.clone(),
        collectors: entries,
        analysis: None,
        totals: Totals::default(),
    };

    // Analyse.
    let snapshot = manifest.clone();
    let analysis_entry = runner::run_isolated(&ctx, "analysis", ANALYSIS_BUDGET, move |c| {
        analysis::run(c, &snapshot).map(|_| CollectorReport::default())
    });
    if !staging.join(SUMMARY_TXT).is_file() {
        write_fallback_summary(&ctx, &manifest, &analysis_entry);
    }
    manifest.analysis = Some(analysis_entry);

    // Stop background work, then write the manifest.
    ctx.cancel();
    runner::fill_files(&ctx, &mut manifest.collectors);
    let (files, bytes) = staging_totals(&staging);
    manifest.totals = Totals { files, bytes };
    manifest.finished = Timestamp::now().to_string();
    manifest.duration_ms = t0.elapsed().as_millis() as u64;
    if let Err(e) = ctx.write_json(MANIFEST_JSON, &manifest) {
        eprintln!("WARNING: could not write manifest.json: {e:#}");
    }
    ctx.log("archiving");
    ctx.close_log();

    // Archive.
    let host_part = match &det.target {
        target::Target::Live => hostname,
        target::Target::Offline { .. } => {
            format!(
                "offline-{}",
                det.target
                    .drive_letter()
                    .map(String::from)
                    .unwrap_or_else(|| "dir".into())
            )
        }
    };
    let dest = out.dir.join(archive::archive_file_name(&host_part, &stamp));
    println!("\nCompressing (zstd level {})...", cli.level);
    match archive::create(&staging, &dest, cli.level) {
        Ok(info) => {
            if let Err(e) = fs::remove_dir_all(&staging) {
                println!(
                    "note: could not delete staging dir {}: {e}",
                    staging.display()
                );
            }
            for (f, e) in &info.skipped {
                println!("note: not archived: {f}: {e}");
            }
            final_message(&info.path, info.bytes, t0.elapsed());
            if !cli.no_open && !det.target.is_offline() && !det.winpe {
                open_explorer(&info.path);
            }
            (ExitCode::SUCCESS, Some(det))
        }
        Err(e) => {
            eprintln!("\nERROR: creating the archive failed: {e:#}");
            eprintln!("The collected files were kept in:\n  {}", staging.display());
            (ExitCode::FAILURE, Some(det))
        }
    }
}

fn banner(det: &Detection, elevated: bool, days: u32) {
    let line = "=".repeat(72);
    println!("{line}");
    println!(" crashlogs {VERSION} - Windows crash evidence collector");
    println!("{line}");
    println!(" Mode:    {}", det.target.describe());
    println!(" Reason:  {}", det.reason);
    if !det.other_candidates.is_empty() {
        let others: Vec<String> = det
            .other_candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        println!(
            " Other Windows installs found (not used): {}",
            others.join(", ")
        );
    }
    if let Some(e) = &det.error {
        println!("\n !!! {e}\n");
    }
    println!(
        " Admin:   {}",
        if elevated {
            "yes"
        } else {
            "NO - some data will be missing"
        }
    );
    println!(" Window:  last {days} days");
}

/// Staging dir: `%TEMP%\crashlogs-<ts>` live. Offline/WinPE it goes next to the output
/// instead, because WinPE's %TEMP% is a small RAM disk.
fn create_staging(det: &Detection, out_dir: &Path, stamp: &str) -> anyhow::Result<PathBuf> {
    let bases: Vec<(PathBuf, String)> = if det.target.is_offline() || det.winpe {
        vec![(out_dir.to_path_buf(), format!("crashlogs-{stamp}.staging"))]
    } else {
        vec![
            (std::env::temp_dir(), format!("crashlogs-{stamp}")),
            (out_dir.to_path_buf(), format!("crashlogs-{stamp}.staging")),
        ]
    };
    let mut last_err = None;
    for (base, name) in bases {
        for n in 0..100 {
            let dir = if n == 0 {
                base.join(&name)
            } else {
                base.join(format!("{name}-{n}"))
            };
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(dir),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    last_err = Some(anyhow::anyhow!("{}: {e}", dir.display()));
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no free staging directory name")))
}

fn staging_totals(staging: &Path) -> (u64, u64) {
    let mut files = 0;
    let mut bytes = 0;
    for e in walkdir::WalkDir::new(staging).into_iter().flatten() {
        if e.file_type().is_file() {
            files += 1;
            bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
        }
    }
    (files, bytes)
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
        eprintln!("WARNING: could not write SUMMARY.txt: {e:#}");
    }
}

fn final_message(path: &Path, bytes: u64, elapsed: Duration) {
    let line = "#".repeat(72);
    println!("\n{line}\n#");
    println!("#   DONE. Please send this file:");
    println!("#");
    println!("#   {}", path.display());
    println!("#");
    println!(
        "#   ({:.1} MB, took {:.0}s)",
        bytes as f64 / 1_048_576.0,
        elapsed.as_secs_f64()
    );
    println!("#\n{line}");
}

/// Open Explorer with the archive selected. Best effort.
fn open_explorer(path: &Path) {
    use std::os::windows::process::CommandExt;
    let explorer = target::host_windows_dir().join("explorer.exe");
    let _ = Command::new(explorer)
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn();
}
