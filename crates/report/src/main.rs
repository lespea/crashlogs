//! `crashlogs-report <archive.tar.zst | unpacked dir>`: deep analysis on the debugging side.
//! Unpacks the archive if needed (next to it, like `crashlogs unpack`), runs every report
//! section and writes REPORT.md + report.json into the unpacked directory. No admin needed.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use crashlogs_core::report::{self, Severity};

/// `println!` that ignores write errors (a closed pipe must not panic the report).
macro_rules! outln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout().lock(), $($arg)*);
    }};
}

/// `eprintln!` that ignores write errors.
macro_rules! errln {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

#[derive(Parser, Debug)]
#[command(
    name = "crashlogs-report",
    version,
    about = "Analyse a crashlogs archive and write REPORT.md"
)]
struct Args {
    /// A crashlogs .tar.zst (any part of a split archive) or an already unpacked directory.
    input: PathBuf,
    /// Where to unpack a .tar.zst (default: next to it, without .tar.zst).
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Print every finding, not just WARN/BAD.
    #[arg(long, short)]
    verbose: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let dir = if args.input.is_dir() {
        args.input.clone()
    } else {
        outln!("Unpacking {} ...", args.input.display());
        match crashlogs_core::archive::unpack(&args.input, args.dir.as_deref()) {
            Ok(d) => d,
            Err(e) => {
                errln!("ERROR: cannot unpack {}: {e:#}", args.input.display());
                return ExitCode::FAILURE;
            }
        }
    };
    outln!("Analysing {} ...", dir.display());
    let rep = match report::analyze(&dir) {
        Ok(r) => r,
        Err(e) => {
            errln!("ERROR: {e:#}");
            return ExitCode::FAILURE;
        }
    };
    for s in &rep.sections {
        outln!(
            "  [{}] {} ({:.1}s)",
            if s.error.is_some() { "FAIL" } else { "ok" },
            s.title,
            s.duration_ms as f64 / 1000.0
        );
        if let Some(e) = &s.error {
            outln!("         {e}");
        }
    }
    let min = if args.verbose {
        Severity::Info
    } else {
        Severity::Warn
    };
    outln!();
    for f in rep.findings().into_iter().filter(|f| f.severity >= min) {
        outln!("[{}] {} ({})", f.severity.label(), f.title, f.section);
    }
    match report::write(&rep, &dir) {
        Ok(p) => {
            outln!("\nWrote {}", p.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            errln!("ERROR: {e:#}");
            ExitCode::FAILURE
        }
    }
}
