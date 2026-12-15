//! Command line (clap). Lives in the library so it can be unit-tested; used by main.rs.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "crashlogs",
    version,
    about = "Collect Windows crash evidence into one .tar.zst file"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Cmd>,
    /// How many days of event logs/history to collect.
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=3650))]
    pub days: u32,
    /// Output directory for the .tar.zst (default: next to the exe, see PLAN.md).
    #[arg(long, value_name = "DIR", global = true)]
    pub out: Option<PathBuf>,
    /// zstd compression level (1-22).
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(i32).range(1..=22))]
    pub level: i32,
    /// Quick run for testing: skip the slow or large parts (read-only chkdsk, msinfo32, DISM,
    /// powercfg reports, the full MEMORY.DMP and the Security event log). By default everything
    /// is collected.
    #[arg(long)]
    pub lite: bool,
    /// Don't open Explorer at the end.
    #[arg(long)]
    pub no_open: bool,
    /// Don't wait for Enter at the end.
    #[arg(long, global = true)]
    pub no_pause: bool,
    /// Minutes of the CPU/memory stability test that runs after the archive is saved
    /// (default 5, 0 = no test). Not run offline/WinRE or on battery, nor with --lite unless
    /// given explicitly.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(0..=120))]
    pub stress_minutes: Option<u32>,
    /// (hidden) Stability test: memory to test, in percent of the available RAM.
    #[arg(long, hide = true, global = true, value_name = "P", default_value_t = 70, value_parser = clap::value_parser!(u32).range(1..=90))]
    pub stress_mem_pct: u32,
    /// Collect from an offline Windows on this drive (e.g. E:), as in WinRE.
    #[arg(long, value_name = "DRIVE")]
    pub offline: Option<String>,
    /// Show progress in a window (the default when started by double-click).
    #[arg(long, conflicts_with = "console")]
    pub gui: bool,
    /// Show progress in the console (the default when started from a command prompt).
    #[arg(long)]
    pub console: bool,
    /// (hidden) Play a scripted fake run in the window (collects nothing), to check the layout.
    #[arg(long, hide = true)]
    pub gui_demo: bool,
    /// (hidden) With --gui-demo: save window captures as `<PATH>-1.png`, `<PATH>-2.png`, ...
    #[arg(long, hide = true, value_name = "PATH", requires = "gui_demo")]
    pub gui_screenshot: Option<PathBuf>,
    /// (hidden) How many collectors may run at once.
    #[arg(long, hide = true, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=64))]
    pub jobs: u32,
    /// (hidden) Staging byte budget (bytes in staging at once), e.g. 2G, 500M.
    /// Default: min(4 GiB, 25% of the free space on the staging volume).
    #[arg(long, hide = true, value_name = "BYTES", value_parser = parse_size)]
    pub max_bytes: Option<u64>,
    /// (hidden) Cap on the total compressed archive size (default 8G).
    #[arg(long, hide = true, value_name = "BYTES", value_parser = parse_size)]
    pub max_archive_bytes: Option<u64>,
    /// (hidden) Split the archive into parts of at most this size (default: 3.9G on FAT/FAT32
    /// output volumes, otherwise no split).
    #[arg(long, hide = true, value_name = "BYTES", value_parser = parse_size)]
    pub max_part_bytes: Option<u64>,
}

/// Default length of the stability test after the archive.
pub const DEFAULT_STRESS_MINUTES: u32 = 5;

impl Cli {
    /// Minutes of the stability test after the archive (0 = none): `--stress-minutes`, else
    /// 5, but 0 with `--lite` (a quick test run) unless `--stress-minutes` was given.
    pub fn stress_minutes(&self) -> u32 {
        match self.stress_minutes {
            Some(m) => m,
            None if self.lite => 0,
            None => DEFAULT_STRESS_MINUTES,
        }
    }

    /// What gets collected: everything, unless `--lite`.
    pub fn flags(&self) -> crate::ctx::Flags {
        crate::ctx::Flags {
            include_full_dump: !self.lite,
            include_security: !self.lite,
            deep: !self.lite,
        }
    }
}

/// `123`, `64K`, `500M`, `4G`, `1T` (binary units, case-insensitive, optional `B`/`iB`).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim().to_ascii_uppercase();
    let t = t
        .strip_suffix("IB")
        .or_else(|| t.strip_suffix('B'))
        .unwrap_or(&t);
    let (num, mul) = match t.chars().last() {
        Some('K') => (&t[..t.len() - 1], 1u64 << 10),
        Some('M') => (&t[..t.len() - 1], 1 << 20),
        Some('G') => (&t[..t.len() - 1], 1 << 30),
        Some('T') => (&t[..t.len() - 1], 1 << 40),
        _ => (t, 1),
    };
    let n: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("invalid size {s:?} (examples: 1048576, 500M, 4G)"))?;
    if !(n.is_finite() && n > 0.0) {
        return Err(format!("size must be positive: {s:?}"));
    }
    Ok((n * mul as f64) as u64)
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// Extract a crashlogs .tar.zst archive.
    Unpack {
        file: PathBuf,
        /// Target directory (default: next to the file, without .tar.zst).
        dir: Option<PathBuf>,
    },
    /// Run only the CPU/memory stability test (e.g. again after changing BIOS settings).
    Stress {
        /// Test length in minutes.
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u32).range(1..=120))]
        minutes: u32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Cli::try_parse_from(["crashlogs"]).unwrap();
        assert_eq!((c.days, c.level, c.jobs), (30, 10, 4));
        assert!(c.command.is_none() && c.out.is_none() && c.offline.is_none());
        assert!(c.max_bytes.is_none() && c.max_archive_bytes.is_none());
        assert!(c.max_part_bytes.is_none());
        assert!(!(c.lite || c.no_open || c.no_pause));
        let f = c.flags();
        assert!(
            f.include_full_dump && f.include_security && f.deep,
            "default is everything"
        );
    }

    #[test]
    fn all_flags() {
        let c = Cli::try_parse_from([
            "crashlogs",
            "--days",
            "7",
            "--out",
            "D:\\o",
            "--level",
            "19",
            "--lite",
            "--no-open",
            "--no-pause",
            "--offline",
            "E:",
        ])
        .unwrap();
        assert_eq!((c.days, c.level), (7, 19));
        assert_eq!(c.offline.as_deref(), Some("E:"));
        assert!(c.lite && c.no_open && c.no_pause);
        let f = c.flags();
        assert!(!(f.include_full_dump || f.include_security || f.deep));
        assert!(Cli::try_parse_from(["crashlogs", "--level", "30"]).is_err());
    }

    #[test]
    fn hidden_flags() {
        let c = Cli::try_parse_from([
            "crashlogs",
            "--jobs",
            "2",
            "--max-bytes",
            "500M",
            "--max-archive-bytes",
            "1G",
            "--max-part-bytes",
            "65536",
        ])
        .unwrap();
        assert_eq!(c.jobs, 2);
        assert_eq!(c.max_bytes, Some(500 << 20));
        assert_eq!(c.max_archive_bytes, Some(1 << 30));
        assert_eq!(c.max_part_bytes, Some(65536));
        assert!(Cli::try_parse_from(["crashlogs", "--jobs", "0"]).is_err());
        assert_eq!(parse_size("3.9G"), Ok((3.9 * (1u64 << 30) as f64) as u64));
        assert_eq!(parse_size("64KiB"), Ok(65536));
        assert!(parse_size("lots").is_err() && parse_size("0").is_err());
    }

    #[test]
    fn stress_flags() {
        let c = Cli::try_parse_from(["crashlogs"]).unwrap();
        assert_eq!((c.stress_minutes(), c.stress_mem_pct), (5, 70));
        let c = Cli::try_parse_from(["crashlogs", "--stress-minutes", "0"]).unwrap();
        assert_eq!(c.stress_minutes(), 0);
        // --lite: no test unless asked for explicitly.
        let c = Cli::try_parse_from(["crashlogs", "--lite"]).unwrap();
        assert_eq!(c.stress_minutes(), 0);
        let c = Cli::try_parse_from(["crashlogs", "--lite", "--stress-minutes", "1"]).unwrap();
        assert_eq!(c.stress_minutes(), 1);
        assert!(Cli::try_parse_from(["crashlogs", "--stress-minutes", "121"]).is_err());
        let c = Cli::try_parse_from([
            "crashlogs",
            "stress",
            "--minutes",
            "1",
            "--stress-mem-pct",
            "20",
            "--no-pause",
        ])
        .unwrap();
        assert_eq!(c.command, Some(Cmd::Stress { minutes: 1 }));
        assert_eq!(c.stress_mem_pct, 20);
        assert!(c.no_pause);
        let c = Cli::try_parse_from(["crashlogs", "stress"]).unwrap();
        assert_eq!(c.command, Some(Cmd::Stress { minutes: 5 }));
        assert!(Cli::try_parse_from(["crashlogs", "stress", "--minutes", "0"]).is_err());
    }

    #[test]
    fn ui_flags() {
        let c = Cli::try_parse_from(["crashlogs"]).unwrap();
        assert!(!(c.gui || c.console || c.gui_demo) && c.gui_screenshot.is_none());
        let c = Cli::try_parse_from(["crashlogs", "--gui", "--no-pause"]).unwrap();
        assert!(c.gui && !c.console && c.no_pause);
        let c = Cli::try_parse_from(["crashlogs", "--console"]).unwrap();
        assert!(c.console);
        assert!(Cli::try_parse_from(["crashlogs", "--gui", "--console"]).is_err());
        let c = Cli::try_parse_from(["crashlogs", "--gui-demo", "--gui-screenshot", "x"]).unwrap();
        assert!(c.gui_demo && c.gui_screenshot.is_some());
        assert!(Cli::try_parse_from(["crashlogs", "--gui-screenshot", "x"]).is_err());
    }

    #[test]
    fn unpack() {
        let c = Cli::try_parse_from(["crashlogs", "unpack", "a.tar.zst"]).unwrap();
        assert_eq!(
            c.command,
            Some(Cmd::Unpack {
                file: "a.tar.zst".into(),
                dir: None
            })
        );
        let c = Cli::try_parse_from(["crashlogs", "unpack", "a.tar.zst", "out"]).unwrap();
        assert_eq!(
            c.command,
            Some(Cmd::Unpack {
                file: "a.tar.zst".into(),
                dir: Some("out".into())
            })
        );
    }
}
