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
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,
    /// zstd compression level (1-22).
    #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(i32).range(1..=22))]
    pub level: i32,
    /// Also copy the full MEMORY.DMP (can be many GB, may hold sensitive data).
    #[arg(long)]
    pub include_full_dump: bool,
    /// Also export the Security event log (sensitive).
    #[arg(long)]
    pub include_security: bool,
    /// Slower extra checks (e.g. read-only chkdsk /scan).
    #[arg(long)]
    pub deep: bool,
    /// Don't open Explorer at the end.
    #[arg(long)]
    pub no_open: bool,
    /// Don't wait for Enter at the end.
    #[arg(long)]
    pub no_pause: bool,
    /// Collect from an offline Windows on this drive (e.g. E:), as in WinRE.
    #[arg(long, value_name = "DRIVE")]
    pub offline: Option<String>,
}

#[derive(Subcommand, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// Extract a crashlogs .tar.zst archive.
    Unpack {
        file: PathBuf,
        /// Target directory (default: next to the file, without .tar.zst).
        dir: Option<PathBuf>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Cli::try_parse_from(["crashlogs"]).unwrap();
        assert_eq!((c.days, c.level), (30, 12));
        assert!(c.command.is_none() && c.out.is_none() && c.offline.is_none());
        assert!(!(c.include_full_dump || c.include_security || c.deep || c.no_open || c.no_pause));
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
            "--include-full-dump",
            "--include-security",
            "--deep",
            "--no-open",
            "--no-pause",
            "--offline",
            "E:",
        ])
        .unwrap();
        assert_eq!((c.days, c.level), (7, 19));
        assert_eq!(c.offline.as_deref(), Some("E:"));
        assert!(c.include_full_dump && c.include_security && c.deep && c.no_open && c.no_pause);
        assert!(Cli::try_parse_from(["crashlogs", "--level", "30"]).is_err());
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
