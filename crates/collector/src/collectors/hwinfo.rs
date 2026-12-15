//! HWiNFO sensor logs the user saved themselves (HWiNFO64 "Sensors-only" with logging on).
//!
//! Looks for `*.csv` files whose first line is an HWiNFO header (`Date,Time,...` with `[unit]`
//! columns) in the exe's directory, every profile's Desktop / Downloads / Documents (and their
//! OneDrive variants) and HWiNFO's install directory; the target's `Users\*` offline. The
//! newest 3 modified within `--days` are copied (last 64 MB each) to [`model::HWINFO_DIR`] and
//! summarized (CPU/GPU temperature maxima, core/SoC/memory voltage ranges, WHEA error count,
//! first/last row time stamps) into [`model::HWINFO_SUMMARY_JSON`]. The last row of a log
//! that was running when the PC crashed is the last moment before the crash.
//!
//! Model and parser: [`crashlogs_core::formats::hwinfo`].

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub use crashlogs_core::formats::hwinfo::*;

use crate::ctx::{self, CopyLimits, Ctx};
use crate::model;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(HwinfoLogs)]
}

/// Newest logs kept.
const MAX_FILES: usize = 3;

pub struct HwinfoLogs;

impl Collector for HwinfoLogs {
    fn name(&self) -> &'static str {
        "HWiNFO logs"
    }
    fn expected(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(120)
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let dirs = search_dirs(ctx);
        let mut summary = HwinfoSummary {
            searched: dirs.iter().map(|d| d.display().to_string()).collect(),
            ..Default::default()
        };
        let mut found: Vec<(PathBuf, SystemTime, u64)> = Vec::new();
        let mut seen = HashSet::new();
        for d in &dirs {
            let Ok(rd) = fs::read_dir(d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                let is_csv = p.extension().is_some_and(|x| x.eq_ignore_ascii_case("csv"));
                if !is_csv || !seen.insert(p.display().to_string().to_lowercase()) {
                    continue;
                }
                let Ok(m) = e.metadata() else { continue };
                if !m.is_file() || !looks_like_hwinfo(&p) {
                    continue;
                }
                let mtime = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                found.push((p, mtime, m.len()));
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.1));
        let mut names = HashSet::new();
        for (p, mtime, bytes) in found {
            if !ctx.since.contains_system_time(mtime) {
                summary
                    .skipped
                    .push(skipped(&p, mtime, "older than the --days window"));
                continue;
            }
            if summary.files.len() >= MAX_FILES {
                summary
                    .skipped
                    .push(skipped(&p, mtime, "not among the newest 3 logs"));
                continue;
            }
            if ctx.is_cancelled() {
                break;
            }
            let f = handle_file(ctx, &p, mtime, bytes, &mut names, &mut r);
            r.note(f.describe());
            summary.files.push(f);
        }
        if summary.files.is_empty() {
            r.note("no HWiNFO sensor log found");
        }
        ctx.write_json(model::HWINFO_SUMMARY_JSON, &summary)?;
        Ok(r)
    }
}

fn skipped(p: &Path, mtime: SystemTime, why: &str) -> HwinfoSkipped {
    HwinfoSkipped {
        source: p.display().to_string(),
        modified: ctx::rfc3339(mtime),
        why: why.into(),
    }
}

/// Copy (tail) and parse one log.
fn handle_file(
    ctx: &Ctx,
    p: &Path,
    mtime: SystemTime,
    bytes: u64,
    names: &mut HashSet<String>,
    r: &mut CollectorReport,
) -> HwinfoFile {
    let file_name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hwinfo.csv".into());
    let mut name = file_name.clone();
    let mut n = 2;
    while !names.insert(name.to_lowercase()) {
        name = format!("{n}_{file_name}");
        n += 1;
    }
    let rel = format!("{}/{name}", model::HWINFO_DIR);
    let mut f = match parse_file(p) {
        Ok(f) => f,
        Err(e) => HwinfoFile {
            note: format!("could not parse: {e}"),
            ..Default::default()
        },
    };
    f.source = p.display().to_string();
    f.bytes = bytes;
    f.modified = ctx::rfc3339(mtime);
    match ctx.copy_capped(p, &rel, CopyLimits::tail(MAX_BYTES)) {
        Ok(c) => {
            f.copied_to = Some(c.rel.clone());
            f.truncated = c.truncated;
            if c.truncated && !f.header.is_empty() {
                // The tail lost the header line: keep it next to the copy.
                let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
                let hdr = format!("{}/{stem}.header.csv", model::HWINFO_DIR);
                if let Err(e) = ctx.write_text(&hdr, &format!("{}\n", f.header)) {
                    r.warn(format!("{hdr}: {e:#}"));
                }
            }
        }
        Err(e) => {
            r.warn(format!("copying {}: {e:#}", p.display()));
            f.note = format!("{} not copied: {e:#}", f.note).trim().to_string();
        }
    }
    f
}

/// Folders searched: the exe's directory, then per profile Desktop / Downloads / Documents
/// (plus OneDrive's), then HWiNFO's install dirs.
fn search_dirs(ctx: &Ctx) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(d) = exe.parent()
    {
        dirs.push(d.to_path_buf());
    }
    let root = ctx.target.root();
    if let Ok(rd) = fs::read_dir(root.join("Users")) {
        let mut profiles: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .filter(|p| {
                let n = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                !matches!(n.as_str(), "default" | "default user" | "all users")
            })
            .collect();
        profiles.sort();
        for prof in profiles {
            let mut bases = vec![prof.clone()];
            // OneDrive folder backup moves Desktop/Documents into `OneDrive` or
            // `OneDrive - <org>`.
            if let Ok(rd) = fs::read_dir(&prof) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.starts_with("onedrive") && e.file_type().is_ok_and(|t| t.is_dir()) {
                        bases.push(e.path());
                    }
                }
            }
            for b in bases {
                for sub in ["Desktop", "Downloads", "Documents"] {
                    let d = b.join(sub);
                    if d.is_dir() {
                        dirs.push(d);
                    }
                }
            }
        }
    }
    for pf in ["Program Files", "Program Files (x86)"] {
        for app in ["HWiNFO64", "HWiNFO32", "HWiNFO"] {
            let d = root.join(pf).join(app);
            if d.is_dir() {
                dirs.push(d);
            }
        }
    }
    let mut seen = HashSet::new();
    dirs.retain(|d| seen.insert(d.display().to_string().to_lowercase()));
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole collector on a fake profile tree (offline target).
    #[test]
    fn collector_finds_newest_logs() {
        let base = crate::ctx::tests::test_ctx("hwinfo");
        let root = base.staging.with_file_name(format!(
            "{}-root",
            base.staging.file_name().unwrap().to_string_lossy()
        ));
        let desk = root.join(r"Users\bob\Desktop");
        fs::create_dir_all(&desk).unwrap();
        fs::write(desk.join("HWiNFO64.CSV"), sample_log()).unwrap();
        fs::write(
            desk.join("budget.csv"),
            b"Date,Time,Amount\n1.1.2026,10:00,5\n",
        )
        .unwrap();
        let ctx = Ctx::new(crate::ctx::Settings {
            target: crate::target::Target::Offline { root: root.clone() },
            staging: base.staging.with_extension("s2"),
            ..(*base).clone()
        })
        .unwrap()
        .scoped("HWiNFO logs");
        let r = HwinfoLogs.run(&ctx).unwrap();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let s: HwinfoSummary = serde_json::from_slice(
            &fs::read(ctx.staging.join(r"system\hwinfo_summary.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(s.files.len(), 1, "{s:?}");
        assert_eq!(s.files[0].whea_errors, Some(2.0));
        assert_eq!(
            s.files[0].copied_to.as_deref(),
            Some("logs/hwinfo/HWiNFO64.CSV")
        );
        assert!(ctx.staging.join(r"logs\hwinfo\HWiNFO64.CSV").is_file());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&ctx.staging);
        let _ = fs::remove_dir_all(&base.staging);
    }
}
