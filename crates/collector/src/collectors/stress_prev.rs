//! "Previous stress tests": the `crashlogs-*-stress.txt` files earlier runs left in the
//! output locations (see `crate::stress`). A file without `FINISHED` means the PC crashed
//! during that test, which is exactly what the next run (live or from WinRE) should report.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::ctx::{CopyLimits, Ctx, MB};
use crate::model::{STRESS_DIR, STRESS_INDEX_JSON};
use crate::runner::{Collector, CollectorReport};
use crate::stress::is_stress_file_name;
use crate::target;

/// Newest files kept.
const KEEP: usize = 5;

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(PreviousStress)]
}

struct PreviousStress;

impl Collector for PreviousStress {
    fn name(&self) -> &'static str {
        "Previous stress tests"
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(30)
    }
    fn expected(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let dirs = ctx.output_dirs();
        let mut found: Vec<(SystemTime, PathBuf)> = Vec::new();
        for d in &dirs {
            let dir = d.clone();
            // A dying disk must not stall the run.
            match target::with_timeout(target::PROBE_TIMEOUT, move || list(&dir)) {
                Some(v) => {
                    for f in v {
                        if !found.iter().any(|(_, p)| p == &f.1) {
                            found.push(f);
                        }
                    }
                }
                None => r.warn(format!("{}: listing timed out", d.display())),
            }
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        let mut names: Vec<String> = Vec::new();
        for (_, p) in found.iter().take(KEEP) {
            let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            if names.contains(&name) {
                continue;
            }
            match ctx.copy_capped(p, &format!("{STRESS_DIR}/{name}"), CopyLimits::head(MB)) {
                Ok(_) => names.push(name),
                Err(e) => r.warn(format!("{}: {e:#}", p.display())),
            }
        }
        ctx.write_json(STRESS_INDEX_JSON, &names)?;
        ctx.log(format!(
            "searched {} dir(s), found {} stress file(s), copied {}",
            dirs.len(),
            found.len(),
            names.len()
        ));
        r.note(format!("{} previous stability test file(s)", names.len()));
        Ok(r)
    }
}

/// `crashlogs-*-stress.txt` files directly in `dir`, with their modification times.
fn list(dir: &Path) -> Vec<(SystemTime, PathBuf)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| is_stress_file_name(&e.file_name().to_string_lossy()))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            m.is_file()
                .then(|| (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), e.path()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_only_stress_files_newest_first() {
        let d = std::env::temp_dir().join(format!("crashlogs-stressprev-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("crashlogs-PC-20261201-000000-stress.txt"),
            "STARTED x\n",
        )
        .unwrap();
        fs::write(d.join("crashlogs-PC-20261201-000000.tar.zst"), "z").unwrap();
        fs::write(d.join("other-stress.txt"), "x").unwrap();
        let v = list(&d);
        assert_eq!(v.len(), 1);
        assert!(v[0].1.ends_with("crashlogs-PC-20261201-000000-stress.txt"));
        assert!(list(&d.join("missing")).is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}
