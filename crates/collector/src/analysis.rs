//! Runs the analysis ([`crashlogs_core::analysis`]) at the end of a collection: SUMMARY.txt
//! (human-readable, first file in the archive) + summary.json, from the staged files plus
//! `ctx.detection` and the manifest-so-far. Runs isolated like a collector (scope "analysis").
//!
//! Only an I/O error writing SUMMARY.txt makes [`run`] return `Err`.

use jiff::Timestamp;

pub use crashlogs_core::analysis::*;

use crate::ctx::Ctx;
use crate::model::{Manifest, SUMMARY_JSON, SUMMARY_TXT};

pub fn run(ctx: &Ctx, manifest: &Manifest) -> anyhow::Result<()> {
    let staging = ctx.staging.clone();
    let read = move |rel: &str| std::fs::read(staging.join(rel.replace('/', "\\"))).ok();
    let out = summarize(
        env_from_ctx(ctx, manifest),
        &read,
        disk_free(&ctx.target.root()),
    );
    if let Some(msg) = &out.panic {
        ctx.log(format!("analysis panicked: {msg}"));
    }
    ctx.write_text(SUMMARY_TXT, &out.text)?;
    let json = out
        .json
        .unwrap_or_else(|| b"{\"error\":\"analysis failed\"}".to_vec());
    match ctx.path(SUMMARY_JSON) {
        Ok(p) => {
            if let Err(e) = std::fs::write(&p, json) {
                ctx.log(format!("writing summary.json failed: {e}"));
            }
        }
        Err(e) => ctx.log(format!("summary.json path failed: {e:#}")),
    }
    Ok(())
}

/// The run facts the analysis needs.
pub fn env_from_ctx(ctx: &Ctx, m: &Manifest) -> Env {
    Env {
        tool_version: m.version.clone(),
        host: if m.host.is_empty() {
            ctx.hostname.clone()
        } else {
            m.host.clone()
        },
        offline: ctx.target.is_offline(),
        mode: ctx.target.describe(),
        mode_reason: ctx.detection.reason.clone(),
        detection_error: ctx.detection.error.clone(),
        other_candidates: ctx
            .detection
            .other_candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        elevated: ctx.elevated,
        winpe: ctx.winpe,
        days: ctx.days,
        now: Timestamp::now(),
        cutoff: ctx.since.cutoff,
        collectors: m
            .collectors
            .iter()
            .map(|c| CollectorInfo {
                name: c.name.clone(),
                status: collector_status_name(c.status).into(),
                error: c.error.clone(),
                warnings: c.warnings.clone(),
            })
            .collect(),
    }
}

/// Free / total bytes of the volume holding `root` (best effort).
fn disk_free(root: &std::path::Path) -> Option<(u64, u64)> {
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::core::HSTRING;
    let mut avail = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let path = HSTRING::from(root.to_string_lossy().as_ref());
    // SAFETY: out-pointers reference live locals.
    unsafe { GetDiskFreeSpaceExW(&path, Some(&mut avail), Some(&mut total), Some(&mut free)) }
        .ok()?;
    (total > 0).then_some((free, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CollectorEntry, Options, Status, Totals};
    use crate::target::{Detection, Target};

    /// [`run`] writes SUMMARY.txt + summary.json into the staging dir and records them. The
    /// analysis itself is tested in crashlogs-core.
    #[test]
    fn run_writes_summary_files() {
        let ctx = crate::ctx::tests::test_ctx("analysis");
        let manifest = Manifest {
            tool: "crashlogs".into(),
            version: "0.1.0".into(),
            args: vec![],
            host: "E2EHOST".into(),
            elevated: false,
            started: "2026-12-13T12:00:00Z".into(),
            finished: String::new(),
            duration_ms: 0,
            detection: Detection {
                target: Target::Live,
                reason: "test".into(),
                other_candidates: vec![],
                winpe: false,
                error: None,
            },
            options: Options::default(),
            output_dir: String::new(),
            output_dir_reason: String::new(),
            collectors: vec![CollectorEntry {
                name: "Event logs".into(),
                status: Status::Timeout,
                duration_ms: 1,
                notes: vec![],
                warnings: vec![],
                error: Some("timed out after 300s".into()),
                files: vec![],
            }],
            analysis: None,
            totals: Totals::default(),
        };
        run(&ctx.scoped("analysis"), &manifest).unwrap();
        let text = std::fs::read_to_string(ctx.staging.join(SUMMARY_TXT)).unwrap();
        assert!(text.contains("Host:       E2EHOST"));
        assert!(text.contains("[timeout] Event logs: timed out after 300s"));
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(ctx.staging.join(SUMMARY_JSON)).unwrap())
                .unwrap();
        assert!(json["sections"].is_array());
        assert!(
            ctx.files_of("analysis")
                .iter()
                .any(|f| f.path == SUMMARY_TXT)
        );
        let _ = std::fs::remove_dir_all(&ctx.staging);
    }
}
