//! Checks → `SUMMARY.txt` (human-readable, first file in the archive) + `summary.json`.
//!
//! Runs after all collectors, isolated like one (scope "analysis"). Reads only staged files
//! (paths in `crate::model`) plus `ctx.detection` and the manifest-so-far. Must always write
//! SUMMARY.txt, starting with the detected mode/reason and `ctx.detection.error` if any.
//! Keep the checks as pure functions over file contents so they can be unit-tested.

use serde_json::json;

use crate::ctx::Ctx;
use crate::model::{Manifest, SUMMARY_JSON, SUMMARY_TXT};

pub fn run(ctx: &Ctx, manifest: &Manifest) -> anyhow::Result<()> {
    // TODO(analysis agent): real checks (boot failures first, crash history, hardware,
    // dump readiness, storage, memory, drivers, system), OK/WARN/BAD/UNKNOWN + evidence.
    let mut s = String::new();
    s.push_str(&format!(
        "crashlogs {} summary (placeholder: checks not implemented yet)\n\n",
        manifest.version
    ));
    s.push_str(&format!("Host:   {}\n", manifest.host));
    s.push_str(&format!("Mode:   {}\n", ctx.target.describe()));
    s.push_str(&format!("Reason: {}\n", ctx.detection.reason));
    if let Some(err) = &ctx.detection.error {
        s.push_str(&format!("\n!!! ERROR: {err}\n"));
    }
    s.push_str("\nCollectors:\n");
    for c in &manifest.collectors {
        s.push_str(&format!(
            "  {:<8} {} ({:.1}s){}\n",
            format!("{:?}", c.status).to_uppercase(),
            c.name,
            c.duration_ms as f64 / 1000.0,
            c.error
                .as_deref()
                .map(|e| format!(": {e}"))
                .unwrap_or_default()
        ));
    }
    ctx.write_text(SUMMARY_TXT, &s)?;
    ctx.write_json(
        SUMMARY_JSON,
        &json!({
            "placeholder": true,
            "mode": if ctx.target.is_offline() { "offline" } else { "live" },
            "detection_error": ctx.detection.error,
            "checks": [],
        }),
    )?;
    Ok(())
}
