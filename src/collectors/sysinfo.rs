//! System state → `system/`, `system/cim/`, `registry/` (see the `model` consts).
//!
//! Live: commands (`ctx.run_cmd_to_file`), CIM via `ctx.powershell_json` for each of
//! `model::CIM_CLASSES`, `reg export` dumps and typed registry JSON (`windows-registry`).
//! Offline: no PowerShell/CIM (`[skip] offline` via `Applicability::live_only`); registry
//! JSON from copies of the target's SYSTEM/SOFTWARE hives loaded with `RegLoadAppKeyW`
//! (wrap the HKEY with `windows_registry::Key::from_raw`), plus `dism /image:<root> /get-packages`.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(SysInfo)]
}

struct SysInfo;

impl Collector for SysInfo {
    fn name(&self) -> &'static str {
        "System info"
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        // TODO(sysinfo agent): commands, CIM, registry (live + offline hives).
        ctx.log("stub: not implemented yet");
        let mut r = CollectorReport::default();
        r.note("not implemented yet (scaffold stub)");
        Ok(r)
    }
}
