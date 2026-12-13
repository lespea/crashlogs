//! Files → `dumps/`, `wer/`, `logs/` (setupapi, CBS, dism). See the `model` consts
//! `MINIDUMP_DIR`, `LIVE_KERNEL_REPORTS_DIR`, `MEMORY_DMP` (only with
//! `ctx.flags.include_full_dump`), `DUMP_INVENTORY_JSON`, `WER_*`, `SETUPAPI_*`, `CBS_LOG`,
//! `DISM_LOG`. All paths are rooted at `ctx.target.windows_dir()` / the target's ProgramData
//! and Users dirs so the same code works offline. Use `ctx.copy_capped` / `ctx.copy_tree_capped`.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(Files)]
}

struct Files;

impl Collector for Files {
    fn name(&self) -> &'static str {
        "Dumps, WER and logs"
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(600)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        // TODO(files agent): dumps, WER, LiveKernelReports, setupapi/CBS/dism logs.
        ctx.log("stub: not implemented yet");
        let mut r = CollectorReport::default();
        r.note("not implemented yet (scaffold stub)");
        Ok(r)
    }
}
