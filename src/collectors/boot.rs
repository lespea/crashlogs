//! Boot evidence → `logs/srt/`, `logs/ntbtlog.txt`, `logs/Panther/`, `boot/` (see the
//! `model` consts `SRT_DIR`, `NTBTLOG_TXT`, `PANTHER_DIR`, `BCDEDIT_ENUM_ALL_TXT`,
//! `REAGENTC_INFO_TXT`, `BOOTSTAT_JSON`, `CHKDSK_SCAN_TXT`). Works live and offline: files
//! come from `ctx.target`, tools (`bcdedit`, `reagentc`, `chkdsk`) from `ctx.tool(..)`.
//! `chkdsk <drive> /scan` only with `ctx.flags.deep`.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(Boot)]
}

struct Boot;

impl Collector for Boot {
    fn name(&self) -> &'static str {
        "Boot and Startup Repair"
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(180)
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        // TODO(boot agent): Srt logs, bcdedit /enum all, reagentc /info, ntbtlog, Panther, bootstat.
        ctx.log("stub: not implemented yet");
        let mut r = CollectorReport::default();
        r.note("not implemented yet (scaffold stub)");
        Ok(r)
    }
}
