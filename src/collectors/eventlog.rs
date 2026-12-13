//! Event logs → `events/` (see `model::EVENTS_RAW_DIR`, `KEY_EVENTS_JSONL`, `KEY_EVENTS_TXT`).
//!
//! Live: `EvtExportLog` per channel limited with `ctx.since.xpath()` (Security only with
//! `ctx.flags.include_security`; missing channels → note, not failure) and key events via
//! `EvtQuery`/`EvtRender`/`EvtFormatMessage` filtered by `model::KEY_EVENT_FILTERS`.
//! Offline: copy `<target system32>\winevt\Logs\*.evtx` and parse key events with the
//! `evtx` crate (no message text), filtering on `ctx.since.cutoff`.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(EventLogs)]
}

struct EventLogs;

impl Collector for EventLogs {
    fn name(&self) -> &'static str {
        "Event logs"
    }

    fn budget(&self) -> Duration {
        Duration::from_secs(600)
    }

    fn slow(&self) -> bool {
        true
    }

    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        // TODO(eventlog agent): raw export + key_events.jsonl/.txt, live and offline.
        ctx.log("stub: not implemented yet");
        let mut r = CollectorReport::default();
        r.note("not implemented yet (scaffold stub)");
        Ok(r)
    }
}
