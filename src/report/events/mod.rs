//! Report section "Event logs and timeline": Every raw .evtx in events/raw/ plus key_events.jsonl: crashes, boots, updates, driver/service errors, and what happened before each crash.
//!
//! STUB: to be implemented. See the contract in src/report/mod.rs.

use anyhow::Result;

use super::{Archive, Section, SectionReport};

pub struct Events;

impl Section for Events {
    fn id(&self) -> &'static str {
        "events"
    }
    fn title(&self) -> &'static str {
        "Event logs and timeline"
    }
    fn run(&self, _a: &Archive) -> Result<SectionReport> {
        Ok(SectionReport {
            markdown: "_Not implemented yet._".into(),
            ..Default::default()
        })
    }
}
