//! Report section "Drivers and software": Drivers, services, installed programs, GPU/dxdiag, msinfo32, setupapi/CBS/DISM logs, Startup Repair, known-problem software.
//!
//! STUB: to be implemented. See the contract in src/report/mod.rs.

use anyhow::Result;

use super::{Archive, Section, SectionReport};

pub struct Software;

impl Section for Software {
    fn id(&self) -> &'static str {
        "software"
    }
    fn title(&self) -> &'static str {
        "Drivers and software"
    }
    fn run(&self, _a: &Archive) -> Result<SectionReport> {
        Ok(SectionReport {
            markdown: "_Not implemented yet._".into(),
            ..Default::default()
        })
    }
}
