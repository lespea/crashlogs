//! Report section "Hardware and power": SMART, SMBIOS memory, CPU/RAM/overclock signals, WHEA details, sensors, HWiNFO logs, stress tests, powercfg energy/sleepstudy, thermal.
//!
//! STUB: to be implemented. See the contract in src/report/mod.rs.

use anyhow::Result;

use super::{Archive, Section, SectionReport};

pub struct Hardware;

impl Section for Hardware {
    fn id(&self) -> &'static str {
        "hardware"
    }
    fn title(&self) -> &'static str {
        "Hardware and power"
    }
    fn run(&self, _a: &Archive) -> Result<SectionReport> {
        Ok(SectionReport {
            markdown: "_Not implemented yet._".into(),
            ..Default::default()
        })
    }
}
