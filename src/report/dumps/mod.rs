//! Report section "Crash dumps": Kernel minidumps, user-mode crash dumps (CrashDumps, WER), LiveKernelReports and WER reports.
//!
//! STUB: to be implemented. See the contract in src/report/mod.rs.

use anyhow::Result;

use super::{Archive, Section, SectionReport};

pub struct Dumps;

impl Section for Dumps {
    fn id(&self) -> &'static str {
        "dumps"
    }
    fn title(&self) -> &'static str {
        "Crash dumps"
    }
    fn run(&self, _a: &Archive) -> Result<SectionReport> {
        Ok(SectionReport {
            markdown: "_Not implemented yet._".into(),
            ..Default::default()
        })
    }
}
