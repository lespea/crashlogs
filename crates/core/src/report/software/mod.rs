//! Report section "Drivers and software": kernel drivers (with an embedded list of known
//! problem/vulnerable drivers), software of note (overclocking/RGB/anti-cheat/AV/optimizers),
//! GPU driver state, problem devices, driver install history (setupapi), OS servicing health
//! (CBS/DISM/Panther/updates), boot log / Startup Repair / WinRE, and whether crash dumps can
//! be written at all.
//!
//! Each part lives in its own module and appends to one [`Out`]; a part that panics is
//! reported in the chapter and does not take the others down.

use std::fmt::Write as _;

use anyhow::Result;
use serde_json::{Map, Value};

use super::{Archive, Finding, Section, SectionReport, TimelineEvent};

mod boot;
mod crashcfg;
mod devices;
mod drivers;
mod gpu;
mod inputs;
pub mod knowledge;
mod nfo;
mod notable;
mod servicing;
mod setupapi;
mod util;

use inputs::Inputs;

pub struct Software;

/// What the parts produce.
#[derive(Default)]
pub(crate) struct Out {
    pub findings: Vec<Finding>,
    pub md: String,
    pub timeline: Vec<TimelineEvent>,
    pub data: Map<String, Value>,
}

impl Out {
    pub fn finding(&mut self, f: Finding) {
        self.findings.push(f);
    }
    pub fn h3(&mut self, title: &str) {
        let _ = writeln!(self.md, "\n### {title}\n");
    }
    pub fn line(&mut self, s: impl AsRef<str>) {
        self.md.push_str(s.as_ref());
        self.md.push('\n');
    }
    /// A markdown table; `rows` are already escaped cells.
    pub fn table(&mut self, header: &[&str], rows: &[Vec<String>]) {
        if rows.is_empty() {
            return;
        }
        let _ = writeln!(self.md, "| {} |", header.join(" | "));
        let _ = writeln!(
            self.md,
            "|{}",
            header.iter().map(|_| "---|").collect::<String>()
        );
        for r in rows {
            let _ = writeln!(self.md, "| {} |", r.join(" | "));
        }
        self.md.push('\n');
    }
}

type Part = fn(&Inputs, &mut Out);

impl Section for Software {
    fn id(&self) -> &'static str {
        "software"
    }
    fn title(&self) -> &'static str {
        "Drivers and software"
    }
    fn run(&self, a: &Archive) -> Result<SectionReport> {
        let inp = Inputs::load(a);
        let mut out = Out::default();
        let parts: &[(&str, Part)] = &[
            ("crash dump configuration", crashcfg::run),
            ("kernel drivers", drivers::run),
            ("software of note", notable::run),
            ("GPU", gpu::run),
            ("problem devices", devices::run),
            ("driver install history", setupapi::run),
            ("OS servicing", servicing::run),
            ("boot log, Startup Repair, WinRE", boot::run),
        ];
        for (name, part) in parts {
            let res =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| part(&inp, &mut out)));
            if res.is_err() {
                let _ = writeln!(out.md, "\n_Part \"{name}\" failed (panic); skipped._\n");
            }
        }
        Ok(SectionReport {
            findings: out.findings,
            markdown: out.md,
            timeline: out.timeline,
            data: Value::Object(out.data),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    #[test]
    fn empty_archive_runs() {
        let t = TempArchive::new("software-empty");
        let r = Software.run(&t.archive()).unwrap();
        assert!(!r.markdown.contains("failed (panic)"), "{}", r.markdown);
        assert!(r.markdown.contains("### "));
    }

    #[test]
    fn garbage_inputs_do_not_panic() {
        let t = TempArchive::new("software-garbage");
        let junk = "\u{0}\u{1}garbage ,,,\"\"\" <Category name=\"x\"> >>>  [ <<<  [Exit status:\n";
        for rel in [
            crate::model::SERVICES_JSON,
            crate::model::DRIVERQUERY_CSV,
            crate::model::PNPUTIL_DRIVERS_TXT,
            crate::model::PNPUTIL_PROBLEM_DEVICES_TXT,
            crate::model::MSINFO32_NFO,
            crate::model::DXDIAG_TXT,
            crate::model::SETUPAPI_DEV_LOG,
            crate::model::CBS_LOG,
            crate::model::DISM_LOG,
            crate::model::NTBTLOG_TXT,
            crate::model::VERIFIER_TXT,
            crate::model::REG_CRASH_CONTROL_JSON,
            crate::model::REG_MEMORY_MANAGEMENT_JSON,
            crate::model::REG_GRAPHICS_DRIVERS_JSON,
            crate::model::HOTFIXES_JSON,
            crate::model::INSTALLED_PROGRAMS_JSON,
            crate::model::TASKLIST_TXT,
            crate::model::BCDEDIT_ENUM_ALL_TXT,
            crate::model::REAGENT_XML,
            crate::model::SRT_SESSIONS_JSON,
            "logs/Panther/setuperr.log",
            "registry/Run.json",
            "system/cim/Win32_VideoController.json",
            "system/cim/Win32_PnPEntity.json",
        ] {
            t.put(rel, junk);
        }
        let r = Software.run(&t.archive()).unwrap();
        assert!(!r.markdown.contains("failed (panic)"), "{}", r.markdown);
    }
}
