//! Report section "Hardware and power": SMART, SMBIOS memory, CPU/RAM/overclock signals, WHEA
//! details, sensors, HWiNFO logs, stress tests, powercfg energy/sleepstudy, thermal.
//!
//! Submodules: [`platform`] (identity + CPU/RAM knowledge rules), [`whea`] (WHEA/MCA decode,
//! 0x124, memory diagnostic), [`storage`] (SMART, volumes), [`sensors`] (sampler + HWiNFO
//! logs), [`stress`] (stability tests), [`power`] (Kernel-Power 41, thermal, powercfg).
//! [`synthesize`] combines their facts into the strongest findings and a "what to try" list.

use std::fmt::Write as _;

use anyhow::Result;
use serde_json::{Map, Value, json};

use super::{Archive, Finding, Section, SectionReport, Severity, TimelineEvent};

mod events;
mod platform;
mod power;
mod sensors;
mod storage;
mod stress;
mod util;
mod whea;

pub struct Hardware;

/// What the submodules add to.
#[derive(Default)]
pub(crate) struct Out {
    pub findings: Vec<Finding>,
    pub timeline: Vec<TimelineEvent>,
    pub data: Map<String, Value>,
}

impl Section for Hardware {
    fn id(&self) -> &'static str {
        "hardware"
    }
    fn title(&self) -> &'static str {
        "Hardware and power"
    }
    fn run(&self, a: &Archive) -> Result<SectionReport> {
        let mut out = Out::default();
        let now = platform::reference_time(a);
        let ev = events::load(a);
        let p = platform::gather(a);
        let md_platform = platform::run(a, &p, now, &mut out);
        let (wf, md_whea) = whea::run(&ev.events, ev.present, &p, &mut out);
        let (sf, md_stress) = stress::run(a, &ev.events, &p, &mut out);
        let (nf, md_sensors) = sensors::run(a, &p, now, &mut out);
        let (df, md_storage) = storage::run(a, &ev.events, &mut out);
        let (pf, md_power) = power::run(a, &ev.events, ev.present, &p, &mut out);
        let md_try = synthesize(&p, now, ev.present, &wf, &sf, &nf, &df, &pf, &mut out);
        let mut md = String::from("\n");
        if !ev.present {
            let _ = writeln!(
                md,
                "_events/key_events.jsonl is missing: WHEA / Kernel-Power / thermal decoding skipped._\n"
            );
        } else if ev.bad_lines > 0 || ev.capped {
            let _ = writeln!(
                md,
                "_key_events.jsonl: {} unreadable line(s){}._\n",
                ev.bad_lines,
                if ev.capped { ", event cap reached" } else { "" }
            );
        }
        for part in [
            md_try,
            md_platform,
            md_whea,
            md_stress,
            md_sensors,
            md_storage,
            md_power,
        ] {
            md.push_str(&part);
            if !md.ends_with("\n\n") {
                md.push('\n');
            }
        }
        out.data.insert(
            "facts".into(),
            json!({ "whea": wf, "stress": sf, "sensors": nf, "storage": df, "power": pf }),
        );
        Ok(SectionReport {
            findings: out.findings,
            markdown: md,
            timeline: out.timeline,
            data: Value::Object(out.data),
        })
    }
}

/// Cross-source conclusions and the ordered "what to try" steps.
#[allow(clippy::too_many_arguments)]
fn synthesize(
    p: &platform::Platform,
    now: jiff::Timestamp,
    events_known: bool,
    w: &whea::WheaFacts,
    s: &stress::StressFacts,
    n: &sensors::SensorFacts,
    d: &storage::StorageFacts,
    pw: &power::PowerFacts,
    out: &mut Out,
) -> String {
    let mut md = String::new();
    let mem_evidence: Vec<String> = [
        (s.memory_errors > 0)
            .then(|| format!("{} memory error(s) in the stability test", s.memory_errors)),
        (w.memory_errors > 0).then(|| format!("{} WHEA memory error(s)", w.memory_errors)),
        (w.interconnect_errors > 0).then(|| {
            format!(
                "{} WHEA bus/interconnect (fabric) error(s)",
                w.interconnect_errors
            )
        }),
        (w.memdiag_errors > 0).then(|| "Windows Memory Diagnostic found errors".to_string()),
        (s.crashed > 0).then(|| format!("{} stability test(s) ended in a crash", s.crashed)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let crashes_hint: Vec<String> = [
        (pw.hard_resets > 0).then(|| format!("{} hard reset(s) without bugcheck", pw.hard_resets)),
        (w.fatal > 0).then(|| format!("{} fatal WHEA error(s)", w.fatal)),
        (w.bugcheck_124 > 0).then(|| format!("{} bugcheck 0x124", w.bugcheck_124)),
        (w.core_errors > 0).then(|| format!("{} CPU core/cache WHEA error(s)", w.core_errors)),
    ]
    .into_iter()
    .flatten()
    .collect();
    if p.memory_oc && !mem_evidence.is_empty() {
        let mut f = Finding::new(
            Severity::Bad,
            format!(
                "Overclocked RAM ({}) plus memory-type errors: the RAM overclock is the prime suspect",
                p.ram_line()
            ),
        )
        .score(10);
        for e in mem_evidence.iter().chain(&crashes_hint) {
            f = f.detail(e.clone());
        }
        out.findings.push(f.detail("disable EXPO/XMP now; if crashes stop, keep JEDEC or find a lower stable speed with memtest86/TestMem5"));
    } else if p.memory_oc && !crashes_hint.is_empty() {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "Overclocked RAM ({}) together with hardware-level crashes",
                p.ram_line()
            ),
        )
        .score(8);
        for e in &crashes_hint {
            f = f.detail(e.clone());
        }
        out.findings.push(f.detail(
            "an unstable memory overclock produces exactly these: test at JEDEC speed first",
        ));
    }

    // A memory overclock is only a suspect when something is actually unstable. On a PC with
    // no crashes and no hardware errors the configuration alone is not worth a warning:
    // keep it in the chapter as info.
    let unstable = !mem_evidence.is_empty()
        || !crashes_hint.is_empty()
        || pw.kp41 > 0
        || pw.unexpected_6008 > 0
        || w.total > 0
        || s.cpu_errors > 0;
    let quiet = events_known && !unstable;
    if quiet {
        for f in out
            .findings
            .iter_mut()
            .filter(|f| f.title.starts_with("RAM overclocked by "))
        {
            f.severity = Severity::Info;
            f.score = 0;
            f.details.insert(
                0,
                "no crashes, unexpected shutdowns, WHEA errors or stress-test errors in this archive: nothing to act on unless crashes start".into(),
            );
        }
    }

    // Ordered steps.
    let mut steps: Vec<String> = Vec::new();
    if p.memory_oc {
        steps.push(format!(
            "**Disable {} for a week** (BIOS: memory profile Disabled/Auto → {} MT/s JEDEC). Easiest, free, reversible: if the crashes stop, the memory overclock was the cause.",
            match p.cpu_vendor {
                platform::Vendor::Intel => "XMP",
                _ => "EXPO",
            },
            p.mem_rated_mts.map_or("JEDEC".into(), |r| r.to_string())
        ));
    }
    if p.is_raptor_affected() {
        steps.push("**Intel 13th/14th gen:** update the BIOS to the newest version (microcode 0x12F), load 'Intel Default Settings' / Intel baseline profile. If crashes continue afterwards, RMA the CPU (extended warranty).".into());
    } else if p
        .bios_date
        .is_some_and(|d| now.as_second() - d.as_second() > 180 * 86_400)
    {
        steps.push("**Update the BIOS** to the newest stable version from the board vendor (AGESA/microcode and memory training fixes). Re-check RAM settings afterwards.".into());
    }
    if p.is_am5() {
        steps.push("**AM5 memory settings when keeping EXPO:** 6000 MT/s, UCLK=MEMCLK (1:1), FCLK 2000, VSOC 1.20-1.25 V (never above 1.30 V); for 2x48 GB / 4 DIMMs try 5600 or lower. Memory Context Restore off while testing.".into());
    }
    if matches!(
        p.cpu_class,
        platform::CpuClass::Am5 { x3d: true, .. } | platform::CpuClass::Am4 { x3d: true, .. }
    ) || w.core_errors > 0
        || s.cpu_errors > 0
    {
        steps.push("**CPU cores:** reset PBO / Curve Optimizer / undervolts to defaults; to keep a CO, test every core with CoreCycler (y-cruncher or Prime95 SSE, several hours) and back off failing cores.".into());
    }
    steps.push("**Test RAM properly:** memtest86 (USB boot, 4 full passes), or TestMem5 with the anta777 'extreme' profile (3 cycles), plus y-cruncher VT3 / OCCT memory. One error = unstable. Test at the speed the PC normally runs.".into());
    steps.push("**Test CPU/system:** OCCT CPU + Power test, `crashlogs stress --minutes 30`; watch WHEA errors in HWiNFO during the test.".into());
    if n.hwinfo_logs == 0 {
        steps.push("**Log sensors until the next crash:** HWiNFO64 → Sensors-only → Logging start (CSV on the Desktop), then run crashlogs again after the crash: the last rows show temperatures/voltages/clocks right before it.".into());
    }
    if pw.hard_resets >= 3 || n.v12_min.is_some_and(|v| v < 11.6) {
        steps.push("**Power supply:** many hard resets / 12 V sag: check PSU cables (separate PCIe cables for the GPU, 12VHPWR fully seated), test with another known-good PSU of sufficient wattage.".into());
    }
    if d.failing > 0 {
        steps.push("**Storage:** back up now; replace the disk(s) with SMART warnings.".into());
    }
    let _ = writeln!(md, "### What to try (hardware)\n");
    if quiet {
        let _ = writeln!(
            md,
            "_No crashes or hardware errors in this archive: these steps only matter if the PC becomes unstable._\n"
        );
    }
    for (i, st) in steps.iter().enumerate() {
        let _ = writeln!(md, "{}. {st}", i + 1);
    }
    md.push('\n');
    md
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    /// EXPO on a PC whose logs show no crashes or hardware errors: context, not a warning.
    #[test]
    fn expo_without_instability_is_info() {
        let t = TempArchive::new("hw-expo-quiet");
        t.put(
            crate::model::SMBIOS_MEMORY_JSON,
            r#"{"memory_devices":[
                 {"handle":1,"locator":"DIMM 1","populated":true,"size_mb":49152,"memory_type":"DDR5","speed_mts":5200,"configured_speed_mts":6200,"part_number":"EX-6400","rank":2},
                 {"handle":2,"locator":"DIMM 2","populated":true,"size_mb":49152,"memory_type":"DDR5","speed_mts":5200,"configured_speed_mts":6200,"part_number":"EX-6400","rank":2}]}"#,
        );
        t.put(
            &crate::model::cim_path("Win32_Processor"),
            r#"[{"Name":"AMD Ryzen 9 9950X3D 16-Core Processor","SocketDesignation":"AM5"}]"#,
        );
        t.put(
            crate::model::KEY_EVENTS_JSONL,
            "{\"time\":\"2026-12-01T10:00:00Z\",\"channel\":\"System\",\"provider\":\"Microsoft-Windows-Kernel-General\",\"event_id\":12,\"level\":\"Information\",\"record_id\":1,\"computer\":\"PC\",\"data\":{}}\n",
        );
        let rep = Hardware.run(&t.archive()).unwrap();
        let f = rep
            .findings
            .iter()
            .find(|f| f.title.starts_with("RAM overclocked by EXPO"))
            .expect("EXPO finding kept as context");
        assert_eq!(f.severity, Severity::Info, "{f:?}");
        assert_eq!(f.score, 0);
        assert!(rep.markdown.contains("No crashes or hardware errors"));
    }

    /// The whole section on a synthetic archive: EXPO RAM + WHEA + a failed stress test.
    #[test]
    fn section_end_to_end() {
        let t = TempArchive::new("hw-section");
        t.put(
            crate::model::SMBIOS_MEMORY_JSON,
            r#"{"smbios_version":"3.6","bios":{"vendor":"Vendor","version":"1001","release_date":"01/15/2024"},
                "baseboard":{"manufacturer":"Board Maker","product":"X870 EXAMPLE","version":"1"},
                "memory_devices":[
                 {"handle":1,"locator":"DIMM 1","bank_locator":"P0 CHANNEL A","populated":true,"size_mb":49152,"form_factor":"DIMM","memory_type":"DDR5","memory_type_code":34,"speed_mts":5200,"configured_speed_mts":6200,"manufacturer":"Example","part_number":"EX-6400","rank":2,"configured_voltage_mv":1100},
                 {"handle":2,"locator":"DIMM 1","bank_locator":"P0 CHANNEL B","populated":true,"size_mb":49152,"form_factor":"DIMM","memory_type":"DDR5","memory_type_code":34,"speed_mts":5200,"configured_speed_mts":6200,"manufacturer":"Example","part_number":"EX-6400","rank":2,"configured_voltage_mv":1100},
                 {"handle":3,"locator":"DIMM 0","bank_locator":"P0 CHANNEL A","populated":false}]}"#,
        );
        t.put(
            &crate::model::cim_path("Win32_Processor"),
            r#"[{"Name":"AMD Ryzen 9 9950X3D 16-Core Processor   ","NumberOfCores":16,"NumberOfLogicalProcessors":32,"SocketDesignation":"AM5"}]"#,
        );
        let mut ev = String::new();
        for i in 0..3 {
            ev.push_str(&format!(
                "{{\"time\":\"2026-12-01T10:0{i}:00Z\",\"channel\":\"System\",\"provider\":\"Microsoft-Windows-WHEA-Logger\",\"event_id\":19,\"level\":\"Warning\",\"record_id\":{i},\"computer\":\"PC\",\"message\":\"A corrected hardware error has occurred.\\r\\n\\r\\nReported by component: Processor Core\\r\\nError Source: Corrected Machine Check\\r\\nError Type: Bus/Interconnect Error\\r\\nProcessor APIC ID: 0\",\"data\":{{\"ErrorSource\":\"1\",\"ApicId\":\"0\",\"MCABank\":\"5\"}}}}\n"
            ));
        }
        ev.push_str("{\"time\":\"2026-12-02T10:00:00Z\",\"channel\":\"System\",\"provider\":\"Microsoft-Windows-Kernel-Power\",\"event_id\":41,\"level\":\"Critical\",\"record_id\":9,\"computer\":\"PC\",\"data\":{\"BugcheckCode\":\"0\",\"PowerButtonTimestamp\":\"0\"}}\n");
        t.put(crate::model::KEY_EVENTS_JSONL, ev);
        t.put("stress/index.json", "[]");
        let manifest_less = t.archive();
        let rep = Hardware.run(&manifest_less).unwrap();
        let titles: Vec<&str> = rep.findings.iter().map(|f| f.title.as_str()).collect();
        let top = rep
            .findings
            .iter()
            .max_by_key(|f| (f.severity, f.score))
            .unwrap();
        assert!(top.title.contains("prime suspect"), "{titles:#?}");
        assert!(
            top.title
                .contains("2x48 GB DDR5 dual-rank, rated 5200, running 6200"),
            "{}",
            top.title
        );
        assert!(
            titles.iter().any(|t| t.contains("bus/interconnect")),
            "{titles:#?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("RAM overclocked by EXPO")),
            "{titles:#?}"
        );
        assert!(
            titles.iter().any(|t| t.starts_with("BIOS 1001")),
            "{titles:#?}"
        );
        assert!(rep.markdown.contains("### What to try (hardware)"));
        assert!(rep.markdown.contains("Disable EXPO for a week"));
        assert!(rep.markdown.contains("### Memory modules"));
        assert!(rep.markdown.contains("No HWiNFO log"));
        assert!(rep.timeline.iter().any(|e| e.kind == "WHEA"));
        assert!(rep.data.get("platform").is_some());
        // The whole report renders.
        let _ = serde_json::to_string(&rep).unwrap();
    }

    #[test]
    fn empty_archive_does_not_fail() {
        let t = TempArchive::new("hw-empty");
        let rep = Hardware.run(&t.archive()).unwrap();
        assert!(rep.markdown.contains("key_events.jsonl is missing"));
        assert!(!rep.findings.iter().any(|f| f.severity == Severity::Bad));
    }

    #[test]
    fn garbage_inputs_do_not_panic() {
        let t = TempArchive::new("hw-garbage");
        for f in [
            crate::model::SMBIOS_MEMORY_JSON,
            crate::model::SMART_JSON,
            crate::model::SENSORS_SUMMARY_JSON,
            crate::model::HWINFO_SUMMARY_JSON,
            "system/cim/Win32_Processor.json",
            "system/cim/Win32_Volume.json",
            "registry/BIOS.json",
        ] {
            t.put(f, "{\"x\": [1, 2, {\"y\": null}], \"memory_devices\": 5");
        }
        t.put(
            crate::model::KEY_EVENTS_JSONL,
            "{\"provider\":\"WHEA\"\n\u{0}\u{1}whea\n",
        );
        t.put(crate::model::SENSORS_CSV, "a,b\n1\n,,,,,,\n");
        t.put(
            "logs/hwinfo/x.csv",
            "Date,Time,\"CPU [°C]\"\n1.1.2026,10:00,abc\n99.99.9999,25:61,1e400\n\"unterminated",
        );
        t.put("stress/crashlogs-x-stress.txt", "PHASE\nERROR\nERROR x: CPU\nFINISHED RESULT:\nPHASE memory END FAIL , error(s), failed CPUs: (x\n");
        t.put(
            "system/powercfg_energy.html",
            "<td class=err>A:B<td class=\"warn",
        );
        t.put("system/powercfg_batteryreport.html", "DESIGN CAPACITY<td>");
        t.put("system/powercfg_a.txt", "\u{feff}");
        let _ = Hardware.run(&t.archive()).unwrap();
    }
}
