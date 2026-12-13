//! Problem devices: CIM Win32_PnPEntity (only devices with ConfigManagerErrorCode != 0),
//! `pnputil /enum-devices /problem` and msinfo32 "Problem Devices", with decoded codes.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::nfo;
use super::util::cell;
use crate::model::PNPUTIL_PROBLEM_DEVICES_TXT;
use crate::report::{Finding, Severity};

/// Device Manager problem code (CM_PROB_*) → meaning.
pub fn cm_problem_text(code: u64) -> &'static str {
    match code {
        1 => "not configured correctly",
        3 => "driver may be corrupted, or low on memory",
        10 => "device cannot start (driver/firmware failed to start it)",
        12 => "not enough free resources",
        14 => "needs a restart",
        16 => "Windows cannot identify all resources",
        18 => "drivers need to be reinstalled",
        19 => "configuration in the registry is incomplete or damaged",
        21 => "device is being removed",
        22 => "device is disabled",
        24 => "device not present, not working properly, or drivers missing",
        28 => "drivers are not installed",
        29 => "disabled by the firmware (BIOS)",
        31 => "not working properly: Windows cannot load the drivers",
        32 => "driver service is disabled",
        33 => "cannot determine required resources",
        34 => "resources need manual configuration",
        35 => "firmware lacks resource information",
        36 => "IRQ translation failed",
        37 => "driver returned a failure (DriverEntry failed)",
        38 => "previous driver instance still in memory",
        39 => "driver may be corrupted or missing",
        40 => "service key information missing or wrong",
        41 => "driver loaded but cannot find the hardware",
        42 => "duplicate device",
        43 => "Windows stopped the device because it reported problems",
        44 => "an application or service shut the device down",
        45 => "device is not connected",
        46 => "Windows is shutting down",
        47 => "prepared for safe removal",
        48 => "driver blocked from starting (known incompatibility)",
        49 => "registry SYSTEM hive too large",
        50 => "cannot apply all properties",
        51 => "waiting on another device",
        52 => "driver signature cannot be verified",
        53 => "reserved by the kernel debugger",
        54 => "device failed and is being reset",
        56 => "network configuration still in progress",
        _ => "unknown problem code",
    }
}

/// How much a problem code matters for crashes: (severity, score).
fn weight(code: u64, class: &str) -> (Severity, u32) {
    let display = class.eq_ignore_ascii_case("Display");
    match code {
        22 | 45 | 47 | 46 | 21 | 14 => (Severity::Info, 0),
        43 | 10 | 31 | 39 | 37 | 48 | 52 | 54 | 3 if display => (Severity::Warn, 4),
        43 | 10 | 31 | 39 | 37 | 48 | 52 | 54 | 3 => (Severity::Warn, 2),
        28 | 1 | 18 | 24 | 19 | 32 | 40 | 41 | 12 => (Severity::Note, 1),
        _ => (Severity::Note, 1),
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProblemDevice {
    pub id: String,
    pub name: String,
    pub class: String,
    pub code: Option<u64>,
    pub status: String,
    pub service: String,
    pub source: &'static str,
}

/// `pnputil /enum-devices /problem` blocks.
pub fn parse_pnputil_problems(t: &str) -> Vec<ProblemDevice> {
    let mut out = Vec::new();
    let mut cur: Option<ProblemDevice> = None;
    for line in t.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "Instance ID" => {
                if let Some(d) = cur.take() {
                    out.push(d);
                }
                cur = Some(ProblemDevice {
                    id: v.to_string(),
                    source: "pnputil",
                    ..Default::default()
                });
            }
            _ => {
                let Some(d) = cur.as_mut() else { continue };
                match k {
                    "Device Description" => d.name = v.to_string(),
                    "Class Name" => d.class = v.to_string(),
                    "Status" => d.status = v.to_string(),
                    "Problem Code" | "Problem" => {
                        // "28 (0x1C) [CM_PROB_FAILED_INSTALL]" or "0x1C (28)"
                        let first = v.split_whitespace().next().unwrap_or("");
                        d.code = super::util::parse_u64(first);
                    }
                    _ => {}
                }
            }
        }
        if out.len() >= 1000 {
            break;
        }
    }
    if let Some(d) = cur.take() {
        out.push(d);
    }
    out
}

/// `(Code NN)` in msinfo32's error text, or 22 for "disabled".
fn code_from_text(s: &str) -> Option<u64> {
    if let Some(i) = s.find("(Code ") {
        let rest = &s[i + 6..];
        let n: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        return n.parse().ok();
    }
    s.to_ascii_lowercase().contains("disabled").then_some(22)
}

pub fn run(inp: &Inputs, out: &mut Out) {
    out.h3("Problem devices");
    let mut by_id: BTreeMap<String, ProblemDevice> = BTreeMap::new();
    for r in inp.cim("Win32_PnPEntity").iter().take(2000) {
        let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let code = r.get("ConfigManagerErrorCode").and_then(Value::as_u64);
        if code == Some(0) {
            continue;
        }
        let id = s("PNPDeviceID");
        let id = if id.is_empty() { s("DeviceID") } else { id };
        by_id.insert(
            id.to_ascii_uppercase(),
            ProblemDevice {
                id,
                name: s("Name"),
                class: s("PNPClass"),
                code,
                status: s("Status"),
                service: s("Service"),
                source: "CIM",
            },
        );
    }
    if let Some(t) = text(inp.a, PNPUTIL_PROBLEM_DEVICES_TXT) {
        for d in parse_pnputil_problems(&t) {
            let e = by_id.entry(d.id.to_ascii_uppercase()).or_insert(d.clone());
            if e.code.is_none() {
                e.code = d.code;
            }
            if e.code.is_none() && d.status.eq_ignore_ascii_case("Disabled") {
                e.code = Some(22);
            }
        }
    }
    if let Some(n) = &inp.nfo {
        for r in n.rows("Problem Devices").iter().take(1000) {
            let id = nfo::get(r, "PNP_Device_ID").to_string();
            if id.is_empty() {
                continue;
            }
            let err = nfo::get(r, "Error_Code");
            let e = by_id
                .entry(id.to_ascii_uppercase())
                .or_insert_with(|| ProblemDevice {
                    id: id.clone(),
                    name: nfo::get(r, "Device").to_string(),
                    source: "msinfo32",
                    ..Default::default()
                });
            if e.code.is_none() {
                e.code = code_from_text(err);
            }
            if e.status.is_empty() {
                e.status = err.to_string();
            }
        }
    }
    if by_id.is_empty() {
        let have = inp.a.exists("system/cim/Win32_PnPEntity.json")
            || inp.a.exists(PNPUTIL_PROBLEM_DEVICES_TXT)
            || inp.nfo.is_some();
        out.line(if have {
            "No devices with problems.\n"
        } else {
            "_No problem-device data (CIM, pnputil and msinfo32 missing)._\n"
        });
        return;
    }
    let mut rows = Vec::new();
    let mut data = Vec::new();
    for d in by_id.values() {
        let code = d.code.unwrap_or(0);
        let meaning = if d.code.is_some() {
            cm_problem_text(code)
        } else {
            "problem code unknown"
        };
        rows.push(vec![
            cell(&d.name, 60),
            cell(&d.class, 20),
            d.code.map(|c| c.to_string()).unwrap_or_default(),
            meaning.to_string(),
            cell(&d.service, 20),
            format!("`{}`", cell(&d.id, 90)),
        ]);
        data.push(
            json!({"name": d.name, "class": d.class, "code": d.code, "meaning": meaning,
                         "service": d.service, "id": d.id, "source": d.source}),
        );
        let (sev, score) = weight(code, &d.class);
        let f = Finding::new(
            sev,
            format!(
                "Device problem: {} (Code {}: {meaning})",
                if d.name.is_empty() { &d.id } else { &d.name },
                d.code.map(|c| c.to_string()).unwrap_or("?".into())
            ),
        )
        .detail(format!("{} {}", d.class, d.id))
        .score(score);
        out.finding(f);
    }
    out.table(
        &[
            "device",
            "class",
            "code",
            "meaning",
            "service",
            "instance id",
        ],
        &rows,
    );
    out.data
        .insert("problem_devices".into(), Value::Array(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    #[test]
    fn merge_sources_and_decode() {
        let t = TempArchive::new("software-devices");
        t.put(
            "system/cim/Win32_PnPEntity.json",
            r#"[{"Name":"Example GPU","PNPClass":"Display","ConfigManagerErrorCode":43,"PNPDeviceID":"PCI\\VEN_10DE&DEV_0001\\1","Status":"Error","Service":"nvlddmkm"},
                {"Name":"Spare NIC","PNPClass":"Net","ConfigManagerErrorCode":22,"PNPDeviceID":"PCI\\VEN_8086&DEV_0002\\2","Status":"Error","Service":"e1d"}]"#,
        )
        .put(
            PNPUTIL_PROBLEM_DEVICES_TXT,
            "Microsoft PnP Utility\n\nInstance ID:                USB\\VID_1234&PID_5678\\3\nDevice Description:         Example Widget\nClass Name:                 USB\nStatus:                     Problem\nProblem Code:               28 (0x1C) [CM_PROB_FAILED_INSTALL]\n\nInstance ID:                PCI\\VEN_8086&DEV_0002\\2\nDevice Description:         Spare NIC\nStatus:                     Disabled\n",
        );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let gpu = r
            .findings
            .iter()
            .find(|f| f.title.contains("Example GPU"))
            .unwrap();
        assert_eq!((gpu.severity, gpu.score), (Severity::Warn, 4));
        assert!(gpu.title.contains("Code 43"));
        let nic = r
            .findings
            .iter()
            .find(|f| f.title.contains("Spare NIC"))
            .unwrap();
        assert_eq!(nic.severity, Severity::Info);
        assert!(
            r.findings
                .iter()
                .any(|f| f.title.contains("Example Widget (Code 28"))
        );
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.title.contains("Spare NIC"))
                .count(),
            1
        );
    }

    #[test]
    fn msinfo_codes() {
        assert_eq!(
            code_from_text("This device cannot start. (Code 10)"),
            Some(10)
        );
        assert_eq!(code_from_text("This device is disabled."), Some(22));
        assert_eq!(code_from_text(""), None);
    }
}
