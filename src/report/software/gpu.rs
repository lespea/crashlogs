//! GPU: model and driver (CIM Win32_VideoController + dxdiag), driver age/beta, leftover
//! driver packages of other GPU vendors (DDU advice), TDR and HAGS settings, dxdiag notes and
//! GPU-related Windows Error Reporting buckets (LiveKernelEvent 141/117).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::Out;
use super::inputs::{Inputs, text};
use super::nfo;
use super::util::{Civil, age_text, cell, days_between, parse_date, parse_datetime, parse_u64};
use crate::model::{DXDIAG_TXT, REG_GRAPHICS_DRIVERS_JSON};
use crate::report::{Finding, Severity};

/// One display adapter as dxdiag shows it.
#[derive(Debug, Default, Clone)]
pub struct DxDisplay {
    pub fields: Vec<(String, String)>,
}

impl DxDisplay {
    pub fn get(&self, k: &str) -> &str {
        self.fields
            .iter()
            .find(|(f, _)| f.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    }
}

#[derive(Debug, Default)]
pub struct DxDiag {
    pub displays: Vec<DxDisplay>,
    /// DxDiag Notes lines that are not "No problems found."
    pub problems: Vec<String>,
    /// `+++ WERn +++` blocks that have data.
    pub wer: Vec<String>,
}

fn is_dashes(l: &str) -> bool {
    let t = l.trim();
    t.len() >= 3 && t.bytes().all(|b| b == b'-')
}

pub fn parse_dxdiag(t: &str) -> DxDiag {
    let lines: Vec<&str> = t.lines().take(200_000).collect();
    let mut dx = DxDiag::default();
    let mut section = String::new();
    let mut cur: Option<DxDisplay> = None;
    let mut wer_cur: Option<String> = None;
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        if is_dashes(l) && i + 2 < lines.len() && is_dashes(lines[i + 2]) {
            section = lines[i + 1].trim().to_string();
            i += 3;
            continue;
        }
        i += 1;
        match section.as_str() {
            "Display Devices" => {
                let Some((k, v)) = l.split_once(':') else {
                    continue;
                };
                let k = k.trim();
                if k.eq_ignore_ascii_case("Card name") {
                    if let Some(d) = cur.take() {
                        dx.displays.push(d);
                    }
                    cur = Some(DxDisplay::default());
                }
                if let Some(d) = cur.as_mut()
                    && d.fields.len() < 200
                {
                    d.fields.push((k.to_string(), v.trim().to_string()));
                }
            }
            "DxDiag Notes" => {
                if let Some((_, v)) = l.split_once(':') {
                    let v = v.trim();
                    if !v.is_empty()
                        && !v.to_ascii_lowercase().starts_with("no problems found")
                        && dx.problems.len() < 50
                    {
                        dx.problems.push(l.trim().to_string());
                    }
                }
            }
            "Diagnostics" => {
                let lt = l.trim();
                if lt.starts_with("+++ WER") {
                    if let Some(w) = wer_cur.take()
                        && !w.trim().is_empty()
                        && w.trim() != "No Data"
                    {
                        dx.wer.push(w.trim().to_string());
                    }
                    wer_cur = Some(String::new());
                } else if let Some(w) = wer_cur.as_mut()
                    && w.len() < 4096
                {
                    w.push_str(lt);
                    w.push('\n');
                }
            }
            _ => {}
        }
    }
    if let Some(d) = cur.take() {
        dx.displays.push(d);
    }
    if let Some(w) = wer_cur.take()
        && !w.trim().is_empty()
        && w.trim() != "No Data"
    {
        dx.wer.push(w.trim().to_string());
    }
    dx
}

/// NVIDIA's marketing version from the Windows driver version (`32.0.15.6094` → `560.94`).
pub fn nvidia_version(v: &str) -> Option<String> {
    let p: Vec<&str> = v.split('.').collect();
    if p.len() != 4 {
        return None;
    }
    let digits = format!("{}{:0>4}", p[2].chars().last()?, p[3]);
    if digits.len() != 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{}.{}", &digits[..3], &digits[3..]))
}

fn vendor_of(s: &str) -> Option<&'static str> {
    let l = s.to_ascii_lowercase();
    if l.contains("nvidia") {
        Some("NVIDIA")
    } else if l.contains("advanced micro devices") || l.contains("amd") || l.contains("ati ") {
        Some("AMD")
    } else if l.contains("intel") {
        Some("Intel")
    } else {
        None
    }
}

/// `(event name, P1, bucket, fault image)` of a WER text block.
pub fn wer_summary(details: &str) -> (String, String, String, String) {
    let mut ev = String::new();
    let mut p1 = String::new();
    let mut bucket = String::new();
    for l in details.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Event Name:") {
            ev = v.trim().to_string();
        } else if let Some(v) = l.strip_prefix("P1:") {
            if p1.is_empty() {
                p1 = v.trim().to_string();
            }
        } else if let Some(v) = l.strip_prefix("Fault bucket") {
            bucket = v
                .trim()
                .split(", type")
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
        }
    }
    let image = bucket
        .find("IMAGE_")
        .map(|i| {
            bucket[i + 6..]
                .split(['_', ' '])
                .next()
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    (ev, p1, bucket, image)
}

/// LiveKernelEvent codes that come from the graphics stack.
fn gpu_live_kernel_code(p1: &str) -> bool {
    matches!(
        p1.trim().to_ascii_lowercase().trim_start_matches("0x"),
        "141" | "117" | "193" | "1a8" | "1b0" | "113" | "116"
    )
}

pub fn run(inp: &Inputs, out: &mut Out) {
    let a = inp.a;
    out.h3("GPU");
    let mut data = Map::new();
    let dx = text(a, DXDIAG_TXT).map(|t| parse_dxdiag(&t));
    let cim = inp.cim("Win32_VideoController");

    struct Gpu {
        name: String,
        vendor: Option<&'static str>,
        version: String,
        date: Option<Civil>,
        error_code: u64,
        status: String,
        dx: Option<DxDisplay>,
    }
    let mut gpus: Vec<Gpu> = Vec::new();
    for r in &cim {
        let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let name = s("Name");
        if name.is_empty() {
            continue;
        }
        gpus.push(Gpu {
            vendor: vendor_of(&s("AdapterCompatibility")).or_else(|| vendor_of(&name)),
            version: s("DriverVersion"),
            date: parse_date(&s("DriverDate")),
            error_code: r
                .get("ConfigManagerErrorCode")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            status: s("Status"),
            dx: None,
            name,
        });
    }
    if let Some(dx) = &dx {
        for d in &dx.displays {
            let card = d.get("Card name");
            if let Some(g) = gpus.iter_mut().find(|g| g.name.eq_ignore_ascii_case(card)) {
                if g.dx.is_none() {
                    g.dx = Some(d.clone());
                }
            } else if !gpus.iter().any(|g| g.name.eq_ignore_ascii_case(card)) && !card.is_empty() {
                gpus.push(Gpu {
                    name: card.to_string(),
                    vendor: vendor_of(d.get("Manufacturer")).or_else(|| vendor_of(card)),
                    version: d.get("Driver Version").to_string(),
                    date: parse_datetime(d.get("Driver Date/Size")),
                    error_code: 0,
                    status: String::new(),
                    dx: Some(d.clone()),
                });
            }
        }
    }
    if gpus.is_empty() {
        out.line("_No display adapter information (CIM Win32_VideoController and dxdiag.txt missing)._\n");
    }

    let mut rows = Vec::new();
    let mut gpu_data = Vec::new();
    for g in &gpus {
        let days = g
            .date
            .and_then(|c| c.to_ts(0))
            .map(|t| days_between(t, inp.now));
        let mut ver = g.version.clone();
        if g.vendor == Some("NVIDIA")
            && let Some(n) = nvidia_version(&g.version)
        {
            ver = format!("{ver} (NVIDIA {n})");
        }
        let dxf = |k: &str| {
            g.dx.as_ref()
                .map(|d| d.get(k).to_string())
                .unwrap_or_default()
        };
        let attrs = dxf("Driver Attributes");
        let whql = dxf("WHQL Logo'd");
        let hags = dxf("Hardware Scheduling");
        rows.push(vec![
            cell(&g.name, 50),
            cell(&ver, 40),
            g.date
                .map(|c| {
                    format!(
                        "{}{}",
                        c.ymd(),
                        days.map(|d| format!(" ({} old)", age_text(d)))
                            .unwrap_or_default()
                    )
                })
                .unwrap_or_default(),
            cell(&dxf("Driver Model"), 12),
            cell(&attrs, 20),
            cell(&whql, 6),
            cell(&hags, 50),
            if g.error_code != 0 {
                format!("Code {}", g.error_code)
            } else {
                cell(&g.status, 10)
            },
        ]);
        gpu_data.push(
            json!({"name": g.name, "vendor": g.vendor, "driver_version": g.version,
            "driver_date": g.date.map(|c| c.ymd()), "age_days": days, "error_code": g.error_code,
            "driver_attributes": attrs, "whql": whql, "hardware_scheduling": hags}),
        );

        let lname = g.name.to_ascii_lowercase();
        if lname.contains("basic display") || lname.contains("basic render") {
            out.finding(
                Finding::new(
                    Severity::Warn,
                    format!("Display adapter runs on '{}': no working GPU driver", g.name),
                )
                .detail("the GPU driver is missing or failed to start; reinstall it (DDU first if it keeps failing)")
                .score(3),
            );
            continue;
        }
        if g.error_code != 0 {
            out.finding(
                Finding::new(
                    Severity::Warn,
                    format!(
                        "GPU {} has device problem Code {}: {}",
                        g.name,
                        g.error_code,
                        super::devices::cm_problem_text(g.error_code)
                    ),
                )
                .detail("Code 43 on a GPU = the driver stopped it after a failure (driver crash, power, or hardware)")
                .score(4),
            );
        }
        if let Some(d) = days {
            let date = g.date.map(|c| c.ymd()).unwrap_or_default();
            if d > 2 * 365 {
                out.finding(
                    Finding::new(
                        Severity::Warn,
                        format!(
                            "GPU driver for {} is {} old ({date}, {})",
                            g.name,
                            age_text(d),
                            ver
                        ),
                    )
                    .detail(
                        "install the current driver (clean install / DDU if switching versions)",
                    )
                    .score(2),
                );
            } else if d > 365 {
                out.finding(
                    Finding::new(
                        Severity::Note,
                        format!(
                            "GPU driver for {} is {} old ({date}, {})",
                            g.name,
                            age_text(d),
                            ver
                        ),
                    )
                    .score(1),
                );
            }
        }
        let attrs_l = attrs.to_ascii_lowercase();
        if (!attrs.is_empty() && !attrs_l.contains("final retail"))
            || whql.eq_ignore_ascii_case("No")
        {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!("GPU driver for {} is not a WHQL release build", g.name),
                )
                .detail(format!("dxdiag: Driver Attributes '{attrs}', WHQL Logo'd '{whql}'"))
                .detail("beta/preview/hotfix drivers are more likely to crash: try the current WHQL driver")
                .score(1),
            );
        }
    }
    out.table(
        &[
            "adapter",
            "driver version",
            "driver date",
            "model",
            "attributes",
            "WHQL",
            "hardware scheduling",
            "status",
        ],
        &rows,
    );
    data.insert("adapters".into(), Value::Array(gpu_data));

    // Display driver packages of several vendors.
    let mut pkgs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for p in inp
        .packages
        .iter()
        .filter(|p| p.class.eq_ignore_ascii_case("Display"))
    {
        let v = vendor_of(&p.provider).unwrap_or("other");
        pkgs.entry(v).or_default().push(format!(
            "{} ({}, {} {})",
            p.published,
            p.original,
            p.date.map(|c| c.ymd()).unwrap_or_default(),
            p.version
        ));
    }
    if !pkgs.is_empty() {
        out.line("Display driver packages in the driver store:\n");
        for (v, list) in &pkgs {
            out.line(format!("- {v}: {}", list.join("; ")));
        }
        out.line("");
    }
    let present: Vec<&str> = gpus.iter().filter_map(|g| g.vendor).collect();
    let stale: Vec<&str> = ["NVIDIA", "AMD"]
        .into_iter()
        .filter(|v| pkgs.contains_key(v) && !present.contains(v))
        .collect();
    if !stale.is_empty() && !present.is_empty() {
        out.finding(
            Finding::new(
                Severity::Warn,
                format!(
                    "Leftover {} display driver package(s) while the GPU is {}: remnants of a GPU swap",
                    stale.join("/"),
                    present.join("/")
                ),
            )
            .detail("clean up with DDU (Display Driver Uninstaller) in safe mode, then install the current driver")
            .score(2),
        );
    }
    for (v, list) in &pkgs {
        if list.len() >= 3 && present.contains(v) {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!("{} {v} display driver packages in the driver store", list.len()),
                )
                .detail("several driver generations installed over each other: a DDU clean install rules out driver leftovers"),
            );
        }
    }

    // TDR / HAGS registry.
    if let Some(gd) = a.json::<Map<String, Value>>(REG_GRAPHICS_DRIVERS_JSON) {
        let n = |k: &str| match gd.get(k) {
            Some(Value::Number(x)) => x.as_u64(),
            Some(Value::String(s)) => parse_u64(s),
            _ => None,
        };
        let mut bits = Vec::new();
        for k in [
            "TdrLevel",
            "TdrDelay",
            "TdrDdiDelay",
            "TdrLimitCount",
            "TdrLimitTime",
            "TdrDebugMode",
            "HwSchMode",
        ] {
            if let Some(v) = n(k) {
                bits.push(format!("{k} = {v}"));
            }
        }
        out.line(format!(
            "GraphicsDrivers registry: {}.\n",
            if bits.is_empty() {
                "no TDR/HAGS overrides (defaults: TDR on, 2 s)".to_string()
            } else {
                bits.join(", ")
            }
        ));
        if n("TdrLevel") == Some(0) {
            out.finding(
                Finding::new(
                    Severity::Warn,
                    "GPU timeout detection (TDR) is disabled (TdrLevel = 0): a GPU hang freezes the PC instead of recovering",
                )
                .detail("delete TdrLevel under HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers")
                .score(1),
            );
        }
        if let Some(d) = n("TdrDelay")
            && d > 2
        {
            out.finding(
                Finding::new(
                    Severity::Note,
                    format!("TdrDelay raised to {d} s: GPU hang detection was tweaked (often to hide driver timeouts)"),
                )
                .score(1),
            );
        }
        match n("HwSchMode") {
            Some(2) => out.line("Hardware-accelerated GPU scheduling (HAGS): on.\n"),
            Some(1) => out.line("Hardware-accelerated GPU scheduling (HAGS): off.\n"),
            _ => {}
        }
        data.insert(
            "graphics_drivers_registry".into(),
            Value::Object(gd.clone()),
        );
    }

    // dxdiag notes.
    if let Some(dx) = &dx
        && !dx.problems.is_empty()
    {
        let mut f = Finding::new(
            Severity::Note,
            format!("dxdiag reports {} problem(s)", dx.problems.len()),
        )
        .score(1);
        for p in dx.problems.iter().take(8) {
            f = f.detail(p.clone());
        }
        out.finding(f);
    }

    // WER buckets from msinfo32 and dxdiag.
    let mut wer: Vec<(String, String)> = Vec::new(); // (time, details)
    if let Some(n) = &inp.nfo {
        for r in n.rows("Windows Error Reporting").iter().take(5000) {
            wer.push((
                nfo::get(r, "Time").to_string(),
                nfo::get(r, "Details").to_string(),
            ));
        }
    }
    if let Some(dx) = &dx {
        for w in &dx.wer {
            wer.push((String::new(), w.clone()));
        }
    }
    let mut kernel_rows = Vec::new();
    let mut gpu_events = 0;
    let mut images: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for (time, det) in &wer {
        let (ev, p1, bucket, image) = wer_summary(det);
        if !(ev.eq_ignore_ascii_case("LiveKernelEvent") || ev.eq_ignore_ascii_case("BlueScreen")) {
            continue;
        }
        if !seen.insert((time.clone(), bucket.clone(), p1.clone())) {
            continue;
        }
        if ev.eq_ignore_ascii_case("LiveKernelEvent") && gpu_live_kernel_code(&p1) {
            gpu_events += 1;
            if !image.is_empty() {
                *images.entry(image.clone()).or_default() += 1;
            }
        }
        if kernel_rows.len() < 40 {
            kernel_rows.push(vec![
                cell(time, 20),
                cell(&ev, 20),
                cell(&p1, 12),
                cell(&bucket, 100),
            ]);
        }
    }
    if !kernel_rows.is_empty() {
        out.line(
            "Kernel error reports in Windows Error Reporting (msinfo32/dxdiag; local times):\n",
        );
        out.table(&["time", "event", "P1", "bucket"], &kernel_rows);
    }
    if gpu_events > 0 {
        let mut f = Finding::new(
            Severity::Note,
            format!("{gpu_events} GPU hang/reset report(s) (LiveKernelEvent 141/117 etc.) in Windows Error Reporting"),
        )
        .detail("the display driver stopped responding and was reset: GPU driver, GPU overclock/undervolt, power or VRAM")
        .score(2);
        for (img, n) in &images {
            f = f.detail(format!("{img}: {n}x"));
        }
        out.finding(f);
    }
    data.insert("gpu_wer_events".into(), json!(gpu_events));
    out.data.insert("gpu".into(), Value::Object(data));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Section;
    use crate::report::test_util::TempArchive;

    const DXDIAG: &str = "------------------\nSystem Information\n------------------\n      Time of this report: 1/2/2026, 10:00:00\n\n------------\nDxDiag Notes\n------------\n      Display Tab 1: No problems found.\n      Display Tab 2: The display driver crashed recently.\n\n---------------\nDisplay Devices\n---------------\n           Card name: NVIDIA GeForce RTX 3080\n        Manufacturer: NVIDIA\n      Driver Version: 32.0.15.6094\n   Driver Attributes: Final Retail\n    Driver Date/Size: 11/18/2023 6:00:00 PM, 1234 bytes\n         WHQL Logo'd: Yes\n Hardware Scheduling: DriverSupportState:Stable Enabled:True\n\n-------------\nSound Devices\n-------------\n         Driver Name: x.sys\n\n---------------\nDiagnostics\n---------------\n\nWindows Error Reporting:\n+++ WER0 +++:\nFault bucket LKD_0x141_Tdr:6_IMAGE_nvlddmkm.sys_Ada, type 0\nEvent Name: LiveKernelEvent\nResponse: Not available\nP1: 141\n+++ WER1 +++:\nNo Data\n";

    #[test]
    fn dxdiag_parse() {
        let d = parse_dxdiag(DXDIAG);
        assert_eq!(d.displays.len(), 1);
        assert_eq!(d.displays[0].get("Driver Version"), "32.0.15.6094");
        assert_eq!(d.problems.len(), 1);
        assert_eq!(d.wer.len(), 1);
        let (ev, p1, _, img) = wer_summary(&d.wer[0]);
        assert_eq!(
            (ev.as_str(), p1.as_str(), img.as_str()),
            ("LiveKernelEvent", "141", "nvlddmkm.sys")
        );
        assert_eq!(nvidia_version("32.0.15.6094").as_deref(), Some("560.94"));
        assert_eq!(nvidia_version("1.2"), None);
    }

    #[test]
    fn gpu_findings() {
        let t = TempArchive::new("software-gpu");
        t.put(DXDIAG_TXT, DXDIAG)
            .put(
                crate::model::MANIFEST_JSON,
                "{}",
            )
            .put(REG_GRAPHICS_DRIVERS_JSON, r#"{"TdrDelay":10,"HwSchMode":2}"#)
            .put(
                crate::model::PNPUTIL_DRIVERS_TXT,
                "Published Name: oem1.inf\nOriginal Name: nv_dispig.inf\nProvider Name: NVIDIA\nClass Name: Display\nDriver Version: 11/18/2023 32.0.15.6094\nSigner Name: Microsoft Windows Hardware Compatibility Publisher\n\nPublished Name: oem2.inf\nOriginal Name: u0123.inf\nProvider Name: Advanced Micro Devices, Inc.\nClass Name: Display\nDriver Version: 01/01/2022 31.0.1.1\nSigner Name: Microsoft Windows Hardware Compatibility Publisher\n",
            );
        let r = crate::report::software::Software.run(&t.archive()).unwrap();
        let titles: Vec<&str> = r.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles
                .iter()
                .any(|t| t.contains("GPU driver for NVIDIA GeForce RTX 3080 is")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("Leftover AMD display driver")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("TdrDelay raised to 10")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("GPU hang/reset")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.starts_with("dxdiag reports 1 problem")),
            "{titles:?}"
        );
        assert!(r.markdown.contains("NVIDIA 560.94"));
        assert!(r.markdown.contains("HAGS): on"));
    }
}
