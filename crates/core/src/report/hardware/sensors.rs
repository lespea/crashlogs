//! Sensors: the collector's own sampler (`system/sensors.csv` + `sensors_summary.json`) and
//! HWiNFO sensor logs (`logs/hwinfo/*.csv`, parsed fully here): temperatures, voltages
//! (Vcore, VSOC, DRAM, 12 V rail), clocks, loads, throttling flags, WHEA counter increments,
//! and the last rows before a log ended abruptly (the moments before a crash).

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read};

use jiff::Timestamp;
use serde::Serialize;
use serde_json::json;

use super::Out;
use super::platform::{CpuClass, Platform};
use super::util::{cut, fmt_ts, num, parse_time, split_csv, table};
use crate::formats::hwinfo::{HwinfoSummary, decode_cp1252, is_hwinfo_header};
use crate::formats::sensors::SamplerSummary;
use crate::model::{HWINFO_DIR, HWINFO_SUMMARY_JSON, SENSORS_CSV, SENSORS_SUMMARY_JSON};
use crate::report::{Archive, Finding, Severity, TimelineEvent};

/// Bytes of one HWiNFO log parsed (the collector copies at most the last 64 MB).
const MAX_LOG_BYTES: u64 = 80 << 20;
/// Columns kept per kind.
const MAX_PER_KIND: usize = 12;
/// Rows kept for the "last moments" table.
const LAST_ROWS: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Kind {
    CpuTemp,
    GpuTemp,
    GpuHotspot,
    VrmTemp,
    DriveTemp,
    Vcore,
    Vsoc,
    Vdram,
    Vmisc,
    V12,
    V5,
    V33,
    CoreClock,
    MemClock,
    FabricClock,
    CpuLoad,
    GpuLoad,
    CpuPower,
    GpuPower,
    Throttle,
    Whea,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::CpuTemp => "CPU temperature",
            Kind::GpuTemp => "GPU temperature",
            Kind::GpuHotspot => "GPU hot spot / memory junction",
            Kind::VrmTemp => "VRM temperature",
            Kind::DriveTemp => "drive temperature",
            Kind::Vcore => "CPU core voltage / VID",
            Kind::Vsoc => "SoC voltage (VSOC)",
            Kind::Vdram => "DRAM voltage (VDD/VDDQ)",
            Kind::Vmisc => "other CPU/IMC voltages",
            Kind::V12 => "+12 V rail",
            Kind::V5 => "+5 V rail",
            Kind::V33 => "+3.3 V rail",
            Kind::CoreClock => "core clock",
            Kind::MemClock => "memory clock",
            Kind::FabricClock => "fabric/ring/uncore clock",
            Kind::CpuLoad => "CPU load",
            Kind::GpuLoad => "GPU load",
            Kind::CpuPower => "CPU power",
            Kind::GpuPower => "GPU power",
            Kind::Throttle => "throttling / limit flag",
            Kind::Whea => "WHEA error counter",
        }
    }
    /// Shown in the "last rows" table.
    fn key(self) -> bool {
        matches!(
            self,
            Kind::CpuTemp
                | Kind::GpuTemp
                | Kind::GpuHotspot
                | Kind::Vcore
                | Kind::Vsoc
                | Kind::V12
                | Kind::CpuLoad
                | Kind::GpuLoad
                | Kind::CpuPower
                | Kind::GpuPower
                | Kind::CoreClock
        )
    }
}

/// Unit inside the last `[...]` of a header.
fn unit(h: &str) -> &str {
    let Some(open) = h.rfind('[') else { return "" };
    let Some(close) = h[open..].find(']') else {
        return "";
    };
    h[open + 1..open + close].trim()
}

pub fn classify(header: &str) -> Option<Kind> {
    let h = header.to_lowercase();
    let u = unit(header).to_lowercase();
    let has = |k: &[&str]| k.iter().any(|x| h.contains(x));
    if has(&["whea"]) || (h.starts_with("total errors") && u == "#") {
        return Some(Kind::Whea);
    }
    if u == "yes/no" || has(&["throttling", "prochot", "limit exceeded", "thermal limit"]) {
        return Some(Kind::Throttle);
    }
    let is_temp = matches!(u.as_str(), "°c" | "ºc" | "â°c" | "c" | "°f" | "ºf" | "â°f");
    if is_temp {
        if h.starts_with("gpu") && has(&["hot spot", "hotspot", "memory junction"]) {
            return Some(Kind::GpuHotspot);
        }
        if h.starts_with("gpu") {
            return Some(Kind::GpuTemp);
        }
        if has(&["vrm", "mos", "vr vcc", "vr soc", "vr mem"]) {
            return Some(Kind::VrmTemp);
        }
        if has(&["drive temperature", "nvme", "ssd", "drive"]) {
            return Some(Kind::DriveTemp);
        }
        if h.starts_with("cpu")
            || has(&[
                "tctl",
                "tdie",
                "core max",
                "cpu package",
                "ccd",
                "core temperatures",
                "p-core",
                "e-core",
            ])
        {
            return Some(Kind::CpuTemp);
        }
        return None;
    }
    if u == "v" {
        if has(&["+12v", "12v", "+12 v", "12 v"]) {
            return Some(Kind::V12);
        }
        if has(&["5vsb", "vsb", "vbat", "battery"]) {
            return None;
        }
        if has(&["+5v", "5v", "+5 v"]) {
            return Some(Kind::V5);
        }
        if has(&["3.3v", "3.3 v", "+3.3", "3vcc", "3v3"]) {
            return Some(Kind::V33);
        }
        if has(&[
            "vsoc",
            "soc voltage",
            "vddcr_soc",
            "cpu soc",
            "soc (svi",
            "vdd_soc",
        ]) {
            return Some(Kind::Vsoc);
        }
        if has(&[
            "vcore",
            "cpu core voltage",
            "vddcr_cpu",
            "core vid",
            "vid",
            "core voltage",
        ]) {
            return Some(Kind::Vcore);
        }
        if has(&[
            "vddq",
            "vdd voltage",
            "dram",
            "memory voltage",
            "vdd (",
            "vdd2",
            "vdd ",
        ]) {
            return Some(Kind::Vdram);
        }
        if has(&[
            "vddio",
            "vddg",
            "vddp",
            "vccsa",
            "vccio",
            "vdd_misc",
            "vddcr_misc",
            "mc [",
        ]) {
            return Some(Kind::Vmisc);
        }
        return None;
    }
    if u == "mhz" {
        if has(&["fclk", "fabric", "uclk", "ring", "uncore", "llc"]) {
            return Some(Kind::FabricClock);
        }
        if has(&["memory clock", "dram clock"]) && !h.starts_with("gpu") {
            return Some(Kind::MemClock);
        }
        if (has(&["core"]) && has(&["clock"])) && !h.starts_with("gpu") {
            return Some(Kind::CoreClock);
        }
        return None;
    }
    if u == "%" {
        if has(&["total cpu usage", "total cpu utility"]) {
            return Some(Kind::CpuLoad);
        }
        if h.starts_with("gpu") && has(&["core load", "utilization", "gpu load"]) {
            return Some(Kind::GpuLoad);
        }
        return None;
    }
    if u == "w" {
        if has(&["cpu package power", "cpu ppt", "package power"]) && !h.starts_with("gpu") {
            return Some(Kind::CpuPower);
        }
        if h.starts_with("gpu") && has(&["power"]) || has(&["total board power"]) {
            return Some(Kind::GpuPower);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct ColStat {
    pub column: String,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor: Option<String>,
    pub min: f64,
    pub max: f64,
    pub avg: f64,
    pub last: f64,
    pub samples: u64,
    /// Throttle flags: rows where the flag was set.
    pub set_rows: u64,
    #[serde(skip)]
    idx: usize,
    #[serde(skip)]
    sum: f64,
    #[serde(skip)]
    fahrenheit: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WheaStep {
    pub time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc: Option<Timestamp>,
    pub column: String,
    pub from: f64,
    pub to: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogResult {
    pub file: String,
    pub rows: u64,
    pub first_row: Option<String>,
    pub last_row: Option<String>,
    /// HWiNFO's closing rows (header repeated + sensor names) are present.
    pub footer: bool,
    /// File's last write time (from hwinfo_summary.json), UTC.
    pub modified: Option<Timestamp>,
    /// Estimated UTC offset of the log's local time stamps, seconds.
    pub utc_offset_s: Option<i64>,
    pub first_utc: Option<Timestamp>,
    pub last_utc: Option<Timestamp>,
    /// crashed | normal | running at collection | unknown
    pub ending: String,
    pub stats: Vec<ColStat>,
    pub whea_steps: Vec<WheaStep>,
    /// Header names of the last rows' table and the rows (time, values).
    pub last_columns: Vec<String>,
    pub last_rows: Vec<(String, Vec<Option<f64>>)>,
    pub note: Option<String>,
}

/// Seconds since 1970 of a local `date time` (as if UTC): `13.12.2026` (D.M.Y),
/// `12/13/2026` (M/D/Y unless the first number > 12), `2026-12-13`; time `20:00:01.123`.
pub fn local_secs(date: &str, time: &str) -> Option<i64> {
    let d: Vec<i64> = date
        .split(['.', '/', '-'])
        .map(|p| p.trim().parse::<i64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if d.len() != 3 {
        return None;
    }
    let (y, m, dd) = if d[0] > 31 {
        (d[0], d[1], d[2])
    } else if date.contains('.') {
        (d[2], d[1], d[0])
    } else if date.contains('/') {
        if d[0] > 12 {
            (d[2], d[1], d[0])
        } else {
            (d[2], d[0], d[1])
        }
    } else {
        (d[2], d[1], d[0])
    };
    let mut t = time.split(':');
    let h: i64 = t.next()?.trim().parse().ok()?;
    let mi: i64 = t.next()?.trim().parse().ok()?;
    let s: f64 = t.next().unwrap_or("0").trim().parse().ok()?;
    if !(1970..=2200).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=31).contains(&dd)
        || h > 23
        || mi > 59
    {
        return None;
    }
    let ts = super::util::civil_ts(y, m, dd)?.as_second();
    Some(ts + h * 3600 + mi * 60 + s as i64)
}

fn decode_line(b: &[u8]) -> String {
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    let b = b.strip_suffix(b"\r").unwrap_or(b);
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => decode_cp1252(b),
    }
}

fn delimiter(header: &str) -> char {
    if header.matches(';').count() > header.matches(',').count() {
        ';'
    } else {
        ','
    }
}

fn is_date(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit())
        && s.chars().any(|c| matches!(c, '.' | '/' | '-'))
}

fn value(s: &str) -> Option<f64> {
    let t = s.trim();
    match t.to_ascii_lowercase().as_str() {
        "yes" => Some(1.0),
        "no" => Some(0.0),
        _ => num(t),
    }
}

/// Parse an HWiNFO log: `header` = the header line, `rows` = the lines after it.
pub fn parse_log(file: &str, header: &str, rows: impl Iterator<Item = Vec<u8>>) -> LogResult {
    let mut r = LogResult {
        file: file.to_string(),
        ending: "unknown".into(),
        ..Default::default()
    };
    if !is_hwinfo_header(header) {
        r.note = Some("no HWiNFO header line".into());
        return r;
    }
    let delim = delimiter(header);
    let names = split_csv(header, delim);
    let mut per_kind: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut cols: Vec<ColStat> = Vec::new();
    for (i, n) in names.iter().enumerate().skip(2) {
        let Some(k) = classify(n) else { continue };
        let c = per_kind.entry(k).or_default();
        if *c >= MAX_PER_KIND {
            continue;
        }
        *c += 1;
        let u = unit(n).to_lowercase();
        cols.push(ColStat {
            column: n.clone(),
            kind: k,
            sensor: None,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            avg: 0.0,
            last: f64::NAN,
            samples: 0,
            set_rows: 0,
            idx: i,
            sum: 0.0,
            fahrenheit: u.ends_with('f'),
        });
    }
    // Last-rows table: the first column of each key kind (max 10).
    let mut key_cols: Vec<usize> = Vec::new();
    let mut seen_kind = Vec::new();
    for (ci, c) in cols.iter().enumerate() {
        if c.kind.key() && !seen_kind.contains(&c.kind) && key_cols.len() < 10 {
            seen_kind.push(c.kind);
            key_cols.push(ci);
        }
    }
    r.last_columns = key_cols.iter().map(|&ci| cols[ci].column.clone()).collect();
    let mut last: VecDeque<(String, Vec<Option<f64>>)> = VecDeque::new();
    let mut prev_whea: BTreeMap<usize, f64> = BTreeMap::new();
    let mut footer: Option<String> = None;
    let mut data_after_footer = false;
    for raw in rows {
        if raw.iter().all(|c| c.is_ascii_whitespace()) {
            continue;
        }
        let line = decode_line(&raw);
        let fields = split_csv(&line, delim);
        if !fields.first().is_some_and(|d| is_date(d)) {
            if r.rows > 0 {
                footer = Some(line);
            }
            continue;
        }
        if footer.is_some() {
            // Logging restarted into the same file after a footer.
            data_after_footer = true;
            footer = None;
        }
        let stamp = format!(
            "{} {}",
            fields.first().map(String::as_str).unwrap_or(""),
            fields.get(1).map(String::as_str).unwrap_or("")
        );
        if r.first_row.is_none() {
            r.first_row = Some(stamp.clone());
        }
        r.rows += 1;
        let mut row_vals: Vec<Option<f64>> = vec![None; key_cols.len()];
        for (ci, c) in cols.iter_mut().enumerate() {
            let Some(mut v) = fields.get(c.idx).and_then(|s| value(s)) else {
                continue;
            };
            if c.fahrenheit {
                v = (v - 32.0) * 5.0 / 9.0;
            }
            c.min = c.min.min(v);
            c.max = c.max.max(v);
            c.sum += v;
            c.samples += 1;
            c.last = v;
            if c.kind == Kind::Throttle && v >= 0.5 {
                c.set_rows += 1;
            }
            if c.kind == Kind::Whea {
                if let Some(p) = prev_whea.get(&ci)
                    && v > *p
                    && r.whea_steps.len() < 200
                {
                    r.whea_steps.push(WheaStep {
                        time: stamp.clone(),
                        utc: None,
                        column: c.column.clone(),
                        from: *p,
                        to: v,
                    });
                }
                prev_whea.insert(ci, v);
            }
            if let Some(k) = key_cols.iter().position(|&x| x == ci) {
                row_vals[k] = Some(v);
            }
        }
        last.push_back((stamp.clone(), row_vals));
        if last.len() > LAST_ROWS {
            last.pop_front();
        }
        r.last_row = Some(stamp);
    }
    r.footer = footer.is_some();
    if data_after_footer && footer.is_none() {
        r.note = Some("logging was restarted into the same file".into());
    }
    // Sensor group names from the footer's second row (the last non-data line).
    let groups: Option<Vec<String>> = footer
        .map(|g| split_csv(&g, delim))
        .filter(|g| g.len() + 2 >= names.len() && g.iter().skip(2).any(|x| !x.is_empty()));
    for c in &mut cols {
        c.sensor = groups
            .as_ref()
            .and_then(|g| g.get(c.idx))
            .filter(|s| !s.is_empty())
            .cloned();
    }
    // "Total Errors" of a non-WHEA group (when groups are known) is not WHEA.
    let not_whea = |c: &ColStat| {
        c.kind == Kind::Whea
            && !c.column.to_lowercase().contains("whea")
            && c.sensor.as_ref().is_some_and(|s| {
                let s = s.to_lowercase();
                !(s.contains("whea") || s.contains("hardware errors"))
            })
    };
    let dropped: Vec<String> = cols
        .iter()
        .filter(|c| not_whea(c))
        .map(|c| c.column.clone())
        .collect();
    r.whea_steps.retain(|w| !dropped.contains(&w.column));
    cols.retain(|c| !not_whea(c) && c.samples > 0);
    for c in &mut cols {
        c.avg = round2(c.sum / c.samples.max(1) as f64);
        c.min = round2(c.min);
        c.max = round2(c.max);
        c.last = round2(c.last);
    }
    r.stats = cols;
    r.last_rows = last.into_iter().collect();
    r
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Read and parse `rel` (a copied HWiNFO log), with the separate header file when the copy
/// lost its first line.
fn read_log(a: &Archive, rel: &str) -> Option<LogResult> {
    let file = std::fs::File::open(a.path(rel)).ok()?;
    let mut rd = BufReader::with_capacity(1 << 20, file.take(MAX_LOG_BYTES));
    let mut first = Vec::new();
    rd.read_until(b'\n', &mut first).ok()?;
    let first_line = decode_line(&first);
    let name = rel.rsplit('/').next().unwrap_or(rel).to_string();
    let rows = std::iter::from_fn(move || {
        let mut l = Vec::new();
        match rd.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l),
        }
    });
    if is_hwinfo_header(&first_line) {
        return Some(parse_log(&name, &first_line, rows));
    }
    // Tail copy: the header is in `<stem>.header.csv`; the first line is a partial row.
    let stem = rel.rsplit_once('.').map_or(rel, |(s, _)| s);
    let hdr = a.text(&format!("{stem}.header.csv"))?;
    let hdr = hdr
        .lines()
        .next()?
        .trim_start_matches('\u{feff}')
        .to_string();
    Some(parse_log(&name, &hdr, rows))
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct SensorFacts {
    pub hwinfo_logs: usize,
    pub cpu_temp_max: Option<f64>,
    pub v12_min: Option<f64>,
    pub vsoc_max: Option<f64>,
    pub vcore_max: Option<f64>,
    pub whea_increments: usize,
    pub crashed_logs: usize,
    pub throttle_rows: u64,
}

fn max_of(logs: &[LogResult], k: Kind) -> Option<(f64, String)> {
    logs.iter()
        .flat_map(|l| l.stats.iter())
        .filter(|c| c.kind == k)
        .map(|c| (c.max, c.column.clone()))
        .max_by(|a, b| a.0.total_cmp(&b.0))
}

fn min_of(logs: &[LogResult], k: Kind) -> Option<(f64, String)> {
    logs.iter()
        .flat_map(|l| l.stats.iter())
        .filter(|c| c.kind == k && c.min > 0.5)
        .map(|c| (c.min, c.column.clone()))
        .min_by(|a, b| a.0.total_cmp(&b.0))
}

pub fn run(a: &Archive, p: &Platform, now: Timestamp, out: &mut Out) -> (SensorFacts, String) {
    let mut md = String::new();
    let mut facts = SensorFacts::default();
    sampler(a, out, &mut md);

    let _ = writeln!(md, "### HWiNFO sensor logs\n");
    let summary: Option<HwinfoSummary> = a.json(HWINFO_SUMMARY_JSON);
    let files: Vec<&str> = a
        .files(&format!("{HWINFO_DIR}/"))
        .into_iter()
        .filter(|f| {
            let l = f.to_ascii_lowercase();
            l.ends_with(".csv") && !l.ends_with(".header.csv")
        })
        .take(10)
        .collect();
    if files.is_empty() {
        let skipped = summary.as_ref().map_or(0, |s| s.skipped.len());
        let _ = writeln!(
            md,
            "No HWiNFO log in the archive{}. A log running while the PC crashes shows temperatures, voltages and clocks of the last seconds: HWiNFO64 → Sensors-only → Logging start, save to the Desktop.\n",
            if skipped > 0 {
                format!(" ({skipped} older log(s) found but not taken)")
            } else {
                String::new()
            }
        );
        out.data.insert("sensors".into(), json!({ "hwinfo": [] }));
        return (facts, md);
    }
    let mut logs = Vec::new();
    for f in files {
        let Some(mut l) = read_log(a, f) else {
            continue;
        };
        // Modified time from the collector's summary (copied_to = this file).
        l.modified = summary
            .as_ref()
            .and_then(|s| s.files.iter().find(|x| x.copied_to.as_deref() == Some(f)))
            .and_then(|x| parse_time(&x.modified));
        let last_local = l.last_row.as_deref().and_then(|s| {
            let (d, t) = s.split_once(' ')?;
            local_secs(d, t)
        });
        if let (Some(m), Some(ll)) = (l.modified, last_local) {
            let diff = ll - m.as_second();
            if diff.abs() <= 14 * 3600 + 900 {
                l.utc_offset_s = Some((diff as f64 / 900.0).round() as i64 * 900);
            }
        }
        let to_utc = |s: &str, off: Option<i64>| -> Option<Timestamp> {
            let (d, t) = s.split_once(' ')?;
            Timestamp::from_second(local_secs(d, t)? - off?).ok()
        };
        l.first_utc = l
            .first_row
            .as_deref()
            .and_then(|s| to_utc(s, l.utc_offset_s));
        l.last_utc = l
            .last_row
            .as_deref()
            .and_then(|s| to_utc(s, l.utc_offset_s));
        let off = l.utc_offset_s;
        for w in &mut l.whea_steps {
            w.utc = to_utc(&w.time, off);
        }
        l.ending = if l.footer {
            "normal (HWiNFO stopped logging)".into()
        } else {
            match l.last_utc.or(l.modified) {
                Some(t) if now.as_second() - t.as_second() < 600 => {
                    "still logging when collected".into()
                }
                Some(_) => "ABRUPT (no closing rows: crash, power loss or HWiNFO killed)".into(),
                None => "abrupt or still running (time unknown)".into(),
            }
        };
        logs.push(l);
    }
    facts.hwinfo_logs = logs.len();
    let rows: Vec<Vec<String>> = logs
        .iter()
        .map(|l| {
            vec![
                l.file.clone(),
                l.rows.to_string(),
                format!(
                    "{} .. {}",
                    l.first_row.as_deref().unwrap_or("?"),
                    l.last_row.as_deref().unwrap_or("?")
                ),
                l.utc_offset_s
                    .map_or("?".into(), |o| format!("UTC{:+.2}h", o as f64 / 3600.0)),
                l.ending.clone(),
            ]
        })
        .collect();
    table(
        &mut md,
        &["log", "rows", "local time range", "offset", "ending"],
        &rows,
    );
    for l in &logs {
        if l.stats.is_empty() {
            continue;
        }
        let _ = writeln!(md, "**{}** sensor ranges:\n", l.file);
        let mut st: Vec<&ColStat> = l.stats.iter().collect();
        st.sort_by_key(|c| c.kind);
        let rows: Vec<Vec<String>> = st
            .iter()
            .map(|c| {
                vec![
                    c.kind.label().into(),
                    match &c.sensor {
                        Some(s) => format!("{} ({})", c.column, cut(s, 50)),
                        None => c.column.clone(),
                    },
                    fmt_v(c.min),
                    fmt_v(c.avg),
                    fmt_v(c.max),
                    fmt_v(c.last),
                    if c.kind == Kind::Throttle {
                        format!("set in {} of {} rows", c.set_rows, c.samples)
                    } else {
                        String::new()
                    },
                ]
            })
            .collect();
        table(
            &mut md,
            &["kind", "column", "min", "avg", "max", "last", ""],
            &rows,
        );
        if !l.last_rows.is_empty() && !l.footer {
            let _ = writeln!(md, "Last rows before the log ended ({}):\n", l.ending);
            let mut hdr: Vec<&str> = vec!["time (local)"];
            hdr.extend(l.last_columns.iter().map(String::as_str));
            let rows: Vec<Vec<String>> = l
                .last_rows
                .iter()
                .map(|(t, v)| {
                    let mut r = vec![t.clone()];
                    r.extend(v.iter().map(|x| x.map_or("-".into(), fmt_v)));
                    r
                })
                .collect();
            table(&mut md, &hdr, &rows);
        }
        if !l.whea_steps.is_empty() {
            let _ = writeln!(md, "WHEA counter increments:\n");
            for w in l.whea_steps.iter().take(30) {
                let _ = writeln!(
                    md,
                    "- {} ({}): {} {} → {}",
                    w.time,
                    w.utc.map_or("UTC ?".into(), fmt_ts),
                    w.column,
                    w.from,
                    w.to
                );
            }
            md.push('\n');
        }
    }
    findings(&logs, p, &mut facts, out);
    out.data.insert("sensors_hwinfo".into(), json!(logs));
    (facts, md)
}

fn fmt_v(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{v:.0}")
    } else if v.abs() < 10.0 {
        format!("{v:.3}")
    } else {
        format!("{v:.1}")
    }
}

fn findings(logs: &[LogResult], p: &Platform, facts: &mut SensorFacts, out: &mut Out) {
    let cpu = max_of(logs, Kind::CpuTemp);
    facts.cpu_temp_max = cpu.as_ref().map(|c| c.0);
    if let Some((t, col)) = &cpu {
        // Ryzen 7000/9000 (non-X3D) boost until 95 C by design.
        let by_design = matches!(p.cpu_class, CpuClass::Am5 { x3d: false, .. }) && *t <= 96.0;
        if *t >= 100.0 || (*t >= 95.0 && !by_design) {
            out.findings.push(
                Finding::new(Severity::Warn, format!("CPU reached {t:.0} C ({col}): thermal throttling range"))
                    .score(5)
                    .detail("check the cooler mounting, paste, fan curve/AIO pump; a hot CPU at stock settings is not a crash cause by itself, but an overclock near Tjmax is"),
            );
        } else if *t >= 90.0 {
            out.findings.push(
                Finding::new(Severity::Note, format!("CPU peaked at {t:.0} C ({col})")).score(1),
            );
        }
    }
    for (k, limit, what) in [
        (Kind::GpuHotspot, 105.0, "GPU hot spot / memory junction"),
        (Kind::GpuTemp, 90.0, "GPU"),
        (Kind::VrmTemp, 100.0, "VRM"),
        (Kind::DriveTemp, 75.0, "drive"),
    ] {
        if let Some((t, col)) = max_of(logs, k).filter(|x| x.0 >= limit && x.0 < 200.0) {
            out.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!("{what} temperature reached {t:.0} C ({col})"),
                )
                .score(if k == Kind::DriveTemp { 2 } else { 4 }),
            );
        }
    }
    if let Some((v, col)) = min_of(logs, Kind::V12) {
        facts.v12_min = Some(v);
        if v < 11.4 {
            out.findings.push(
                Finding::new(Severity::Warn, format!("+12 V rail dropped to {v:.2} V ({col}): below the ATX limit (11.4 V)"))
                    .score(6)
                    .detail("PSU or its cabling suspect (motherboard 12 V sensors can read low: confirm with a multimeter or another PSU)"),
            );
        } else if v < 11.6 {
            out.findings.push(
                Finding::new(Severity::Note, format!("+12 V rail sagged to {v:.2} V ({col})"))
                    .score(3)
                    .detail("below 11.6 V under load hints at a weak/aging PSU (board sensors are approximate)"),
            );
        }
    }
    if let Some((v, col)) = max_of(logs, Kind::Vsoc) {
        facts.vsoc_max = Some(v);
        if p.is_am5() && v > 1.30 && v < 3.0 {
            out.findings.push(
                Finding::new(
                    if v > 1.35 {
                        Severity::Bad
                    } else {
                        Severity::Warn
                    },
                    format!("VSOC reached {v:.3} V ({col}): above AMD's 1.30 V limit for AM5"),
                )
                .score(6)
                .detail("set SoC voltage to 1.25-1.30 V manually and update the BIOS"),
            );
        }
    }
    if let Some((v, col)) = max_of(logs, Kind::Vcore) {
        facts.vcore_max = Some(v);
        if p.is_raptor_affected() && v > 1.50 && v < 3.0 {
            out.findings.push(
                Finding::new(Severity::Warn, format!("Core voltage/VID reached {v:.3} V ({col}) on a 13th/14th gen CPU"))
                    .score(7)
                    .detail("requests above ~1.50-1.55 V are what degrades Raptor Lake: microcode 0x129+ caps them; check the BIOS/microcode"),
            );
        }
    }
    let throttles: Vec<&ColStat> = logs
        .iter()
        .flat_map(|l| l.stats.iter())
        .filter(|c| c.kind == Kind::Throttle && c.set_rows > 0)
        .collect();
    facts.throttle_rows = throttles.iter().map(|c| c.set_rows).sum();
    if !throttles.is_empty() {
        let mut f = Finding::new(Severity::Note, "HWiNFO shows throttling / limit flags").score(2);
        for c in throttles.iter().take(6) {
            f = f.detail(format!(
                "{}: set in {} of {} rows",
                c.column, c.set_rows, c.samples
            ));
        }
        out.findings.push(f);
    }
    let steps: Vec<&WheaStep> = logs.iter().flat_map(|l| l.whea_steps.iter()).collect();
    facts.whea_increments = steps.len();
    if !steps.is_empty() {
        let mut f = Finding::new(
            Severity::Warn,
            format!(
                "HWiNFO counted new WHEA errors {} time(s) while logging",
                steps.len()
            ),
        )
        .score(7);
        for s in steps.iter().take(5) {
            f = f.detail(format!("{}: {} {} → {}", s.time, s.column, s.from, s.to));
        }
        out.findings.push(f);
        for s in steps.iter().take(100) {
            if let Some(t) = s.utc {
                out.timeline.push(TimelineEvent::new(
                    t,
                    Severity::Warn,
                    "HWiNFO WHEA",
                    format!("WHEA counter {} → {} ({})", s.from, s.to, s.column),
                ));
            }
        }
    }
    for l in logs {
        if let Some(t) = l.first_utc {
            out.timeline.push(TimelineEvent::new(
                t,
                Severity::Info,
                "HWiNFO",
                format!("HWiNFO log {} starts", l.file),
            ));
        }
        if l.ending.starts_with("ABRUPT") {
            facts.crashed_logs += 1;
            let mut f = Finding::new(
                Severity::Warn,
                format!(
                    "HWiNFO log {} ends abruptly at {} (local): the last seconds before a crash/power loss",
                    l.file,
                    l.last_row.as_deref().unwrap_or("?")
                ),
            )
            .score(4);
            if let Some((t, v)) = l.last_rows.last() {
                let parts: Vec<String> = l
                    .last_columns
                    .iter()
                    .zip(v)
                    .filter_map(|(c, x)| x.map(|x| format!("{} {}", cut(c, 40), fmt_v(x))))
                    .collect();
                f = f.detail(format!("last row {t}: {}", parts.join(", ")));
            }
            out.findings.push(f);
            if let Some(t) = l.last_utc {
                out.timeline.push(TimelineEvent::new(
                    t,
                    Severity::Warn,
                    "HWiNFO",
                    format!("HWiNFO log {} ends abruptly (crash/power loss?)", l.file),
                ));
            }
        } else if let Some(t) = l.last_utc {
            out.timeline.push(TimelineEvent::new(
                t,
                Severity::Info,
                "HWiNFO",
                format!("HWiNFO log {} ends ({})", l.file, l.ending),
            ));
        }
    }
}

/// The collector's background sampler.
fn sampler(a: &Archive, out: &mut Out, md: &mut String) {
    let _ = writeln!(md, "### Sensor sampler during collection\n");
    let s: Option<SamplerSummary> = a.json(SENSORS_SUMMARY_JSON);
    let csv = a
        .read_capped(SENSORS_CSV, 64 << 20)
        .map(|b| String::from_utf8_lossy(&b).into_owned());
    if s.is_none() && csv.is_none() {
        let _ = writeln!(md, "_No sensors.csv / sensors_summary.json._\n");
        return;
    }
    // Per-column stats from the CSV.
    let mut stats: Vec<(String, f64, f64, f64, usize)> = Vec::new();
    let mut throttled_rows = 0usize;
    let mut rows_n = 0usize;
    if let Some(csv) = &csv {
        let mut lines = csv.lines();
        let hdr: Vec<String> = lines.next().map(|h| split_csv(h, ',')).unwrap_or_default();
        let mut acc: Vec<(f64, f64, f64, usize)> =
            vec![(f64::INFINITY, f64::NEG_INFINITY, 0.0, 0); hdr.len()];
        let idx = |n: &str| hdr.iter().position(|h| h == n);
        let (iu, ip) = (idx("cpu_util_pct"), idx("cpu_perf_pct"));
        for l in lines {
            let f = split_csv(l, ',');
            rows_n += 1;
            for (i, v) in f.iter().enumerate().skip(2) {
                if let (Some(x), Some(a)) = (num(v), acc.get_mut(i)) {
                    a.0 = a.0.min(x);
                    a.1 = a.1.max(x);
                    a.2 += x;
                    a.3 += 1;
                }
            }
            let g = |i: Option<usize>| i.and_then(|i| f.get(i)).and_then(|v| num(v));
            if let (Some(u), Some(pf)) = (g(iu), g(ip))
                && u >= 50.0
                && pf < 60.0
            {
                throttled_rows += 1;
            }
        }
        for (i, h) in hdr.iter().enumerate().skip(2) {
            if let Some(a) = acc.get(i).filter(|a| a.3 > 0) {
                stats.push((h.clone(), a.0, a.2 / a.3 as f64, a.1, a.3));
            }
        }
    }
    if let Some(s) = &s {
        let _ = writeln!(
            md,
            "{} samples every {} ms over {:.0} s; sources: {}{}.\n",
            s.samples,
            s.interval_ms,
            s.duration_ms as f64 / 1000.0,
            s.sources.join(", "),
            if s.errors.is_empty() {
                String::new()
            } else {
                format!("; errors: {}", s.errors.join("; "))
            }
        );
    }
    let rows: Vec<Vec<String>> = stats
        .iter()
        .map(|(h, lo, avg, hi, n)| {
            vec![
                h.clone(),
                fmt_v(round2(*lo)),
                fmt_v(round2(*avg)),
                fmt_v(round2(*hi)),
                n.to_string(),
            ]
        })
        .collect();
    table(md, &["column", "min", "avg", "max", "samples"], &rows);
    if let Some(s) = &s {
        let zones: Vec<String> = s
            .thermal_zones
            .iter()
            .map(|z| {
                format!(
                    "{} {:.0}-{:.0} C{}",
                    z.name,
                    z.min_c,
                    z.max_c,
                    if z.plausible {
                        String::new()
                    } else {
                        format!(" (implausible: {})", z.note.clone().unwrap_or_default())
                    }
                )
            })
            .collect();
        if !zones.is_empty() {
            let _ = writeln!(
                md,
                "ACPI thermal zones: {} (ACPI zones are often not the CPU die temperature).\n",
                zones.join("; ")
            );
        } else {
            let _ = writeln!(
                md,
                "No ACPI thermal zone readings (common on desktops): use HWiNFO for real temperatures.\n"
            );
        }
        if let Some(t) = s.max_thermal_c.filter(|t| *t >= 90.0) {
            out.findings.push(
                Finding::new(
                    Severity::Warn,
                    format!("ACPI thermal zone reached {t:.0} C while collecting"),
                )
                .score(3),
            );
        }
        if let (Some(lo), Some(rated)) = (s.min_effective_mhz, s.rated_mhz)
            && lo < f64::from(rated) * 0.5
            && throttled_rows >= 3
        {
            out.findings.push(
                Finding::new(
                    Severity::Note,
                    format!("CPU clock fell to {lo:.0} MHz (rated {rated}) while busy in {throttled_rows} of {rows_n} samples: throttling"),
                )
                .score(2)
                .detail("thermal or power-limit throttling, or a power plan cap; laptops on battery throttle by design"),
            );
        }
    }
    out.data.insert(
        "sampler".into(),
        json!({ "summary": s, "throttled_busy_rows": throttled_rows }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    const HDR: &str = "Date,Time,\"Total CPU Usage [%]\",\"CPU (Tctl/Tdie) [°C]\",\"CPU Core Voltage (SVI3 TFN) [V]\",\"CPU SoC Voltage (SVI3 TFN) [V]\",\"+12V [V]\",\"GPU Temperature [°C]\",\"GPU Hot Spot Temperature [°C]\",\"CPU Package Power [W]\",\"Thermal Throttling (HTC) [Yes/No]\",\"Total Errors [#]\",";

    fn log(rows: &[&str], footer: bool) -> String {
        let mut s = format!("{HDR}\r\n");
        for r in rows {
            s.push_str(r);
            s.push_str("\r\n");
        }
        if footer {
            s.push_str(HDR);
            s.push_str("\r\n,,\"CPU [#0]: AMD Ryzen 9 9950X\",\"CPU [#0]: AMD Ryzen 9 9950X: Enhanced\",\"CPU [#0]\",\"CPU [#0]\",\"Board (Nuvoton)\",\"GPU [#0]\",\"GPU [#0]\",\"CPU [#0]\",\"CPU [#0]\",\"Windows Hardware Errors (WHEA)\",\r\n");
        }
        s
    }

    fn rows() -> Vec<&'static str> {
        vec![
            "13.12.2026,20:00:01.123,12.5,48.1,1.10,1.25,12.10,40,55,40.2,No,0,",
            "13.12.2026,20:00:03.125,99.0,95.6,1.25,1.32,11.52,71,88,142.0,Yes,0,",
            "13.12.2026,20:00:05.130,80.0,90.2,0.65,1.31,11.90,70,86,120.0,No,2,",
        ]
    }

    #[test]
    fn classify_columns() {
        assert_eq!(classify("CPU (Tctl/Tdie) [°C]"), Some(Kind::CpuTemp));
        assert_eq!(
            classify("GPU Hot Spot Temperature [°C]"),
            Some(Kind::GpuHotspot)
        );
        assert_eq!(classify("+12V [V]"), Some(Kind::V12));
        assert_eq!(classify("CPU SoC Voltage (SVI3 TFN) [V]"), Some(Kind::Vsoc));
        assert_eq!(classify("Vcore [V]"), Some(Kind::Vcore));
        assert_eq!(classify("VDDQ Voltage [V]"), Some(Kind::Vdram));
        assert_eq!(classify("VDDIO / MC [V]"), Some(Kind::Vmisc));
        assert_eq!(classify("Drive Temperature [°C]"), Some(Kind::DriveTemp));
        assert_eq!(classify("VRM MOS [°C]"), Some(Kind::VrmTemp));
        assert_eq!(classify("Uncore Clock [MHz]"), Some(Kind::FabricClock));
        assert_eq!(classify("Core Clocks (avg) [MHz]"), Some(Kind::CoreClock));
        assert_eq!(
            classify("Thermal Throttling (HTC) [Yes/No]"),
            Some(Kind::Throttle)
        );
        assert_eq!(classify("Total Errors [#]"), Some(Kind::Whea));
        assert_eq!(classify("CPU Package Power [W]"), Some(Kind::CpuPower));
        assert_eq!(classify("GPU Power [W]"), Some(Kind::GpuPower));
        assert_eq!(classify("Virtual Memory Committed [MB]"), None);
        assert_eq!(classify("5VSB [V]"), None);
    }

    #[test]
    fn local_time() {
        let a = local_secs("13.12.2026", "20:00:01.123").unwrap();
        assert_eq!(local_secs("12/13/2026", "20:00:01").unwrap(), a);
        assert_eq!(local_secs("2026-12-13", "20:00:01").unwrap(), a);
        assert_eq!(local_secs("13/12/2026", "20:00:01").unwrap(), a);
        assert!(local_secs("x", "y").is_none());
        assert!(local_secs("40.40.2026", "20:00").is_none());
    }

    #[test]
    fn parses_log() {
        let s = log(&rows(), true);
        let mut it = s.split_inclusive('\n').map(|l| l.as_bytes().to_vec());
        let h = decode_line(&it.next().unwrap());
        let r = parse_log("HWiNFO.CSV", &h, it);
        assert_eq!(r.rows, 3);
        assert!(r.footer);
        let st = |k: Kind| r.stats.iter().find(|c| c.kind == k).unwrap();
        assert_eq!(st(Kind::CpuTemp).max, 95.6);
        assert_eq!(st(Kind::V12).min, 11.52);
        assert_eq!(st(Kind::Throttle).set_rows, 1);
        assert_eq!(
            st(Kind::Whea).sensor.as_deref(),
            Some("Windows Hardware Errors (WHEA)")
        );
        assert_eq!(r.whea_steps.len(), 1);
        assert_eq!(r.whea_steps[0].time, "13.12.2026 20:00:05.130");
        assert_eq!(r.last_rows.len(), 3);
    }

    #[test]
    fn abrupt_log_section() {
        let t = TempArchive::new("hw-hwinfo");
        t.put("logs/hwinfo/HWiNFO64.CSV", log(&rows(), false));
        t.put(
            HWINFO_SUMMARY_JSON,
            r#"{"searched":[],"files":[{"source":"C:\\x\\HWiNFO64.CSV","copied_to":"logs/hwinfo/HWiNFO64.CSV","bytes":1,"modified":"2026-12-13T19:00:06Z","truncated":false,"encoding":"utf-8","columns":12,"rows":3,"temps":[],"voltages":[]}],"skipped":[]}"#,
        );
        let p = super::super::platform::tests_platform("AMD Ryzen 9 9950X 16-Core Processor");
        let mut out = Out::default();
        let now: Timestamp = "2026-12-14T10:00:00Z".parse().unwrap();
        let (f, md) = run(&t.archive(), &p, now, &mut out);
        assert_eq!(f.hwinfo_logs, 1);
        assert_eq!(f.crashed_logs, 1);
        assert!(md.contains("Last rows before the log ended"), "{md}");
        assert!(md.contains("UTC+1.00h"), "{md}");
        let titles: Vec<&str> = out.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.contains("ends abruptly")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("+12 V rail sagged")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("VSOC reached 1.320")),
            "{titles:?}"
        );
        assert!(titles.iter().any(|t| t.contains("WHEA")), "{titles:?}");
        // WHEA step converted to UTC with the estimated offset (+1 h).
        assert!(out.timeline.iter().any(|e| e.kind == "HWiNFO WHEA"
            && e.time == "2026-12-13T19:00:05Z".parse::<Timestamp>().unwrap()));
    }

    #[test]
    fn tail_copy_uses_header_file() {
        let t = TempArchive::new("hw-hwinfo-tail");
        let body = format!("1,2.3,partial\r\n{}\r\n", rows()[0]);
        t.put("logs/hwinfo/big.csv", body);
        t.put("logs/hwinfo/big.header.csv", format!("{HDR}\n"));
        let r = read_log(&t.archive(), "logs/hwinfo/big.csv").unwrap();
        assert_eq!(r.rows, 1);
        assert!(r.note.is_none());
    }

    #[test]
    fn sampler_csv() {
        let t = TempArchive::new("hw-sampler");
        t.put(
            SENSORS_CSV,
            "time,t_ms,cpu_util_pct,cpu_perf_pct,effective_mhz,max_mhz,min_core_mhz,max_core_mhz,avail_mem_mb,commit_pct,thermal_TZ0_c\n\
             2026-12-13T10:00:00Z,0,90,40,1600,4000,4000,4000,1000,50,91\n\
             2026-12-13T10:00:02Z,2000,95,35,1400,4000,4000,4000,1000,50,92\n\
             2026-12-13T10:00:04Z,4000,92,30,1200,4000,4000,4000,1000,50,\n",
        );
        t.put(
            SENSORS_SUMMARY_JSON,
            r#"{"samples":3,"interval_ms":2000,"duration_ms":6000,"max_thermal_c":92,"min_effective_mhz":1200,"rated_mhz":4000,"thermal_zones":[{"name":"TZ0","min_c":91,"max_c":92,"samples":2,"plausible":true}],"sources":["pdh"],"errors":[]}"#,
        );
        let mut out = Out::default();
        let mut md = String::new();
        sampler(&t.archive(), &mut out, &mut md);
        assert!(md.contains("thermal_TZ0_c"));
        assert!(out.findings.iter().any(|f| f.title.contains("throttling")));
        assert!(
            out.findings
                .iter()
                .any(|f| f.title.contains("ACPI thermal zone reached 92"))
        );
    }
}
