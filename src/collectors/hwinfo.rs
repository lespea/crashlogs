//! HWiNFO sensor logs the user saved themselves (HWiNFO64 "Sensors-only" with logging on).
//!
//! Looks for `*.csv` files whose first line is an HWiNFO header (`Date,Time,...` with `[unit]`
//! columns) in the exe's directory, every profile's Desktop / Downloads / Documents (and their
//! OneDrive variants) and HWiNFO's install directory; the target's `Users\*` offline. The
//! newest 3 modified within `--days` are copied (last 64 MB each) to [`model::HWINFO_DIR`] and
//! summarized (CPU/GPU temperature maxima, core/SoC/memory voltage ranges, WHEA error count,
//! first/last row time stamps) into [`model::HWINFO_SUMMARY_JSON`]. The last row of a log
//! that was running when the PC crashed is the last moment before the crash.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::ctx::{self, CopyLimits, Ctx, MB};
use crate::model;
use crate::runner::{Collector, CollectorReport};

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![Box::new(HwinfoLogs)]
}

/// Newest logs kept.
const MAX_FILES: usize = 3;
/// Bytes of each log copied and parsed (the tail: the moments before a crash).
const MAX_BYTES: u64 = 64 * MB;
/// Column stats kept per kind.
const MAX_COLUMNS: usize = 24;

pub struct HwinfoLogs;

impl Collector for HwinfoLogs {
    fn name(&self) -> &'static str {
        "HWiNFO logs"
    }
    fn expected(&self) -> Duration {
        Duration::from_secs(1)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(120)
    }
    fn run(&self, ctx: &Ctx) -> anyhow::Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let dirs = search_dirs(ctx);
        let mut summary = HwinfoSummary {
            searched: dirs.iter().map(|d| d.display().to_string()).collect(),
            ..Default::default()
        };
        let mut found: Vec<(PathBuf, SystemTime, u64)> = Vec::new();
        let mut seen = HashSet::new();
        for d in &dirs {
            let Ok(rd) = fs::read_dir(d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                let is_csv = p.extension().is_some_and(|x| x.eq_ignore_ascii_case("csv"));
                if !is_csv || !seen.insert(p.display().to_string().to_lowercase()) {
                    continue;
                }
                let Ok(m) = e.metadata() else { continue };
                if !m.is_file() || !looks_like_hwinfo(&p) {
                    continue;
                }
                let mtime = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                found.push((p, mtime, m.len()));
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.1));
        let mut names = HashSet::new();
        for (p, mtime, bytes) in found {
            if !ctx.since.contains_system_time(mtime) {
                summary
                    .skipped
                    .push(skipped(&p, mtime, "older than the --days window"));
                continue;
            }
            if summary.files.len() >= MAX_FILES {
                summary
                    .skipped
                    .push(skipped(&p, mtime, "not among the newest 3 logs"));
                continue;
            }
            if ctx.is_cancelled() {
                break;
            }
            let f = handle_file(ctx, &p, mtime, bytes, &mut names, &mut r);
            r.note(f.describe());
            summary.files.push(f);
        }
        if summary.files.is_empty() {
            r.note("no HWiNFO sensor log found");
        }
        ctx.write_json(model::HWINFO_SUMMARY_JSON, &summary)?;
        Ok(r)
    }
}

fn skipped(p: &Path, mtime: SystemTime, why: &str) -> HwinfoSkipped {
    HwinfoSkipped {
        source: p.display().to_string(),
        modified: ctx::rfc3339(mtime),
        why: why.into(),
    }
}

/// Copy (tail) and parse one log.
fn handle_file(
    ctx: &Ctx,
    p: &Path,
    mtime: SystemTime,
    bytes: u64,
    names: &mut HashSet<String>,
    r: &mut CollectorReport,
) -> HwinfoFile {
    let file_name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hwinfo.csv".into());
    let mut name = file_name.clone();
    let mut n = 2;
    while !names.insert(name.to_lowercase()) {
        name = format!("{n}_{file_name}");
        n += 1;
    }
    let rel = format!("{}/{name}", model::HWINFO_DIR);
    let mut f = match parse_file(p) {
        Ok(f) => f,
        Err(e) => HwinfoFile {
            note: format!("could not parse: {e}"),
            ..Default::default()
        },
    };
    f.source = p.display().to_string();
    f.bytes = bytes;
    f.modified = ctx::rfc3339(mtime);
    match ctx.copy_capped(p, &rel, CopyLimits::tail(MAX_BYTES)) {
        Ok(c) => {
            f.copied_to = Some(c.rel.clone());
            f.truncated = c.truncated;
            if c.truncated && !f.header.is_empty() {
                // The tail lost the header line: keep it next to the copy.
                let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
                let hdr = format!("{}/{stem}.header.csv", model::HWINFO_DIR);
                if let Err(e) = ctx.write_text(&hdr, &format!("{}\n", f.header)) {
                    r.warn(format!("{hdr}: {e:#}"));
                }
            }
        }
        Err(e) => {
            r.warn(format!("copying {}: {e:#}", p.display()));
            f.note = format!("{} not copied: {e:#}", f.note).trim().to_string();
        }
    }
    f
}

/// Folders searched: the exe's directory, then per profile Desktop / Downloads / Documents
/// (plus OneDrive's), then HWiNFO's install dirs.
fn search_dirs(ctx: &Ctx) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(d) = exe.parent()
    {
        dirs.push(d.to_path_buf());
    }
    let root = ctx.target.root();
    if let Ok(rd) = fs::read_dir(root.join("Users")) {
        let mut profiles: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .filter(|p| {
                let n = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                !matches!(n.as_str(), "default" | "default user" | "all users")
            })
            .collect();
        profiles.sort();
        for prof in profiles {
            let mut bases = vec![prof.clone()];
            // OneDrive folder backup moves Desktop/Documents into `OneDrive` or
            // `OneDrive - <org>`.
            if let Ok(rd) = fs::read_dir(&prof) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().to_lowercase();
                    if n.starts_with("onedrive") && e.file_type().is_ok_and(|t| t.is_dir()) {
                        bases.push(e.path());
                    }
                }
            }
            for b in bases {
                for sub in ["Desktop", "Downloads", "Documents"] {
                    let d = b.join(sub);
                    if d.is_dir() {
                        dirs.push(d);
                    }
                }
            }
        }
    }
    for pf in ["Program Files", "Program Files (x86)"] {
        for app in ["HWiNFO64", "HWiNFO32", "HWiNFO"] {
            let d = root.join(pf).join(app);
            if d.is_dir() {
                dirs.push(d);
            }
        }
    }
    let mut seen = HashSet::new();
    dirs.retain(|d| seen.insert(d.display().to_string().to_lowercase()));
    dirs
}

// ---------------------------------------------------------------------------------------------
// Data (system/hwinfo_summary.json)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HwinfoSummary {
    /// Folders that were searched.
    pub searched: Vec<String>,
    /// Logs copied and summarized, newest first (at most 3).
    pub files: Vec<HwinfoFile>,
    /// HWiNFO logs found but not taken (too old, or beyond the newest 3).
    pub skipped: Vec<HwinfoSkipped>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HwinfoSkipped {
    pub source: String,
    pub modified: String,
    pub why: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HwinfoFile {
    pub source: String,
    pub copied_to: Option<String>,
    pub bytes: u64,
    /// Last write time, RFC3339 UTC (about when logging stopped: crash, or HWiNFO closed).
    pub modified: String,
    /// Only the last 64 MB were copied/parsed.
    pub truncated: bool,
    /// `utf-8` or `windows-1252`.
    pub encoding: String,
    /// The header line as decoded.
    #[serde(skip)]
    pub header: String,
    pub columns: usize,
    /// Data rows parsed.
    pub rows: usize,
    /// `Date Time` of the first / last data row, as HWiNFO wrote it (local time, locale
    /// format). The last row of a log running during a crash is the moment before it.
    pub first_row: Option<String>,
    pub last_row: Option<String>,
    /// Highest CPU temperature of any CPU temperature column (Tctl/Tdie, CPU Package, Core
    /// Temperatures/Max, CPU die/CCD), degrees C, and the column it came from.
    pub cpu_temp_max_c: Option<f64>,
    pub cpu_temp_column: Option<String>,
    pub gpu_temp_max_c: Option<f64>,
    pub gpu_temp_column: Option<String>,
    /// Highest value of the WHEA "Total Errors" column (errors since HWiNFO started).
    pub whea_errors: Option<f64>,
    pub whea_column: Option<String>,
    /// CPU/GPU temperature columns.
    pub temps: Vec<ColumnStats>,
    /// Vcore / VDDCR / VDD / SoC / memory / DRAM voltage columns.
    pub voltages: Vec<ColumnStats>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ColumnStats {
    /// Header, e.g. `CPU (Tctl/Tdie) [°C]`.
    pub column: String,
    /// Sensor group from HWiNFO's footer row (e.g. `CPU [#0]: AMD Ryzen 7 7800X3D: Enhanced`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sensor: Option<String>,
    pub min: f64,
    pub max: f64,
    pub last: f64,
}

impl HwinfoFile {
    pub fn describe(&self) -> String {
        let name = Path::new(&self.source)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.source.clone());
        let mut s = format!(
            "{name}: {} rows, {} -> {}",
            self.rows,
            self.first_row.as_deref().unwrap_or("?"),
            self.last_row.as_deref().unwrap_or("?")
        );
        if let Some(t) = self.cpu_temp_max_c {
            s.push_str(&format!(", CPU max {t:.1} C"));
        }
        if let Some(t) = self.gpu_temp_max_c {
            s.push_str(&format!(", GPU max {t:.1} C"));
        }
        if let Some(w) = self.whea_errors {
            s.push_str(&format!(", WHEA errors {w:.0}"));
        }
        if !self.note.is_empty() {
            s.push_str(&format!(" ({})", self.note));
        }
        s
    }
}

// ---------------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------------

/// Windows-1252 bytes 0x80..=0x9F (the rest of the high half is Latin-1).
const CP1252_HIGH: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8D}', 'Ž', '\u{8F}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9D}', 'ž', 'Ÿ',
];

pub fn decode_cp1252(b: &[u8]) -> String {
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => CP1252_HIGH[(c - 0x80) as usize],
            _ => char::from(c),
        })
        .collect()
}

/// UTF-8 when valid (BOM stripped), else Windows-1252. Returns (text, was utf-8).
fn decode_line(b: &[u8]) -> (String, bool) {
    let b = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b);
    let b = b.strip_suffix(b"\n").unwrap_or(b);
    let b = b.strip_suffix(b"\r").unwrap_or(b);
    match std::str::from_utf8(b) {
        Ok(s) => (s.to_string(), true),
        Err(_) => (decode_cp1252(b), false),
    }
}

/// Split one CSV line on `delim`, honoring double quotes.
fn split_csv(line: &str, delim: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            c if c == delim && !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            c => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

fn delimiter(header: &str) -> char {
    if header.matches(';').count() > header.matches(',').count() {
        ';'
    } else {
        ','
    }
}

/// Is `header` (first line) an HWiNFO sensor-log header?
pub fn is_hwinfo_header(header: &str) -> bool {
    let f = split_csv(header, delimiter(header));
    f.len() >= 3
        && f[0].eq_ignore_ascii_case("date")
        && f[1].eq_ignore_ascii_case("time")
        && f[2..].iter().any(|c| c.ends_with(']') && c.contains('['))
}

fn looks_like_hwinfo(p: &Path) -> bool {
    let Ok(file) = ctx::open_shared(p) else {
        return false;
    };
    let mut buf = Vec::new();
    // Headers of big sensor sets run to tens of KB.
    if file.take(256 * 1024).read_to_end(&mut buf).is_err() {
        return false;
    }
    let line = buf.split(|&c| c == b'\n').next().unwrap_or(&[]);
    is_hwinfo_header(&decode_line(line).0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    CpuTemp,
    GpuTemp,
    Volt,
    Whea,
}

/// Unit inside the last `[...]` of a header.
fn unit(h: &str) -> Option<&str> {
    let open = h.rfind('[')?;
    let close = h[open..].find(']')? + open;
    Some(h[open + 1..close].trim())
}

/// (kind, factor to C for temperatures in F) of a column.
fn classify(header: &str, group: Option<&str>) -> Option<(Kind, bool)> {
    let h = header.to_lowercase();
    let u = unit(header).unwrap_or("");
    // "Â°C": a UTF-8 file that was re-saved as ANSI by an editor.
    let is_c = matches!(u, "°C" | "ºC" | "Â°C" | "C");
    let is_f = matches!(u, "°F" | "ºF" | "Â°F");
    if is_whea_group(group) || h.contains("whea") || h.starts_with("total errors") {
        return Some((Kind::Whea, false));
    }
    if is_c || is_f {
        if h.starts_with("cpu")
            || h.contains("tctl")
            || h.contains("tdie")
            || h.contains("core temperatures")
            || h.contains("core max")
            || h.contains("cpu package")
        {
            return Some((Kind::CpuTemp, is_f));
        }
        if h.starts_with("gpu") {
            return Some((Kind::GpuTemp, is_f));
        }
        return None;
    }
    if u == "V"
        && [
            "vcore",
            "vddcr",
            "vdd",
            "vsoc",
            "soc",
            "memory",
            "dram",
            "core voltage",
            "vddq",
            "vddio",
        ]
        .iter()
        .any(|k| h.contains(k))
    {
        return Some((Kind::Volt, false));
    }
    None
}

/// HWiNFO's WHEA sensor group is "Windows Hardware Errors (WHEA)".
fn is_whea_group(group: Option<&str>) -> bool {
    group.is_some_and(|g| {
        let g = g.to_lowercase();
        g.contains("whea") || g.contains("hardware errors")
    })
}

fn parse_num(s: &str, delim: char) -> Option<f64> {
    let s = s.trim().trim_matches('"');
    if s.is_empty() {
        return None;
    }
    let v = if delim == ';' {
        s.replace(',', ".").parse::<f64>().ok()?
    } else {
        s.parse::<f64>().ok()?
    };
    v.is_finite().then_some(v)
}

/// First field of a data row looks like a date (`13.12.2026`, `12/13/2026`, `2026-12-13`).
fn is_date(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit())
        && s.chars().any(|c| matches!(c, '.' | '/' | '-'))
}

struct Col {
    idx: usize,
    kind: Kind,
    fahrenheit: bool,
    min: f64,
    max: f64,
    last: f64,
    seen: bool,
}

/// Parse the header from the start of the file and the rows of the last [`MAX_BYTES`].
fn parse_file(p: &Path) -> std::io::Result<HwinfoFile> {
    let mut file = ctx::open_shared(p)?;
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut header_bytes = Vec::new();
    BufReader::new(&mut file)
        .take(1024 * 1024)
        .read_until(b'\n', &mut header_bytes)?;
    let skip_partial = len > MAX_BYTES + header_bytes.len() as u64;
    if skip_partial {
        file.seek(SeekFrom::Start(len - MAX_BYTES))?;
    } else {
        file.seek(SeekFrom::Start(header_bytes.len() as u64))?;
    }
    let mut body = BufReader::with_capacity(1 << 20, file.take(MAX_BYTES));
    // Streamed: a 64 MB tail is never held in memory as lines.
    let rows = std::iter::from_fn(|| {
        let mut l = Vec::new();
        match body.read_until(b'\n', &mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l),
        }
    })
    .skip(usize::from(skip_partial));
    let mut f = parse_rows(&header_bytes, rows);
    f.truncated = skip_partial;
    Ok(f)
}

fn new_col(idx: usize, kind: Kind, fahrenheit: bool) -> Col {
    Col {
        idx,
        kind,
        fahrenheit,
        min: f64::INFINITY,
        max: f64::NEG_INFINITY,
        last: f64::NAN,
        seen: false,
    }
}

/// Core of the parser (also used by tests): `header` = the first line's bytes, `rows` = the
/// following lines. Non-data lines are HWiNFO's footer (the header again, then a row naming
/// each column's sensor group); the last one gives the sensor names.
fn parse_rows(header: &[u8], rows: impl Iterator<Item = Vec<u8>>) -> HwinfoFile {
    let (hdr, mut utf8) = decode_line(header);
    let delim = delimiter(&hdr);
    let names = split_csv(&hdr, delim);
    let mut f = HwinfoFile {
        header: hdr.clone(),
        columns: names.len(),
        ..Default::default()
    };
    if !is_hwinfo_header(&hdr) {
        f.note = "first line is not an HWiNFO header".into();
        return f;
    }
    let mut cols: Vec<Col> = names
        .iter()
        .enumerate()
        .skip(2)
        .filter_map(|(i, n)| classify(n, None).map(|(k, fh)| new_col(i, k, fh)))
        .collect();
    let mut first: Option<String> = None;
    let mut last: Option<String> = None;
    let mut footer: Option<Vec<u8>> = None;
    for raw in rows {
        if raw.iter().all(|c| c.is_ascii_whitespace()) {
            continue;
        }
        let (line, ok8) = decode_line(&raw);
        let fields = split_csv(&line, delim);
        if !fields.first().is_some_and(|d| is_date(d)) {
            footer = Some(raw);
            continue;
        }
        utf8 &= ok8;
        let stamp = format!(
            "{} {}",
            fields.first().map(String::as_str).unwrap_or(""),
            fields.get(1).map(String::as_str).unwrap_or("")
        );
        if first.is_none() {
            first = Some(stamp.clone());
        }
        last = Some(stamp);
        f.rows += 1;
        for c in cols.iter_mut() {
            let Some(mut v) = fields.get(c.idx).and_then(|s| parse_num(s, delim)) else {
                continue;
            };
            if c.fahrenheit {
                v = (v - 32.0) * 5.0 / 9.0;
            }
            c.min = c.min.min(v);
            c.max = c.max.max(v);
            c.last = v;
            c.seen = true;
        }
    }
    let groups: Option<Vec<String>> = footer
        .map(|g| split_csv(&decode_line(&g).0, delim))
        .filter(|g| g.len() + 2 >= names.len() && g.iter().skip(2).any(|x| !x.is_empty()));
    let group_of = |i: usize| -> Option<String> {
        groups
            .as_ref()
            .and_then(|g| g.get(i))
            .filter(|s| !s.is_empty())
            .cloned()
    };
    f.encoding = if utf8 { "utf-8" } else { "windows-1252" }.into();
    f.first_row = first;
    f.last_row = last;
    for c in cols.iter().filter(|c| c.seen) {
        let sensor = group_of(c.idx);
        let column = names.get(c.idx).cloned().unwrap_or_default();
        // "Total Errors" of another sensor group (when the groups are known) is not WHEA.
        if c.kind == Kind::Whea
            && groups.is_some()
            && !is_whea_group(sensor.as_deref())
            && !column.to_lowercase().contains("whea")
        {
            continue;
        }
        let stats = ColumnStats {
            column,
            sensor,
            min: round2(c.min),
            max: round2(c.max),
            last: round2(c.last),
        };
        match c.kind {
            Kind::CpuTemp | Kind::GpuTemp => {
                let (max, col) = if c.kind == Kind::CpuTemp {
                    (&mut f.cpu_temp_max_c, &mut f.cpu_temp_column)
                } else {
                    (&mut f.gpu_temp_max_c, &mut f.gpu_temp_column)
                };
                if max.is_none_or(|m| stats.max > m) {
                    *max = Some(stats.max);
                    *col = Some(stats.column.clone());
                }
                if f.temps.len() < MAX_COLUMNS {
                    f.temps.push(stats);
                }
            }
            Kind::Volt => {
                if f.voltages.len() < MAX_COLUMNS {
                    f.voltages.push(stats);
                }
            }
            Kind::Whea => {
                if f.whea_errors.is_none_or(|w| stats.max > w) {
                    f.whea_errors = Some(stats.max);
                    f.whea_column = Some(match &stats.sensor {
                        Some(s) => format!("{} ({s})", stats.column),
                        None => stats.column.clone(),
                    });
                }
            }
        }
    }
    f
}
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(s: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
        let mut it = s.split_inclusive(|&c| c == b'\n').map(<[u8]>::to_vec);
        let h = it.next().unwrap_or_default();
        (h, it.collect())
    }

    fn parse(s: &[u8]) -> HwinfoFile {
        let (h, rows) = lines(s);
        parse_rows(&h, rows.into_iter())
    }

    /// A small HWiNFO-style log in Windows-1252 (0xB0 = °), with the footer rows.
    fn fixture() -> Vec<u8> {
        let mut v = Vec::new();
        let hdr = "Date,Time,\"Virtual Memory Committed [MB]\",\"Total CPU Usage [%]\",\"CPU (Tctl/Tdie) [\u{b0}C]\",\"Core Temperatures (avg) [\u{b0}C]\",\"CPU Package Power [W]\",\"Vcore [V]\",\"CPU Core Voltage (SVI3 TFN) [V]\",\"VDDIO / MC [V]\",\"GPU Temperature [\u{b0}C]\",\"Total Errors [#]\",\r\n";
        // Encode as cp1252: every char here is < 0x100.
        v.extend(hdr.chars().map(|c| c as u32 as u8));
        v.extend_from_slice(
            b"13.12.2026,20:00:01.123,9000,12.5,48.1,45.0,40.2,1.10,1.098,1.350,40,0,\r\n",
        );
        v.extend_from_slice(
            b"13.12.2026,20:00:03.125,9100,99.0,95.6,88.0,142.0,1.25,1.245,1.352,71,0,\r\n",
        );
        v.extend_from_slice(
            b"13.12.2026,20:00:05.130,9200,80.0,90.2,85.5,120.0,0.65,0.700,1.348,70,2,\r\n",
        );
        v.extend(hdr.chars().map(|c| c as u32 as u8));
        v.extend_from_slice(b",,\"System: MSI MAG B650\",\"CPU [#0]: AMD Ryzen 7 7800X3D\",\"CPU [#0]: AMD Ryzen 7 7800X3D: Enhanced\",\"CPU [#0]: AMD Ryzen 7 7800X3D: Enhanced\",\"CPU [#0]: AMD Ryzen 7 7800X3D: Enhanced\",\"MSI MAG B650 (Nuvoton NCT6687D)\",\"CPU [#0]: AMD Ryzen 7 7800X3D: Enhanced\",\"MSI MAG B650 (Nuvoton NCT6687D)\",\"GPU [#0]: NVIDIA GeForce RTX 4070\",\"Windows Hardware Errors (WHEA)\",\r\n");
        v
    }

    #[test]
    fn parses_cp1252_fixture() {
        let f = parse(&fixture());
        assert_eq!(f.encoding, "windows-1252");
        assert_eq!(f.rows, 3);
        assert_eq!(f.first_row.as_deref(), Some("13.12.2026 20:00:01.123"));
        assert_eq!(f.last_row.as_deref(), Some("13.12.2026 20:00:05.130"));
        assert_eq!(f.cpu_temp_max_c, Some(95.6));
        assert_eq!(f.cpu_temp_column.as_deref(), Some("CPU (Tctl/Tdie) [°C]"));
        assert_eq!(f.gpu_temp_max_c, Some(71.0));
        assert_eq!(f.whea_errors, Some(2.0));
        assert!(
            f.whea_column.as_deref().unwrap().contains("WHEA"),
            "{:?}",
            f.whea_column
        );
        // Package power is in W: not a temperature.
        assert!(f.temps.iter().all(|t| !t.column.contains("Power")));
        let vcore = f.voltages.iter().find(|v| v.column == "Vcore [V]").unwrap();
        assert_eq!((vcore.min, vcore.max, vcore.last), (0.65, 1.25, 0.65));
        assert_eq!(
            vcore.sensor.as_deref(),
            Some("MSI MAG B650 (Nuvoton NCT6687D)")
        );
        assert!(f.voltages.iter().any(|v| v.column.starts_with("VDDIO")));
        assert!(
            f.voltages
                .iter()
                .any(|v| v.column.starts_with("CPU Core Voltage"))
        );
        assert!(f.describe().contains("CPU max 95.6 C"), "{}", f.describe());
    }

    #[test]
    fn utf8_semicolon_and_fahrenheit() {
        let s = "\u{feff}Date;Time;\"CPU Package [°F]\";\"DRAM Voltage [V]\"\n\
                 2026-12-13;10:00:00;194,0;1,35\n\
                 2026-12-13;10:00:02;176,0;1,36\n";
        let f = parse(s.as_bytes());
        assert_eq!(f.encoding, "utf-8");
        assert_eq!(f.rows, 2);
        assert_eq!(f.cpu_temp_max_c, Some(90.0));
        assert_eq!(f.voltages[0].max, 1.36);
        assert_eq!(f.whea_errors, None);
    }

    #[test]
    fn header_detection() {
        assert!(is_hwinfo_header("Date,Time,\"Total CPU Usage [%]\""));
        assert!(is_hwinfo_header("\"Date\",\"Time\",\"CPU [°C]\","));
        assert!(!is_hwinfo_header("Date,Time,Amount"));
        assert!(!is_hwinfo_header("Name,Value,[x]"));
        assert!(!parse(b"a,b,c\n1,2,3\n").note.is_empty());
        assert_eq!(decode_cp1252(&[0x80, 0xB0, b'C']), "€°C");
    }

    /// The whole collector on a fake profile tree (offline target).
    #[test]
    fn collector_finds_newest_logs() {
        let base = crate::ctx::tests::test_ctx("hwinfo");
        let root = base.staging.with_file_name(format!(
            "{}-root",
            base.staging.file_name().unwrap().to_string_lossy()
        ));
        let desk = root.join(r"Users\bob\Desktop");
        fs::create_dir_all(&desk).unwrap();
        fs::write(desk.join("HWiNFO64.CSV"), fixture()).unwrap();
        fs::write(
            desk.join("budget.csv"),
            b"Date,Time,Amount\n1.1.2026,10:00,5\n",
        )
        .unwrap();
        let ctx = Ctx::new(crate::ctx::Settings {
            target: crate::target::Target::Offline { root: root.clone() },
            staging: base.staging.with_extension("s2"),
            ..(*base).clone()
        })
        .unwrap()
        .scoped("HWiNFO logs");
        let r = HwinfoLogs.run(&ctx).unwrap();
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let s: HwinfoSummary = serde_json::from_slice(
            &fs::read(ctx.staging.join(r"system\hwinfo_summary.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(s.files.len(), 1, "{s:?}");
        assert_eq!(s.files[0].whea_errors, Some(2.0));
        assert_eq!(
            s.files[0].copied_to.as_deref(),
            Some("logs/hwinfo/HWiNFO64.CSV")
        );
        assert!(ctx.staging.join(r"logs\hwinfo\HWiNFO64.CSV").is_file());
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&ctx.staging);
        let _ = fs::remove_dir_all(&base.staging);
    }
}
