//! Shared parsed inputs: services.json, driverquery.csv, pnputil driver packages, msinfo32,
//! the reference time and the target's UTC offset.

use std::collections::HashMap;

use jiff::Timestamp;
use serde_json::Value;

use super::nfo::{self, Nfo};
use super::util::{Civil, csv_fields, parse_date};
use crate::model::{
    DRIVERQUERY_CSV, MSINFO32_NFO, PNPUTIL_DRIVERS_TXT, SERVICES_JSON, SYSTEMINFO_TXT,
    ServiceEntry, cim_path,
};
use crate::report::Archive;

/// Max size of any text file this section reads whole.
pub const TEXT_CAP: u64 = 64 << 20;

/// One `driverquery /v /fo csv` row (columns by position: the header is localized).
#[derive(Debug, Clone, Default)]
pub struct DqRow {
    pub module: String,
    pub display: String,
    pub start: String,
    pub state: String,
    pub link_date: Option<Civil>,
    pub path: String,
}

/// One `pnputil /enum-drivers` block.
#[derive(Debug, Clone, Default)]
pub struct Package {
    pub published: String,
    pub original: String,
    pub provider: String,
    pub class: String,
    pub date: Option<Civil>,
    pub version: String,
    pub signer: String,
}

pub struct Inputs<'a> {
    pub a: &'a Archive,
    /// When the archive was collected (manifest `started`), else now.
    pub now: Timestamp,
    /// Target's UTC offset in minutes (local = UTC + offset), if known.
    pub tz_offset_min: Option<i32>,
    pub services: Vec<ServiceEntry>,
    pub driverquery: HashMap<String, DqRow>,
    pub packages: Vec<Package>,
    pub nfo: Option<Nfo>,
}

impl<'a> Inputs<'a> {
    pub fn load(a: &'a Archive) -> Inputs<'a> {
        let now = a
            .manifest
            .as_ref()
            .and_then(|m| m.started.parse::<Timestamp>().ok())
            .unwrap_or_else(Timestamp::now);
        let services: Vec<ServiceEntry> = a.json(SERVICES_JSON).unwrap_or_default();
        let driverquery = a
            .read_capped(DRIVERQUERY_CSV, TEXT_CAP)
            .map(|b| parse_driverquery(&crate::text::decode_text(&b)))
            .unwrap_or_default();
        let packages = text(a, PNPUTIL_DRIVERS_TXT)
            .map(|t| parse_pnputil_drivers(&t))
            .unwrap_or_default();
        let nfo = text(a, MSINFO32_NFO).map(|t| nfo::parse(&t));
        Inputs {
            a,
            now,
            tz_offset_min: tz_offset(a),
            services,
            driverquery,
            packages,
            nfo,
        }
    }

    /// A local wall-clock time of the target as UTC (UTC itself if the offset is unknown).
    pub fn local(&self, c: Civil) -> Option<Timestamp> {
        c.to_ts(self.tz_offset_min.unwrap_or(0))
    }

    /// Note for markdown about how local times were converted.
    pub fn tz_note(&self) -> String {
        match self.tz_offset_min {
            Some(m) => format!(
                "local times converted with the target's current UTC offset ({}{:02}:{:02}; DST changes not applied)",
                if m < 0 { '-' } else { '+' },
                m.abs() / 60,
                m.abs() % 60
            ),
            None => "target's time zone unknown: local times shown as if UTC".into(),
        }
    }

    /// CIM class rows (`system/cim/<class>.json`), empty if missing.
    pub fn cim(&self, class: &str) -> Vec<Value> {
        match self.a.json::<Value>(&cim_path(class)) {
            Some(Value::Array(v)) => v,
            Some(v @ Value::Object(_)) => vec![v],
            _ => Vec::new(),
        }
    }

    /// Driver package (pnputil) for a binary under `DriverStore\FileRepository\<inf>_<arch>_<hash>\`.
    pub fn package_for_binary(&self, binary: &str) -> Option<&Package> {
        let lower = binary.to_ascii_lowercase();
        let i = lower.find("\\filerepository\\")? + "\\filerepository\\".len();
        let dir = lower[i..].split('\\').next()?;
        let inf = dir.split(".inf_").next()?;
        let inf = format!("{inf}.inf");
        self.packages
            .iter()
            .filter(|p| p.original.eq_ignore_ascii_case(&inf))
            .max_by_key(|p| p.date)
    }
}

/// Whole text file (decoded), at most [`TEXT_CAP`] bytes.
pub fn text(a: &Archive, rel: &str) -> Option<String> {
    a.read_capped(rel, TEXT_CAP)
        .map(|b| crate::text::decode_text(&b))
}

/// UTC offset in minutes: Win32_OperatingSystem.CurrentTimeZone, else systeminfo's
/// `(UTC-06:00)`.
fn tz_offset(a: &Archive) -> Option<i32> {
    if let Some(Value::Array(rows)) = a.json::<Value>(&cim_path("Win32_OperatingSystem"))
        && let Some(m) = rows
            .first()
            .and_then(|r| r.get("CurrentTimeZone"))
            .and_then(Value::as_i64)
        && (-14 * 60..=14 * 60).contains(&m)
    {
        return Some(m as i32);
    }
    let t = text(a, SYSTEMINFO_TXT)?;
    let i = t.find("(UTC")? + 4;
    let s = &t[i..];
    if s.starts_with(')') {
        return Some(0);
    }
    let sign = match s.chars().next()? {
        '+' => 1,
        '-' => -1,
        _ => return None,
    };
    let h: i32 = s.get(1..3)?.parse().ok()?;
    let m: i32 = s.get(4..6)?.parse().ok()?;
    Some(sign * (h * 60 + m))
}

pub fn parse_driverquery(t: &str) -> HashMap<String, DqRow> {
    let mut map = HashMap::new();
    for (i, line) in t.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue; // header (localized)
        }
        let f = csv_fields(line);
        if f.len() < 14 {
            continue;
        }
        let row = DqRow {
            module: f[0].trim().to_string(),
            display: f[1].trim().to_string(),
            start: f[4].trim().to_string(),
            state: f[5].trim().to_string(),
            link_date: parse_date(&f[12]),
            path: f[13].trim().to_string(),
        };
        if !row.module.is_empty() {
            map.insert(row.module.to_ascii_lowercase(), row);
        }
        if map.len() >= 20_000 {
            break;
        }
    }
    map
}

pub fn parse_pnputil_drivers(t: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut cur = Package::default();
    let flush = |cur: &mut Package, out: &mut Vec<Package>| {
        if !cur.published.is_empty() && out.len() < 20_000 {
            out.push(std::mem::take(cur));
        } else {
            *cur = Package::default();
        }
    };
    for line in t.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "Published Name" => {
                flush(&mut cur, &mut out);
                cur.published = v.to_string();
            }
            "Original Name" => cur.original = v.to_string(),
            "Provider Name" => cur.provider = v.to_string(),
            "Class Name" => cur.class = v.to_string(),
            "Driver Version" => {
                cur.date = parse_date(v);
                cur.version = v.split_whitespace().last().unwrap_or("").to_string();
            }
            "Signer Name" => cur.signer = v.to_string(),
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driverquery_rows() {
        let t = "\"Module Name\",\"Display Name\",\"Description\",\"Driver Type\",\"Start Mode\",\"State\",\"Status\",\"Accept Stop\",\"Accept Pause\",\"Paged Pool(bytes)\",\"Code(bytes)\",\"BSS(bytes)\",\"Link Date\",\"Path\",\"Init(bytes)\"\n\
\"exdrv\",\"Example\",\"Example\",\"Kernel \",\"Auto\",\"Running\",\"OK\",\"TRUE\",\"FALSE\",\"4,096\",\"8,192\",\"0\",\"2008-10-17 18:01:16\",\"C:\\Windows\\system32\\drivers\\exdrv.sys\",\"4,096\"\n\
broken line\n";
        let m = parse_driverquery(t);
        assert_eq!(m.len(), 1);
        let r = &m["exdrv"];
        assert_eq!(r.state, "Running");
        assert_eq!(r.link_date.unwrap().ymd(), "2008-10-17");
    }

    #[test]
    fn pnputil_blocks() {
        let t = "Microsoft PnP Utility\n\nPublished Name:     oem1.inf\nOriginal Name:      exgpu.inf\nProvider Name:      Example Corp\nClass Name:         Display\nClass GUID:         {4d36e968-e325-11ce-bfc1-08002be10318}\nDriver Version:     11/18/2024 32.0.15.6094\nSigner Name:        Microsoft Windows Hardware Compatibility Publisher\n\nPublished Name:     oem2.inf\nOriginal Name:      other.inf\n";
        let p = parse_pnputil_drivers(t);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].class, "Display");
        assert_eq!(p[0].version, "32.0.15.6094");
        assert_eq!(p[0].date.unwrap().ymd(), "2024-11-18");
        assert_eq!(p[1].original, "other.inf");
    }
}
