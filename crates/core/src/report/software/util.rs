//! Small helpers shared by the parts of the software section: dates, CSV, markdown cells.

use jiff::Timestamp;

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A civil date/time (no zone).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Civil {
    pub y: i32,
    pub mo: u32,
    pub d: u32,
    pub h: u32,
    pub mi: u32,
    pub s: u32,
}

impl Civil {
    pub fn date(y: i32, mo: u32, d: u32) -> Option<Civil> {
        Civil::new(y, mo, d, 0, 0, 0)
    }

    pub fn new(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<Civil> {
        let ok = (1970..=2200).contains(&y)
            && (1..=12).contains(&mo)
            && (1..=31).contains(&d)
            && h < 24
            && mi < 60
            && s < 61;
        ok.then_some(Civil {
            y,
            mo,
            d,
            h,
            mi,
            s: s.min(59),
        })
    }

    /// As UTC, shifted by `offset_min` (local = UTC + offset, so UTC = local - offset).
    pub fn to_ts(self, offset_min: i32) -> Option<Timestamp> {
        let days = days_from_civil(self.y as i64, self.mo, self.d);
        let secs = days * 86_400 + self.h as i64 * 3600 + self.mi as i64 * 60 + self.s as i64
            - offset_min as i64 * 60;
        Timestamp::new(secs, 0).ok()
    }

    pub fn ymd(self) -> String {
        format!("{:04}-{:02}-{:02}", self.y, self.mo, self.d)
    }
}

fn num(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() || s.len() > 4 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// A date at the start of `s`: `YYYY-MM-DD`, `YYYY/MM/DD`, `YYYY.MM.DD`, `YYYYMMDD`,
/// `MM/DD/YYYY` (US, also `M/D/YYYY`), `DD.MM.YYYY`. Time of day (if any) is ignored.
pub fn parse_date(s: &str) -> Option<Civil> {
    let s = s.trim();
    let head: String = s
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '-' | '/' | '.'))
        .collect();
    let head = head.trim_end_matches(['-', '/', '.']);
    if head.len() == 8 && head.bytes().all(|b| b.is_ascii_digit()) {
        return Civil::date(
            num(&head[..4])? as i32,
            num(&head[4..6])?,
            num(&head[6..8])?,
        );
    }
    let sep = head.chars().find(|c| matches!(c, '-' | '/' | '.'))?;
    let p: Vec<&str> = head.split(sep).collect();
    if p.len() != 3 {
        return None;
    }
    if p[0].len() == 4 {
        return Civil::date(num(p[0])? as i32, num(p[1])?, num(p[2])?);
    }
    if p[2].len() == 4 {
        let (a, b) = (num(p[0])?, num(p[1])?);
        let y = num(p[2])? as i32;
        // '.' is the European order; '/' is US (pnputil/INF DriverVer, setupapi, dxdiag US).
        return if sep == '.' || a > 12 {
            Civil::date(y, b, a)
        } else {
            Civil::date(y, a, b)
        };
    }
    None
}

/// Date + time: the date as in [`parse_date`], then `HH:MM[:SS[.fff]]` with optional
/// `AM`/`PM` after the first space or `, ` / `T`.
pub fn parse_datetime(s: &str) -> Option<Civil> {
    let s = s.trim();
    let date = parse_date(s)?;
    let rest = s
        .trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '/' | '.'))
        .trim_start_matches([',', 'T', ' ']);
    let mut it = rest.split([' ', ',']);
    let time = it.next().unwrap_or("");
    let ampm = it.next().unwrap_or("").to_ascii_uppercase();
    let tp: Vec<&str> = time.split(':').collect();
    if tp.len() < 2 {
        return Some(date);
    }
    let mut h = num(tp[0])?;
    let mi = num(tp[1])?;
    let sec = tp
        .get(2)
        .and_then(|x| num(x.split('.').next().unwrap_or("")))
        .unwrap_or(0);
    if ampm.starts_with("PM") && h < 12 {
        h += 12;
    } else if ampm.starts_with("AM") && h == 12 {
        h = 0;
    }
    Civil::new(date.y, date.mo, date.d, h, mi, sec)
}

/// Whole days from `a` to `b` (negative if `b` is earlier).
pub fn days_between(a: Timestamp, b: Timestamp) -> i64 {
    (b.as_second() - a.as_second()).div_euclid(86_400)
}

pub fn ymd(t: Timestamp) -> String {
    t.strftime("%Y-%m-%d").to_string()
}

/// Age as `N days` / `N.N years`.
pub fn age_text(days: i64) -> String {
    if days < 60 {
        format!("{days} days")
    } else if days < 730 {
        format!("{} months", days / 30)
    } else {
        format!("{:.1} years", days as f64 / 365.25)
    }
}

/// One markdown table cell: no newlines or pipes, at most `max` chars.
pub fn cell(s: &str, max: usize) -> String {
    let t = s.replace(['\r', '\n', '\t'], " ").replace('|', "\\|");
    let t = t.trim();
    if t.chars().count() > max {
        let mut c: String = t.chars().take(max.saturating_sub(1)).collect();
        c.push('…');
        c
    } else {
        t.to_string()
    }
}

/// Fields of one CSV line (RFC 4180 quotes; no embedded newlines).
pub fn csv_fields(line: &str) -> Vec<String> {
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
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// Last path component (either separator), without the extension.
pub fn file_stem(path: &str) -> &str {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// Last path component (either separator).
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// `0x...` or decimal.
pub fn parse_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(parse_date("2025-09-26").unwrap().ymd(), "2025-09-26");
        assert_eq!(
            parse_date("09/26/2025 1.0.0.12").unwrap().ymd(),
            "2025-09-26"
        );
        assert_eq!(parse_date("26.09.2025").unwrap().ymd(), "2025-09-26");
        assert_eq!(parse_date("20250926").unwrap().ymd(), "2025-09-26");
        assert_eq!(
            parse_date("2026/11/05 19:46:06.529").unwrap().ymd(),
            "2026-11-05"
        );
        assert!(parse_date("13/13/2025").is_none());
        assert!(parse_date("hello").is_none());
        assert!(parse_date("").is_none());
        let c = parse_datetime("2026/11/05 19:46:06.529").unwrap();
        assert_eq!((c.h, c.mi, c.s), (19, 46, 6));
        let c = parse_datetime("11/17/2026 6:00:00 PM").unwrap();
        assert_eq!((c.ymd().as_str(), c.h), ("2026-11-17", 18));
        let c = parse_datetime("12/13/2026, 16:28:10").unwrap();
        assert_eq!(c.h, 16);
        let t = Civil::new(2026, 1, 2, 3, 4, 5)
            .unwrap()
            .to_ts(-360)
            .unwrap();
        assert_eq!(t.to_string(), "2026-01-02T09:04:05Z");
        assert_eq!(
            Civil::date(1970, 1, 1)
                .unwrap()
                .to_ts(0)
                .unwrap()
                .as_second(),
            0
        );
    }

    #[test]
    fn csv_and_cells() {
        assert_eq!(csv_fields(r#""a","b,c","d""e""#), vec!["a", "b,c", "d\"e"]);
        assert_eq!(cell("a|b\nc", 10), "a\\|b c");
        assert_eq!(cell("abcdef", 4), "abc…");
        assert_eq!(file_stem(r"C:\x\vgk.sys"), "vgk");
        assert_eq!(parse_u64("0x1F"), Some(31));
    }
}
