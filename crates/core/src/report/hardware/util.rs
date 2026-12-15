//! Small helpers shared by the hardware submodules: lenient JSON access, number/time parsing,
//! CSV splitting, HTML-to-text, markdown tables. Everything here is panic-free on any input.

use std::fmt::Write as _;

use jiff::Timestamp;
use serde_json::Value;

use crate::report::Archive;

/// JSON array file (a single object counts as a one-element array). Missing/bad = empty.
pub fn json_rows(a: &Archive, rel: &str) -> Vec<Value> {
    match a.json::<Value>(rel) {
        Some(Value::Array(v)) => v,
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

/// Case-insensitive key lookup.
pub fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let m = v.as_object()?;
    m.get(key).or_else(|| {
        m.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

/// Trimmed non-empty string (numbers and bools rendered).
pub fn gs(v: &Value, key: &str) -> Option<String> {
    match field(v, key)? {
        Value::String(s) => {
            let t = s.trim().trim_matches('\0').trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Number (or numeric/hex string) as f64.
pub fn gf(v: &Value, key: &str) -> Option<f64> {
    match field(v, key)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => num(s),
        _ => None,
    }
}

pub fn gu(v: &Value, key: &str) -> Option<u64> {
    match field(v, key)? {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Value::String(s) => hex_or_dec(s),
        _ => None,
    }
}

/// `0x1F` / `1F` with hex digits only when prefixed / `31`.
pub fn hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h.trim(), 16).ok();
    }
    t.parse::<u64>().ok()
}

/// Lenient float: `1.35`, `1,35`, `" 42 "`.
pub fn num(s: &str) -> Option<f64> {
    let t = s.trim().trim_matches('"').trim();
    if t.is_empty() {
        return None;
    }
    let v = t
        .parse::<f64>()
        .ok()
        .or_else(|| t.replace(',', ".").parse::<f64>().ok())?;
    v.is_finite().then_some(v)
}

/// Times as collectors and Windows write them (see `analysis::parse_time`).
pub fn parse_time(s: &str) -> Option<Timestamp> {
    crate::analysis::parse_time(s)
}

pub fn fmt_ts(t: Timestamp) -> String {
    let mut s = String::new();
    if write!(s, "{}", t.strftime("%Y-%m-%d %H:%M:%SZ")).is_err() {
        return t.to_string();
    }
    s
}

pub fn fmt_day(t: Timestamp) -> String {
    let mut s = String::new();
    if write!(s, "{}", t.strftime("%Y-%m-%d")).is_err() {
        return t.to_string();
    }
    s
}

/// Midnight UTC of a civil date (None if invalid).
pub fn civil_ts(y: i64, m: i64, d: i64) -> Option<Timestamp> {
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Timestamp::from_second((era * 146_097 + doe - 719_468) * 86_400).ok()
}

/// Bytes as `931.5 GB` / `4.0 TB` (binary units, like Windows shows them).
pub fn human_bytes(b: u64) -> String {
    let b = b as f64;
    const G: f64 = 1024.0 * 1024.0 * 1024.0;
    if b >= 1024.0 * G {
        format!("{:.2} TB", b / (1024.0 * G))
    } else if b >= G {
        format!("{:.1} GB", b / G)
    } else {
        format!("{:.0} MB", b / (1024.0 * 1024.0))
    }
}

/// Text cut to `max` chars (on a char boundary) with `...`.
pub fn cut(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(3)).collect();
    out.push_str("...");
    out
}

/// One markdown table cell.
pub fn cell(s: &str) -> String {
    s.replace(['\r', '\n'], " ").replace('|', "\\|")
}

/// Markdown table from a header and rows (cells escaped here).
pub fn table(md: &mut String, header: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(md, "| {} |", header.join(" | "));
    let _ = writeln!(
        md,
        "|{}|",
        header.iter().map(|_| "---").collect::<Vec<_>>().join("|")
    );
    for r in rows {
        let cells: Vec<String> = r.iter().map(|c| cell(c)).collect();
        let _ = writeln!(md, "| {} |", cells.join(" | "));
    }
    md.push('\n');
}

/// Split one CSV line on `delim`, honoring double quotes; fields trimmed.
pub fn split_csv(line: &str, delim: char) -> Vec<String> {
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

/// An element of an HTML page reduced to text: the class attribute of the innermost open
/// element that carried one, the tag name, and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub tag: String,
    pub class: String,
    pub text: String,
}

/// Cheap HTML → text blocks: every block-level tag (`td th tr h1-h6 div p li span br`) starts
/// a new block; scripts/styles dropped; entities decoded. Linear, no recursion.
pub fn html_blocks(html: &str) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut cur = String::new();
    let mut cur_tag = String::new();
    let mut cur_class = String::new();
    let mut i = 0usize;
    let bytes = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let flush = |out: &mut Vec<Block>, cur: &mut String, tag: &str, class: &str| {
        let t = decode_entities(cur);
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        if !t.is_empty() {
            out.push(Block {
                tag: tag.to_string(),
                class: class.to_string(),
                text: t,
            });
        }
        cur.clear();
    };
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let Some(end) = lower[i..].find('>').map(|e| e + i) else {
                break;
            };
            let inner = &html[i + 1..end];
            let inner_l = &lower[i + 1..end];
            let closing = inner_l.starts_with('/');
            let name: String = inner_l
                .trim_start_matches('/')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect();
            if !closing && (name == "script" || name == "style") {
                // Skip to the closing tag.
                let close = format!("</{name}");
                match lower[end..].find(&close) {
                    Some(p) => {
                        let after = end + p;
                        i = lower[after..]
                            .find('>')
                            .map_or(bytes.len(), |e| after + e + 1);
                    }
                    None => i = bytes.len(),
                }
                continue;
            }
            let block = matches!(
                name.as_str(),
                "td" | "th"
                    | "tr"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "div"
                    | "p"
                    | "li"
                    | "span"
                    | "br"
                    | "table"
                    | "caption"
            );
            if block {
                flush(&mut out, &mut cur, &cur_tag, &cur_class);
                if !closing {
                    cur_tag = name.clone();
                    if let Some(c) = attr(inner, "class") {
                        cur_class = c;
                    } else if name != "span" && name != "br" {
                        cur_class.clear();
                    }
                }
            }
            i = end + 1;
        } else {
            let next = lower[i..].find('<').map_or(bytes.len(), |p| p + i);
            cur.push_str(&html[i..next]);
            cur.push(' ');
            i = next;
        }
    }
    flush(&mut out, &mut cur, &cur_tag, &cur_class);
    out
}

/// Value of attribute `name` inside a tag's text (`td class="x y"` → `x y`).
fn attr(tag: &str, name: &str) -> Option<String> {
    let l = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(p) = l[from..].find(name) {
        let p = from + p;
        from = p + name.len();
        let before_ok = p == 0 || l.as_bytes()[p - 1].is_ascii_whitespace();
        let rest = l[from..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let off = tag.len() - rest.len() + 1;
        let v = tag[off..].trim_start();
        let (q, body) = match v.chars().next() {
            Some(c @ ('"' | '\'')) => (Some(c), &v[1..]),
            _ => (None, v),
        };
        let end = match q {
            Some(q) => body.find(q).unwrap_or(body.len()),
            None => body.find(char::is_whitespace).unwrap_or(body.len()),
        };
        return Some(body[..end].trim().to_string());
    }
    None
}

fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Value after `label` in a message (`label: value` up to the line end), trimmed.
pub fn msg_after(msg: &str, label: &str) -> Option<String> {
    let l = msg.to_ascii_lowercase();
    let p = l.find(&label.to_ascii_lowercase())?;
    let rest = msg.get(p + label.len()..)?;
    let rest = rest.trim_start_matches([' ', ':', '\t']);
    let line = rest.lines().next().unwrap_or("").trim();
    (!line.is_empty()).then(|| line.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(hex_or_dec("0x1F"), Some(31));
        assert_eq!(hex_or_dec("31"), Some(31));
        assert_eq!(hex_or_dec("zz"), None);
        assert_eq!(num("1,35"), Some(1.35));
        assert_eq!(num(""), None);
        assert_eq!(split_csv("a,\"b,c\",d", ','), vec!["a", "b,c", "d"]);
        assert_eq!(cut("abcdefgh", 6), "abc...");
        assert_eq!(cell("a|b\nc"), "a\\|b c");
        assert_eq!(
            msg_after(
                "Error Type: Cache Hierarchy Error\r\nProcessor APIC ID: 4",
                "APIC ID"
            ),
            Some("4".into())
        );
        let v: Value = serde_json::json!({"Name": " X ", "n": "0x10", "f": 2.5});
        assert_eq!(gs(&v, "name").as_deref(), Some("X"));
        assert_eq!(gu(&v, "N"), Some(16));
        assert_eq!(gf(&v, "f"), Some(2.5));
    }

    #[test]
    fn html() {
        let h = "<html><style>td{}</style><body><h2>Errors</h2><table><tr><td class=\"err title\">USB:Bad &amp; worse</td><td>x</td></tr></table><script>var a='<td>';</script><p>end<br>line</p>";
        let b = html_blocks(h);
        let texts: Vec<&str> = b.iter().map(|b| b.text.as_str()).collect();
        assert_eq!(texts, vec!["Errors", "USB:Bad & worse", "x", "end", "line"]);
        assert_eq!(b[1].class, "err title");
        // Broken HTML: no panic.
        let _ = html_blocks("<td class=\"a");
        let _ = html_blocks("<<<>>>&&&<script>");
        let _ = html_blocks("é<td class=é>ü</td>");
    }
}
