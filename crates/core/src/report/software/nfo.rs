//! Minimal reader for `msinfo32 /nfo` files (XML, usually UTF-16LE).
//!
//! The format is flat enough that no XML crate is needed: every `<Category name="...">` is
//! followed by its own `<Data>` rows (before any nested `<Category>`), and each row is a list
//! of `<Column><![CDATA[value]]></Column>` elements. Column names are the localized column
//! titles with spaces replaced by `_` (`Device`, `PNP_Device_ID`, `Error_Code`, ...).

/// One table row: (column, value) in file order.
pub type Row = Vec<(String, String)>;

#[derive(Debug, Default)]
pub struct Nfo {
    pub categories: Vec<(String, Vec<Row>)>,
}

const MAX_CATEGORIES: usize = 500;
const MAX_ROWS: usize = 50_000;

impl Nfo {
    /// Rows of the first category named `name` (case-insensitive); empty if absent.
    pub fn rows(&self, name: &str) -> &[Row] {
        self.categories
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, r)| r.as_slice())
            .unwrap_or(&[])
    }
}

/// Value of column `col` (case-insensitive) in `row`, "" if absent.
pub fn get<'a>(row: &'a Row, col: &str) -> &'a str {
    row.iter()
        .find(|(c, _)| c.eq_ignore_ascii_case(col))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

pub fn parse(text: &str) -> Nfo {
    let mut nfo = Nfo::default();
    let mut pos = 0;
    while nfo.categories.len() < MAX_CATEGORIES {
        let Some(i) = text[pos..].find("<Category name=\"") else {
            break;
        };
        let start = pos + i + "<Category name=\"".len();
        let Some(q) = text[start..].find('"') else {
            break;
        };
        let name = decode_entities(&text[start..start + q]);
        let Some(gt) = text[start + q..].find('>') else {
            break;
        };
        let body_start = start + q + gt + 1;
        let next_cat = text[body_start..]
            .find("<Category")
            .map(|x| body_start + x)
            .unwrap_or(text.len());
        let end_cat = text[body_start..]
            .find("</Category>")
            .map(|x| body_start + x)
            .unwrap_or(text.len());
        let body_end = next_cat.min(end_cat);
        let rows = parse_rows(&text[body_start..body_end]);
        nfo.categories.push((name, rows));
        pos = body_end;
    }
    nfo
}

fn parse_rows(body: &str) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut pos = 0;
    while rows.len() < MAX_ROWS {
        let Some(i) = body[pos..].find("<Data>") else {
            break;
        };
        let start = pos + i + "<Data>".len();
        let end = body[start..]
            .find("</Data>")
            .map(|x| start + x)
            .unwrap_or(body.len());
        rows.push(parse_row(&body[start..end]));
        pos = (end + "</Data>".len()).min(body.len());
    }
    rows
}

fn parse_row(s: &str) -> Row {
    let mut row = Vec::new();
    let mut pos = 0;
    while row.len() < 64 {
        let Some(lt) = s[pos..].find('<') else {
            break;
        };
        let tag_start = pos + lt + 1;
        let Some(gt) = s[tag_start..].find('>') else {
            break;
        };
        let tag = &s[tag_start..tag_start + gt];
        if tag.starts_with('/') || tag.starts_with('!') || tag.is_empty() {
            pos = tag_start + gt + 1;
            continue;
        }
        let tag = tag.split_whitespace().next().unwrap_or("").to_string();
        let val_start = tag_start + gt + 1;
        let close = format!("</{tag}>");
        let Some(ce) = s[val_start..].find(&close) else {
            break;
        };
        let raw = &s[val_start..val_start + ce];
        let val = match raw
            .trim()
            .strip_prefix("<![CDATA[")
            .and_then(|r| r.strip_suffix("]]>"))
        {
            Some(c) => c,
            None => raw,
        };
        row.push((tag, decode_entities(val).trim().to_string()));
        pos = val_start + ce + close.len();
    }
    row
}

/// XML entities, including numeric ones (msinfo32 writes `&#x000d;&#x000a;` even inside
/// CDATA).
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some((semi, _)) = rest.char_indices().take(12).find(|(_, c)| *c == ';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..semi];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .or_else(|| ent.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &rest[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0"?>
<MsInfo>
<Category name="System Summary">
<Data>
<Item><![CDATA[OS Name]]></Item>
<Value><![CDATA[Microsoft Windows 11 Pro]]></Value>
</Data>
<Category name="Components">
<Category name="Problem Devices">
<Data>
<Device><![CDATA[Example Adapter]]></Device>
<PNP_Device_ID><![CDATA[PCI\VEN_1234&DEV_5678\0]]></PNP_Device_ID>
<Error_Code><![CDATA[This device cannot start. (Code 10)]]></Error_Code>
</Data>
</Category>
</Category>
<Category name="Windows Error Reporting">
<Data>
<Time><![CDATA[2026-01-02 03:04]]></Time>
<Type><![CDATA[Windows Error Reporting]]></Type>
<Details><![CDATA[Fault bucket , type 0&#x000d;&#x000a;Event Name: LiveKernelEvent&#x000d;&#x000a;P1: 141]]></Details>
</Data>
</Category>
</Category>
</MsInfo>"#;

    #[test]
    fn parses_categories_and_rows() {
        let n = parse(SAMPLE);
        assert_eq!(
            get(&n.rows("System Summary")[0], "Value"),
            "Microsoft Windows 11 Pro"
        );
        assert!(n.categories.iter().any(|(c, _)| c == "Components"));
        assert!(n.rows("Components").is_empty());
        let p = n.rows("problem devices");
        assert_eq!(p.len(), 1);
        assert_eq!(get(&p[0], "PNP_Device_ID"), r"PCI\VEN_1234&DEV_5678\0");
        assert!(get(&p[0], "Error_Code").contains("Code 10"));
        let w = n.rows("Windows Error Reporting");
        assert!(get(&w[0], "Details").contains("\r\nEvent Name: LiveKernelEvent"));
    }

    #[test]
    fn garbage_does_not_panic() {
        for s in [
            "",
            "<Category name=\"x",
            "<Category name=\"x\"><Data><A>",
            "&#xFFFFFFFF;&;",
        ] {
            let _ = parse(s);
            let _ = decode_entities(s);
        }
        assert_eq!(decode_entities("a&amp;b&#65;&zz;"), "a&bA&zz;");
    }
}
