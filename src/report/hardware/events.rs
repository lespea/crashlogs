//! The key events this section decodes (WHEA, Kernel-Power, thermal, memory diagnostic,
//! bugcheck 0x124), loaded from `events/key_events.jsonl`, plus a bounded scan of the raw
//! System.evtx for Kernel-Processor-Power 37 (firmware throttling), which is not a key event.

use std::io::{BufRead, BufReader, Read};
use std::time::{Duration, Instant};

use jiff::Timestamp;

use crate::model::{KEY_EVENTS_JSONL, KeyEvent};
use crate::report::Archive;

/// Most events kept (per run): WHEA storms can log tens of thousands.
const MAX_EVENTS: usize = 200_000;
/// Longest line parsed.
const MAX_LINE: usize = 1 << 20;

#[derive(Debug, Clone)]
pub struct Ev {
    pub time: Option<Timestamp>,
    pub channel: String,
    /// Lowercase provider without `microsoft-windows-`.
    pub prov: String,
    pub id: u32,
    pub level: String,
    pub message: String,
    pub data: Vec<(String, String)>,
}

impl Ev {
    pub fn from_key(k: KeyEvent) -> Ev {
        let p = k.provider.trim().to_ascii_lowercase();
        Ev {
            time: super::util::parse_time(&k.time),
            channel: k.channel,
            prov: p
                .strip_prefix("microsoft-windows-")
                .map(str::to_string)
                .unwrap_or(p),
            id: k.event_id,
            level: k.level,
            message: k.message,
            data: k.data.into_iter().collect(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim())
            .filter(|s| !s.is_empty())
    }

    pub fn get_any(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }

    pub fn msg(&self, label: &str) -> Option<String> {
        super::util::msg_after(&self.message, label)
    }

    pub fn is_error_level(&self) -> bool {
        matches!(
            self.level.trim().to_ascii_lowercase().as_str(),
            "error" | "critical" | "1" | "2"
        )
    }

    /// Message plus data values, lowercase (keyword checks).
    pub fn text_lower(&self) -> String {
        let mut s = self.message.to_ascii_lowercase();
        for (_, v) in &self.data {
            s.push(' ');
            s.push_str(&v.to_ascii_lowercase());
        }
        s
    }
}

/// Is this an event the hardware section looks at?
fn wanted(prov: &str, id: u32) -> bool {
    match prov {
        "whea-logger" | "kernel-whea" => true,
        "kernel-power" => true,
        "wer-systemerrorreporting" => id == 1001,
        "memorydiagnostics-results" => true,
        "kernel-processor-power" => true,
        "eventlog" => id == 6008,
        "disk" | "stornvme" | "storahci" | "nvme" => true,
        _ => false,
    }
}

pub struct Loaded {
    pub events: Vec<Ev>,
    /// The file was there.
    pub present: bool,
    pub bad_lines: usize,
    pub capped: bool,
}

pub fn load(a: &Archive) -> Loaded {
    let mut l = Loaded {
        events: Vec::new(),
        present: false,
        bad_lines: 0,
        capped: false,
    };
    let Ok(f) = std::fs::File::open(a.path(KEY_EVENTS_JSONL)) else {
        return l;
    };
    l.present = true;
    let mut r = BufReader::with_capacity(1 << 16, f);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match (&mut r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut buf)
        {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if buf.len() > MAX_LINE && !buf.ends_with(b"\n") {
            // Overlong line: skip the rest of it.
            l.bad_lines += 1;
            let mut sink = Vec::new();
            if r.read_until(b'\n', &mut sink).is_err() {
                break;
            }
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Cheap pre-filter before the JSON parse.
        let low = t.to_ascii_lowercase();
        if !(low.contains("whea")
            || low.contains("kernel-power")
            || low.contains("systemerrorreporting")
            || low.contains("memorydiagnostics")
            || low.contains("processor-power")
            || low.contains("\"eventlog\"")
            || low.contains("\"disk\"")
            || low.contains("nvme")
            || low.contains("storahci"))
        {
            continue;
        }
        match serde_json::from_str::<KeyEvent>(t) {
            Ok(k) => {
                let e = Ev::from_key(k);
                if wanted(&e.prov, e.id) {
                    if l.events.len() >= MAX_EVENTS {
                        l.capped = true;
                        break;
                    }
                    l.events.push(e);
                }
            }
            Err(_) => l.bad_lines += 1,
        }
    }
    l.events.sort_by_key(|e| e.time);
    l
}

/// Kernel-Processor-Power 37 ("speed of processor N is being limited by system firmware")
/// from the raw System.evtx. Bounded: files up to 256 MB, at most `budget` of parsing.
pub struct FirmwareThrottle {
    pub events: Vec<(Option<Timestamp>, String)>,
    pub scanned: bool,
    pub note: Option<String>,
}

pub fn scan_kpp37(a: &Archive, budget: Duration) -> FirmwareThrottle {
    let mut out = FirmwareThrottle {
        events: Vec::new(),
        scanned: false,
        note: None,
    };
    let rel = "events/raw/System.evtx";
    let Some(size) = a.size(rel) else {
        out.note = Some("events/raw/System.evtx not in the archive".into());
        return out;
    };
    if size > 256 << 20 {
        out.note = Some(format!("System.evtx is {} MB: not scanned", size >> 20));
        return out;
    }
    let path = a.path(rel);
    let res = std::panic::catch_unwind(|| {
        let mut found = Vec::new();
        let settings = evtx::ParserSettings::new().indent(false).num_threads(1);
        let Ok(p) = evtx::EvtxParser::from_path(&path) else {
            return (
                found,
                Some("System.evtx not readable by the evtx parser".to_string()),
            );
        };
        let mut p = p.with_configuration(settings);
        let start = Instant::now();
        let mut note = None;
        for (i, rec) in p.records().enumerate() {
            if i % 256 == 0 && start.elapsed() > budget {
                note = Some(format!(
                    "scan stopped after {}s (time budget)",
                    budget.as_secs()
                ));
                break;
            }
            let Ok(rec) = rec else { continue };
            let x = &rec.data;
            if !x.contains("Kernel-Processor-Power") {
                continue;
            }
            if !(x.contains(">37<") || x.contains(">37 <")) {
                continue;
            }
            let t = Timestamp::from_nanosecond(rec.timestamp.as_nanosecond()).ok();
            let num = |name: &str| -> Option<String> {
                let key = format!("Name=\"{name}\">");
                let p = x.find(&key)? + key.len();
                let rest = x.get(p..)?;
                Some(rest[..rest.find('<')?].trim().to_string())
            };
            let what = format!(
                "CPU {} (group {}): limited by firmware, {} s in reduced state",
                num("Number").unwrap_or_else(|| "?".into()),
                num("Group").unwrap_or_else(|| "?".into()),
                num("Duration")
                    .or_else(|| num("DurationInSeconds"))
                    .unwrap_or_else(|| "?".into())
            );
            found.push((t, what));
            if found.len() >= 10_000 {
                break;
            }
        }
        (found, note)
    });
    match res {
        Ok((ev, note)) => {
            out.events = ev;
            out.scanned = true;
            out.note = note;
        }
        Err(_) => out.note = Some("the evtx parser failed on System.evtx".into()),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    #[test]
    fn loads_and_filters() {
        let t = TempArchive::new("hw-events");
        t.put(
            KEY_EVENTS_JSONL,
            concat!(
                r#"{"time":"2026-12-01T10:00:00Z","channel":"System","provider":"Microsoft-Windows-WHEA-Logger","event_id":19,"level":"Warning","record_id":1,"computer":"PC","data":{"ApicId":"4"}}"#,
                "\n",
                r#"{"time":"2026-12-01T09:00:00Z","channel":"Application","provider":"Application Error","event_id":1000,"level":"Error","record_id":2,"computer":"PC"}"#,
                "\n",
                "garbage whea line\n",
                r#"{"time":"2026-12-01T08:00:00Z","channel":"System","provider":"Microsoft-Windows-Kernel-Power","event_id":41,"level":"Critical","record_id":3,"computer":"PC","data":{"BugcheckCode":"0"}}"#,
                "\n"
            ),
        );
        let l = load(&t.archive());
        assert!(l.present);
        assert_eq!(l.events.len(), 2);
        assert_eq!(l.bad_lines, 1);
        assert_eq!(l.events[0].prov, "kernel-power");
        assert_eq!(l.events[1].get("apicid"), Some("4"));
        let k = scan_kpp37(&t.archive(), Duration::from_secs(1));
        assert!(!k.scanned);
    }
}
