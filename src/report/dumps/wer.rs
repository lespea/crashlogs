//! WER `Report.wer` parser. The file is UTF-16LE (with BOM) `Key=Value` lines, e.g.
//! `EventType=APPCRASH`, `EventTime=<FILETIME as decimal>`, `Sig[0].Name=Application Name`,
//! `Sig[0].Value=game.exe`, `AppName=...`, `FriendlyEventName=...`. The signature names
//! depend on the event type (APPCRASH/BEX64: Application Name, Fault Module Name,
//! Exception Code, Exception Offset; BlueScreen/LiveKernelEvent: Code/BCCode,
//! Parameter 1..4), so fields are looked up by signature *name*.

use std::collections::BTreeMap;

use serde::Serialize;

use super::bytes::filetime;

#[derive(Debug, Clone, Serialize)]
pub struct WerReport {
    pub file: String,
    pub event_type: String,
    pub friendly: Option<String>,
    pub time: Option<jiff::Timestamp>,
    pub app: Option<String>,
    pub app_version: Option<String>,
    pub module: Option<String>,
    pub module_version: Option<String>,
    pub exception_code: Option<String>,
    pub exception_offset: Option<String>,
    /// Stop code for BlueScreen / LiveKernelEvent.
    pub bugcheck: Option<u32>,
    pub params: Vec<String>,
    /// All `Sig[n]` name → value pairs in order.
    pub signature: Vec<(String, String)>,
}

impl WerReport {
    pub fn is_kernel(&self) -> bool {
        let e = self.event_type.to_ascii_lowercase();
        e == "bluescreen" || e == "livekernelevent"
    }
    pub fn is_bluescreen(&self) -> bool {
        self.event_type.eq_ignore_ascii_case("BlueScreen")
    }
    pub fn is_crash(&self) -> bool {
        let e = self.event_type.to_ascii_lowercase();
        matches!(
            e.as_str(),
            "appcrash" | "bex" | "bex64" | "moappcrash" | "clr20r3" | "apphangb1" | "apphang"
        ) || e.contains("crash")
    }
}

/// Parse a decoded Report.wer text.
pub fn parse(file: &str, text: &str) -> Option<WerReport> {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    let mut sig_names: BTreeMap<u32, String> = BTreeMap::new();
    let mut sig_vals: BTreeMap<u32, String> = BTreeMap::new();
    for line in text.lines().take(10_000) {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim().to_string();
        if let Some(rest) = k.strip_prefix("Sig[")
            && let Some((idx, field)) = rest.split_once("].")
            && let Ok(i) = idx.parse::<u32>()
        {
            if field.eq_ignore_ascii_case("Name") {
                sig_names.insert(i, v);
            } else if field.eq_ignore_ascii_case("Value") {
                sig_vals.insert(i, v);
            }
            continue;
        }
        kv.entry(k.to_ascii_lowercase()).or_insert(v);
    }
    let event_type = kv.get("eventtype")?.clone();
    let signature: Vec<(String, String)> = sig_vals
        .iter()
        .map(|(i, v)| (sig_names.get(i).cloned().unwrap_or_default(), v.clone()))
        .collect();
    let sig = |names: &[&str]| -> Option<String> {
        signature
            .iter()
            .find(|(n, _)| names.iter().any(|x| n.eq_ignore_ascii_case(x)))
            .map(|(_, v)| v.clone())
            .filter(|v| !v.is_empty())
    };
    let bugcheck = sig(&["Code", "BCCode", "BugcheckCode"]).and_then(|c| parse_hex(&c));
    let params: Vec<String> = (1..=4)
        .filter_map(|i| {
            sig(&[
                &format!("Parameter {i}"),
                &format!("BCP{i}"),
                &format!("Parameter{i}"),
            ])
        })
        .collect();
    Some(WerReport {
        file: file.to_string(),
        time: kv
            .get("eventtime")
            .and_then(|t| t.parse::<u64>().ok())
            .and_then(filetime),
        friendly: kv.get("friendlyeventname").cloned(),
        app: sig(&["Application Name", "AppName", "Faulting Application Name"])
            .or_else(|| kv.get("appname").cloned())
            .or_else(|| kv.get("nsappname").cloned()),
        app_version: sig(&["Application Version"]),
        module: sig(&["Fault Module Name", "Faulting Module Name", "Module Name"]),
        module_version: sig(&["Fault Module Version"]),
        exception_code: sig(&["Exception Code"]),
        exception_offset: sig(&["Exception Offset", "Fault Module Offset"]),
        bugcheck,
        params,
        event_type,
        signature,
    })
}

/// "1a", "0x1a", "0000001a" → 0x1A.
pub fn parse_hex(s: &str) -> Option<u32> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let s = s.split(|c: char| !c.is_ascii_hexdigit()).next()?;
    if s.is_empty() {
        return None;
    }
    // Stop codes in WER can be 64-bit wide ("000000000000001a").
    u64::from_str_radix(s, 16)
        .ok()
        .and_then(|v| u32::try_from(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appcrash() {
        let t = "Version=1\r\nEventType=APPCRASH\r\nEventTime=133800000000000000\r\n\
                 Sig[0].Name=Application Name\r\nSig[0].Value=game.exe\r\n\
                 Sig[3].Name=Fault Module Name\r\nSig[3].Value=nvwgf2umx.dll\r\n\
                 Sig[6].Name=Exception Code\r\nSig[6].Value=c0000005\r\n\
                 Sig[7].Name=Exception Offset\r\nSig[7].Value=0000000000123456\r\n\
                 FriendlyEventName=Stopped working\r\nAppName=Game\r\n";
        let r = parse("wer/ReportArchive/x/Report.wer", t).unwrap();
        assert_eq!(r.event_type, "APPCRASH");
        assert!(r.is_crash());
        assert!(!r.is_kernel());
        assert_eq!(r.app.as_deref(), Some("game.exe"));
        assert_eq!(r.module.as_deref(), Some("nvwgf2umx.dll"));
        assert_eq!(r.exception_code.as_deref(), Some("c0000005"));
        assert!(r.time.is_some());
    }

    #[test]
    fn bluescreen_and_live_kernel() {
        let t = "EventType=LiveKernelEvent\nSig[0].Name=Code\nSig[0].Value=141\n\
                 Sig[1].Name=Parameter 1\nSig[1].Value=ffffc1\n";
        let r = parse("f", t).unwrap();
        assert!(r.is_kernel());
        assert_eq!(r.bugcheck, Some(0x141));
        assert_eq!(r.params, vec!["ffffc1"]);
        let t = "EventType=BlueScreen\nSig[0].Name=BCCode\nSig[0].Value=0000001a\n";
        assert_eq!(parse("f", t).unwrap().bugcheck, Some(0x1A));
        assert_eq!(parse_hex("0x1000007e"), Some(0x1000007E));
        assert_eq!(parse_hex("000000000000001a"), Some(0x1A));
        assert_eq!(parse_hex("zz"), None);
        assert!(parse("f", "no event type\n=\n[]=").is_none());
        assert!(parse("f", "Sig[99999999999].Name=x\nEventType=x").is_some());
    }
}
