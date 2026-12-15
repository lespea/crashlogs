//! `SrtTrail.txt` (Startup Repair log): the data model of [`crate::model::SRT_SESSIONS_JSON`]
//! and its parser. Copying the log is the collector's (`crashlogs::collectors::boot`).

use serde::{Deserialize, Serialize};

/// `boot/srt_sessions.json` ([`SRT_SESSIONS_JSON`](crate::model::SRT_SESSIONS_JSON)): `SrtTrail.txt` (Startup Repair log)
/// parsed into sessions. JSON shape (every key always present; `null` when the file did not
/// say):
///
/// ```json
/// {
///   "last_successful_boot": "12/1/2026 8:14:22 PM (GMT)" | null,
///   "repair_attempts": 3 | null,
///   "sessions": [
///     {
///       "system_disk": "\\Device\\Harddisk0" | null,
///       "windows_dir": "E:\\WINDOWS" | null,
///       "autochk_run": "0" | null,
///       "root_cause_count": 1 | null,
///       "tests": [
///         {"name": "System disk test", "result": "Completed successfully", "error_code": "0x0" | null}
///       ],
///       "root_causes": ["Boot critical file e:\\windows\\system32\\drivers\\xyz.sys is corrupt."],
///       "repair_actions": [
///         {"name": "File repair", "result": "Failed", "error_code": "0x2" | null}
///       ]
///     }
///   ]
/// }
/// ```
///
/// - Strings are copied from the log as written (trimmed). `last_successful_boot` is the raw
///   text (locale-dependent date, usually `M/D/YYYY h:mm:ss AM (GMT)`); if the header appears
///   several times the last one wins.
/// - `result` is the text before `Error code =` with the trailing `.` removed (e.g.
///   `Completed successfully`, `Failed`); `error_code` is the text after it (`0x0`, `0x2`,
///   ...), `null` if the line had none.
/// - `root_causes` holds the text under each `Root cause found:` header (multi-line text
///   joined with single spaces); empty when none was found.
/// - Sessions are in file order (oldest first, so the last one is the most recent attempt).
/// - A truncated file yields the sessions/tests read so far; a test cut off before its
///   `Result:` line has `result: ""`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtTrail {
    pub last_successful_boot: Option<String>,
    pub repair_attempts: Option<u32>,
    pub sessions: Vec<SrtSession>,
}

/// One `Session details` block of [`SrtTrail`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtSession {
    pub system_disk: Option<String>,
    pub windows_dir: Option<String>,
    pub autochk_run: Option<String>,
    pub root_cause_count: Option<u32>,
    pub tests: Vec<SrtStep>,
    pub root_causes: Vec<String>,
    pub repair_actions: Vec<SrtStep>,
}

/// A `Test Performed` or `Repair action` entry of an [`SrtSession`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SrtStep {
    pub name: String,
    pub result: String,
    pub error_code: Option<String>,
}

impl SrtStep {
    /// `Completed successfully` (any case) counts as success; anything else does not.
    pub fn succeeded(&self) -> bool {
        self.result
            .to_ascii_lowercase()
            .starts_with("completed successfully")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrtState {
    None,
    Test,
    Repair,
    RootCause,
}

/// `Key: value` / `Key = value` with a case-insensitive key; returns the trimmed value.
/// The key must be followed by optional spaces and then `:` or `=` (or the end of line).
///
/// Char-safe on any input: `split_at_checked` returns `None` instead of panicking when
/// `key.len()` lands inside a multi-byte character (localized or mis-decoded logs).
fn srt_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let (head, rest) = line.split_at_checked(key.len())?;
    if !head.eq_ignore_ascii_case(key) {
        return None;
    }
    let rest = rest.trim_start();
    if rest.is_empty() {
        return Some("");
    }
    let rest = rest.strip_prefix([':', '='])?;
    Some(rest.trim())
}

/// Byte range of the first ASCII-case-insensitive occurrence of the ASCII `needle` in
/// `hay`. Both ends are char boundaries of `hay` (the match is ASCII-only).
fn find_ascii_ci(hay: &str, needle: &str) -> Option<(usize, usize)> {
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    (0..=h.len() - n.len())
        .find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
        .map(|i| (i, i + n.len()))
}

/// `Completed successfully. Error code =  0x0` → (`Completed successfully`, `Some("0x0")`).
fn split_result(v: &str) -> (String, Option<String>) {
    let parts = find_ascii_ci(v, "error code").and_then(|(s, e)| Some((v.get(..s)?, v.get(e..)?)));
    match parts {
        Some((before, after)) => {
            let result = before.trim().trim_end_matches(['.', ',', ';']).trim();
            let code = after.trim_start().trim_start_matches([':', '=']).trim();
            (
                result.to_string(),
                (!code.is_empty()).then(|| code.to_string()),
            )
        }
        None => (v.trim().trim_end_matches('.').trim().to_string(), None),
    }
}

/// Parse SrtTrail.txt text (already decoded, see [`decode_text`](crate::text::decode_text)). Never fails: unknown
/// lines are ignored, truncated input yields what was read so far.
pub fn parse_srt_trail(text: &str) -> SrtTrail {
    let mut out = SrtTrail::default();
    let mut state = SrtState::None;
    let mut root_buf: Vec<String> = Vec::new();

    fn session(out: &mut SrtTrail) -> &mut SrtSession {
        if out.sessions.is_empty() {
            out.sessions.push(SrtSession::default());
        }
        let last = out.sessions.len() - 1;
        &mut out.sessions[last]
    }
    fn flush_root(out: &mut SrtTrail, buf: &mut Vec<String>) {
        if !buf.is_empty() {
            let text = buf.join(" ");
            buf.clear();
            session(out).root_causes.push(text);
        }
    }

    for raw in text.lines() {
        let line = raw.trim_matches(|c: char| c.is_whitespace() || c == '\0' || c == '\u{feff}');
        if line.is_empty() {
            if state == SrtState::RootCause && !root_buf.is_empty() {
                flush_root(&mut out, &mut root_buf);
                state = SrtState::None;
            }
            continue;
        }
        if line.chars().all(|c| c == '-' || c == '=') {
            continue;
        }

        // Headers (checked first so they also end a root-cause block).
        if let Some(v) = srt_field(line, "Last successful boot time") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            if !v.is_empty() {
                out.last_successful_boot = Some(v.to_string());
            }
            continue;
        }
        if let Some(v) = srt_field(line, "Number of repair attempts") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            if let Ok(n) = v.parse() {
                out.repair_attempts = Some(n);
            }
            continue;
        }
        if line.eq_ignore_ascii_case("Startup Repair diagnosis and repair log") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            continue;
        }
        if srt_field(line, "Session details").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            out.sessions.push(SrtSession::default());
            continue;
        }
        if let Some(v) = srt_field(line, "System Disk") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).system_disk = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "Windows directory") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).windows_dir = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "AutoChk Run") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).autochk_run = (!v.is_empty()).then(|| v.to_string());
            continue;
        }
        if let Some(v) = srt_field(line, "Number of root causes") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::None;
            session(&mut out).root_cause_count = v.parse().ok();
            continue;
        }
        if srt_field(line, "Test Performed").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::Test;
            session(&mut out).tests.push(SrtStep::default());
            continue;
        }
        if srt_field(line, "Root cause found").is_some() {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::RootCause;
            session(&mut out);
            continue;
        }
        if let Some(v) = srt_field(line, "Repair action") {
            flush_root(&mut out, &mut root_buf);
            state = SrtState::Repair;
            session(&mut out).repair_actions.push(SrtStep {
                name: v.to_string(),
                ..SrtStep::default()
            });
            continue;
        }
        if srt_field(line, "Time taken").is_some() {
            continue;
        }
        if state != SrtState::RootCause {
            if let Some(v) = srt_field(line, "Name") {
                let s = session(&mut out);
                // A `Name:` without a preceding `Test Performed:` (file cut at the top)
                // or a second one for the same test starts a new test.
                match s.tests.last_mut() {
                    Some(t) if state == SrtState::Test && t.name.is_empty() => {
                        t.name = v.to_string()
                    }
                    _ => s.tests.push(SrtStep {
                        name: v.to_string(),
                        ..SrtStep::default()
                    }),
                }
                state = SrtState::Test;
                continue;
            }
            if let Some(v) = srt_field(line, "Result") {
                let (result, code) = split_result(v);
                let s = session(&mut out);
                let step = match state {
                    SrtState::Repair => s.repair_actions.last_mut(),
                    _ => s.tests.last_mut(),
                };
                if let Some(step) = step {
                    step.result = result;
                    step.error_code = code;
                }
                continue;
            }
        }
        if state == SrtState::RootCause {
            root_buf.push(line.to_string());
        }
    }
    flush_root(&mut out, &mut root_buf);
    for s in &mut out.sessions {
        s.tests
            .retain(|t| !(t.name.is_empty() && t.result.is_empty()));
    }
    out
}

/// One-line summary of a parsed SrtTrail for the manifest notes.
pub fn srt_summary(t: &SrtTrail) -> String {
    let mut s = format!(
        "SrtTrail: {} session(s), repair attempts {}, last successful boot {}",
        t.sessions.len(),
        t.repair_attempts
            .map(|n| n.to_string())
            .unwrap_or_else(|| "?".into()),
        t.last_successful_boot.as_deref().unwrap_or("?")
    );
    if let Some(last) = t.sessions.last() {
        if last.root_causes.is_empty() {
            s.push_str("; latest session: no root cause found");
        } else {
            s.push_str(&format!(
                "; latest root cause: {}",
                last.root_causes.join(" | ")
            ));
        }
        let failed: Vec<String> = last
            .tests
            .iter()
            .filter(|t| !t.result.is_empty() && !t.succeeded())
            .map(|t| {
                format!(
                    "{} ({}{})",
                    t.name,
                    t.result,
                    t.error_code
                        .as_deref()
                        .map(|c| format!(" {c}"))
                        .unwrap_or_default()
                )
            })
            .collect();
        if !failed.is_empty() {
            s.push_str(&format!("; failed tests: {}", failed.join(", ")));
        }
        for a in &last.repair_actions {
            s.push_str(&format!(
                "; repair '{}': {}{}",
                a.name,
                a.result,
                a.error_code
                    .as_deref()
                    .map(|c| format!(" {c}"))
                    .unwrap_or_default()
            ));
        }
    }
    s
}

/// Sample logs for tests (this crate's and the collector's).
#[doc(hidden)]
pub mod samples {
    pub const SESSION_HEADER: &str = "Startup Repair diagnosis and repair log
---------------------------
Last successful boot time: 12/1/2026 8:14:22 PM (GMT)
Number of repair attempts: 3
";

    pub const SESSION_1: &str = "
Session details
---------------------------
System Disk = \\Device\\Harddisk0
Windows directory = E:\\WINDOWS
AutoChk Run = 0
Number of root causes = 1

Test Performed:
---------------------------
Name: Check for updates
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: System disk test
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Disk failure diagnosis
Result: Completed successfully. Error code =  0x0
Time taken = 15 ms

Test Performed:
---------------------------
Name: Boot manager diagnosis
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Registry hives test
Result: Failed. Error code =  0x490
Time taken = 47 ms

Root cause found:
---------------------------
Boot critical file e:\\windows\\system32\\drivers\\xyz.sys is corrupt.

Repair action: File repair
Result: Failed. Error code =  0x2
Time taken = 7656 ms

---------------------------
---------------------------
";

    pub const SESSION_2_NO_ROOT: &str = "Session details
---------------------------
System Disk = \\Device\\Harddisk0
Windows directory = E:\\WINDOWS
AutoChk Run = 0
Number of root causes = 0

Test Performed:
---------------------------
Name: Check for pending package install
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

Test Performed:
---------------------------
Name: Setup state check
Result: Completed successfully. Error code =  0x0
Time taken = 0 ms

---------------------------
---------------------------
";

    pub const SESSION_3_TWO_ROOTS: &str = "Session details
---------------------------
System Disk = \\Device\\Harddisk1
Windows directory = E:\\WINDOWS
AutoChk Run = 1
Number of root causes = 2

Test Performed:
---------------------------
Name: Volume content check
Result: Completed successfully. Error code =  0x0
Time taken = 3 ms

Root cause found:
---------------------------
A patch is preventing the system from starting.

Repair action: Uninstall latest cumulative update
Result: Failed. Error code =  0x1f
Time taken = 1203 ms

Root cause found:
---------------------------
Startup Repair has tried several times but still cannot determine the cause of the problem.

---------------------------
---------------------------
";

    pub fn multi() -> String {
        format!("{SESSION_HEADER}{SESSION_1}{SESSION_2_NO_ROOT}{SESSION_3_TWO_ROOTS}")
    }

    pub fn utf16le_bom(s: &str) -> Vec<u8> {
        let mut b = vec![0xFF, 0xFE];
        b.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        b
    }
}

#[cfg(test)]
mod tests {
    use super::samples::*;
    use super::*;
    use crate::text::decode_text;

    #[test]
    fn parses_multi_session() {
        let t = parse_srt_trail(&multi());
        assert_eq!(
            t.last_successful_boot.as_deref(),
            Some("12/1/2026 8:14:22 PM (GMT)")
        );
        assert_eq!(t.repair_attempts, Some(3));
        assert_eq!(t.sessions.len(), 3, "{t:#?}");

        let s1 = &t.sessions[0];
        assert_eq!(s1.system_disk.as_deref(), Some(r"\Device\Harddisk0"));
        assert_eq!(s1.windows_dir.as_deref(), Some(r"E:\WINDOWS"));
        assert_eq!(s1.autochk_run.as_deref(), Some("0"));
        assert_eq!(s1.root_cause_count, Some(1));
        assert_eq!(s1.tests.len(), 5);
        assert_eq!(
            s1.tests[0],
            SrtStep {
                name: "Check for updates".into(),
                result: "Completed successfully".into(),
                error_code: Some("0x0".into()),
            }
        );
        assert!(s1.tests[0].succeeded());
        assert_eq!(s1.tests[4].name, "Registry hives test");
        assert_eq!(s1.tests[4].result, "Failed");
        assert_eq!(s1.tests[4].error_code.as_deref(), Some("0x490"));
        assert!(!s1.tests[4].succeeded());
        assert_eq!(
            s1.root_causes,
            vec![r"Boot critical file e:\windows\system32\drivers\xyz.sys is corrupt.".to_string()]
        );
        assert_eq!(
            s1.repair_actions,
            vec![SrtStep {
                name: "File repair".into(),
                result: "Failed".into(),
                error_code: Some("0x2".into()),
            }]
        );

        let s2 = &t.sessions[1];
        assert_eq!(s2.root_cause_count, Some(0));
        assert!(s2.root_causes.is_empty());
        assert!(s2.repair_actions.is_empty());
        assert_eq!(s2.tests.len(), 2);

        let s3 = &t.sessions[2];
        assert_eq!(s3.system_disk.as_deref(), Some(r"\Device\Harddisk1"));
        assert_eq!(s3.autochk_run.as_deref(), Some("1"));
        assert_eq!(s3.root_causes.len(), 2);
        assert_eq!(
            s3.root_causes[0],
            "A patch is preventing the system from starting."
        );
        assert!(s3.root_causes[1].starts_with("Startup Repair has tried several times"));
        assert_eq!(s3.repair_actions.len(), 1);
        assert_eq!(s3.repair_actions[0].error_code.as_deref(), Some("0x1f"));

        let summary = srt_summary(&t);
        assert!(summary.contains("3 session(s)"), "{summary}");
        assert!(summary.contains("A patch is preventing"), "{summary}");
    }

    #[test]
    fn utf16le_with_bom_and_crlf() {
        let text = multi().replace('\n', "\r\n");
        let bytes = utf16le_bom(&text);
        let t = parse_srt_trail(&decode_text(&bytes));
        assert_eq!(t, parse_srt_trail(&multi()));
        assert_eq!(t.sessions.len(), 3);
        // UTF-16LE without BOM is detected too.
        let t2 = parse_srt_trail(&decode_text(&bytes[2..]));
        assert_eq!(t2, t);
    }

    #[test]
    fn crlf_utf8() {
        let text = format!("{SESSION_HEADER}{SESSION_1}").replace('\n', "\r\n");
        let t = parse_srt_trail(&text);
        assert_eq!(t.sessions.len(), 1);
        assert_eq!(t.sessions[0].windows_dir.as_deref(), Some(r"E:\WINDOWS"));
        assert_eq!(t.sessions[0].tests[1].error_code.as_deref(), Some("0x0"));
        assert!(!t.sessions[0].root_causes[0].contains('\r'));
    }

    #[test]
    fn no_root_cause() {
        let t = parse_srt_trail(&format!("{SESSION_HEADER}\n{SESSION_2_NO_ROOT}"));
        assert_eq!(t.sessions.len(), 1);
        assert!(t.sessions[0].root_causes.is_empty());
        assert!(srt_summary(&t).contains("no root cause found"));
    }

    #[test]
    fn truncated() {
        let full = multi();
        // Cut in the middle of session 1's fifth test result line.
        let cut = full.find("Result: Failed. Error code =  0x490").unwrap() + "Result: Fa".len();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(t.sessions.len(), 1);
        let s = &t.sessions[0];
        assert_eq!(s.tests.len(), 5);
        assert_eq!(s.tests[4].name, "Registry hives test");
        assert_eq!(s.tests[4].result, "Fa");
        assert_eq!(s.tests[4].error_code, None);
        assert!(s.root_causes.is_empty());

        // Cut right after a "Test Performed:" header: the empty test is dropped.
        let cut = full.find("Name: Boot manager diagnosis").unwrap();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(t.sessions[0].tests.len(), 3);

        // Cut inside a root cause, with no trailing newline.
        let cut = full.find("xyz.sys").unwrap();
        let t = parse_srt_trail(&full[..cut]);
        assert_eq!(
            t.sessions[0].root_causes,
            vec![r"Boot critical file e:\windows\system32\drivers\".to_string()]
        );

        // Starts mid-session (head cut off): an implicit session is created.
        let start = full.find("Name: System disk test").unwrap();
        let t = parse_srt_trail(&full[start..]);
        assert!(t.last_successful_boot.is_none());
        assert_eq!(t.sessions.len(), 3);
        assert_eq!(t.sessions[0].tests[0].name, "System disk test");

        // Garbage / empty input.
        assert_eq!(parse_srt_trail(""), SrtTrail::default());
        assert!(parse_srt_trail("\0\0\u{fffd}junk").sessions.is_empty());
    }

    #[test]
    fn json_shape() {
        let t = parse_srt_trail(&multi());
        let v = serde_json::to_value(&t).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["last_successful_boot", "repair_attempts", "sessions"]
        );
        let s = &v["sessions"][0];
        let mut skeys: Vec<&String> = s.as_object().unwrap().keys().collect();
        skeys.sort();
        assert_eq!(
            skeys,
            [
                "autochk_run",
                "repair_actions",
                "root_cause_count",
                "root_causes",
                "system_disk",
                "tests",
                "windows_dir"
            ]
        );
        assert_eq!(s["root_cause_count"], 1);
        assert_eq!(s["tests"][0]["error_code"], "0x0");
        assert!(
            v["sessions"][1]["root_causes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let empty = serde_json::to_value(SrtTrail::default()).unwrap();
        assert!(empty["last_successful_boot"].is_null());
        assert!(empty["repair_attempts"].is_null());
        // Round trip.
        let back: SrtTrail = serde_json::from_value(v).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn helpers() {
        assert_eq!(srt_field("Name: X", "Name"), Some("X"));
        assert_eq!(srt_field("name : X", "Name"), Some("X"));
        assert_eq!(
            srt_field("Number of root causes = 2", "Number of root causes"),
            Some("2")
        );
        assert_eq!(srt_field("Names: X", "Name"), None);
        assert_eq!(srt_field("Number: X", "Name"), None);
        assert_eq!(
            split_result("Completed successfully. Error code =  0x0"),
            ("Completed successfully".into(), Some("0x0".into()))
        );
        assert_eq!(split_result("Failed."), ("Failed".into(), None));
    }

    /// Tiny deterministic PRNG for the fuzz-ish test (no extra dependency).
    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn parser_never_panics_on_garbage() {
        // Pieces of real syntax mixed with multi-byte characters that put key-length byte
        // offsets inside a character (é, ß, İ, CJK, emoji, BOM, NUL, U+FFFD).
        const PIECES: &[&str] = &[
            "Name",
            "Nam",
            "Result",
            "Error code",
            "error code =",
            "ERROR CODE",
            "Root cause found",
            "Repair action",
            "Test Performed",
            "Session details",
            "System Disk",
            "Windows directory",
            "AutoChk Run",
            "Number of root causes",
            "Number of repair attempts",
            "Last successful boot time",
            "Time taken",
            ":",
            "=",
            " ",
            "  ",
            "\n",
            "\r\n",
            "\r",
            "-----",
            "0x0",
            "0x490",
            ".",
            "é",
            "É",
            "ß",
            "İ",
            "ı",
            "漢字",
            "😀",
            "\u{feff}",
            "\0",
            "\u{fffd}",
            "Ergebnis: Fehler. Fehlercode = 0x2",
            "Résultat : Échec. Code d'erreur = 0x2",
            "Namé",
            "Nämé: x",
            "Resultá",
            "Errör code",
            "Error codé = 0x1",
            "結果: 失敗",
        ];
        let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
        for _ in 0..3000 {
            let mut s = String::new();
            for _ in 0..rng.below(60) {
                s.push_str(PIECES[rng.below(PIECES.len())]);
            }
            let t = parse_srt_trail(&s);
            let _ = srt_summary(&t);
            // Any prefix cut on a char boundary is also fine (truncated logs).
            let cut = s
                .char_indices()
                .map(|(i, _)| i)
                .nth(rng.below(s.len() + 1))
                .unwrap_or(s.len());
            let _ = parse_srt_trail(&s[..cut]);

            // Random bytes through decode_text (UTF-16 / UTF-8 / OEM paths) then the parser.
            let mut bytes: Vec<u8> = Vec::new();
            if rng.below(3) == 0 {
                bytes.extend([0xFF, 0xFE]);
            }
            for _ in 0..rng.below(200) {
                bytes.push(rng.next() as u8);
            }
            let _ = parse_srt_trail(&decode_text(&bytes));
        }

        // Key lengths landing mid-character must not panic.
        assert_eq!(srt_field("Nam\u{e9}x: 1", "Name"), None);
        assert_eq!(srt_field("N\u{e4}m\u{e9}: x", "Name"), None);
        assert_eq!(srt_field("Na\u{e9}", "Name"), None);
        assert_eq!(srt_field("漢", "Name"), None);
        assert_eq!(
            split_result("Échec. Error code = 0x2"),
            ("Échec".into(), Some("0x2".into()))
        );
        assert_eq!(
            split_result("ÉÉ error CODE: 0x5 ü"),
            ("ÉÉ".into(), Some("0x5 ü".into()))
        );
        assert_eq!(split_result("Errör codé"), ("Errör codé".into(), None));
        assert_eq!(find_ascii_ci("aé", "error code"), None);
        assert_eq!(find_ascii_ci("", ""), None);

        // A localized session still parses its ASCII keys; non-ASCII values are kept as-is.
        let t = parse_srt_trail(
            "Session details\nWindows directory = E:\\WINDOWS\\Ünïcødé\nTest Performed:\nName: Prüfung 漢字\nResult: Échec. Error code = 0x2\n",
        );
        assert_eq!(
            t.sessions[0].windows_dir.as_deref(),
            Some(r"E:\WINDOWS\Ünïcødé")
        );
        assert_eq!(t.sessions[0].tests[0].name, "Prüfung 漢字");
        assert_eq!(t.sessions[0].tests[0].result, "Échec");
    }
}
