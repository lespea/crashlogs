//! Checks → `SUMMARY.txt` (human-readable, first file in the archive) + `summary.json`.
//!
//! The collector runs it after all collectors, isolated like one (scope "analysis"), through
//! [`summarize`]. Reads only staged files (paths in `crate::model`, plus a few defined below
//! until they move there) plus the run facts in [`Env`] (detection, manifest-so-far).
//!
//! Structure:
//! - [`Inputs::load`] reads every staged file through a closure (so tests can feed fixtures)
//!   into lenient typed inputs. Every input is `Result<T, String>`: `Err` carries the reason
//!   it is missing or malformed and turns into an `[??]` check, never a panic.
//! - [`Facts::build`] derives crash/hardware facts from the key events once.
//! - `check_*` functions are pure `(&Inputs, &Facts) -> CheckResult`.
//! - [`suspects`] ranks likely causes from the same facts (rules-based, conservative).
//! - [`render_text`] produces the ASCII SUMMARY.txt; the [`Summary`] itself is summary.json.
//!
//! Never fails: a panic becomes a SUMMARY.txt that says so ([`Summarized::panic`]).

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{self, AssertUnwindSafe};

use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::formats::hwinfo::HwinfoSummary;
use crate::formats::sensors::SamplerSummary;
use crate::formats::smbios::{MemoryDevice, SmbiosInfo, volts};
use crate::formats::stress::StressFile;
use crate::model::{self, Status as CollectorStatus};
use crate::text::decode_text;

pub use crate::model::{
    REAGENT_XML, REG_COMPUTER_NAME_JSON, SRT_SESSIONS_JSON, WER_INVENTORY_JSON,
};
/// Raw SrtTrail copy (fallback parse when srt_sessions.json is missing).
const SRT_TRAIL_TXT: &str = "logs/srt/SrtTrail.txt";

/// SUMMARY.txt wrap width.
const WIDTH: usize = 100;

// =============================================================================================
// Entry point
// =============================================================================================

/// What [`summarize`] produced.
pub struct Summarized {
    /// SUMMARY.txt (a short error text when the analysis panicked).
    pub text: String,
    /// summary.json; `None` when the analysis panicked.
    pub json: Option<Vec<u8>>,
    /// The panic message, when the analysis panicked.
    pub panic: Option<String>,
}

/// Run every check on the staged files (`read` gets a file by its archive-relative path) and
/// render SUMMARY.txt + summary.json. A panic in the analysis is caught and turned into a
/// short SUMMARY.txt that says so. `target_free` = free/total bytes of the target volume.
pub fn summarize(
    env: Env,
    read: &dyn Fn(&str) -> Option<Vec<u8>>,
    target_free: Option<(u64, u64)>,
) -> Summarized {
    let built = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut inputs = Inputs::load(env.clone(), read);
        inputs.target_free = target_free;
        analyze(&inputs)
    }));
    match built {
        Ok(summary) => Summarized {
            text: render_text(&summary),
            json: serde_json::to_vec_pretty(&summary).ok(),
            panic: None,
        },
        Err(p) => {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".into());
            Summarized {
                text: format!(
                    "CRASHLOGS SUMMARY - crashlogs {}\n\nANALYSIS INTERNAL ERROR: {}\nHost: {}\n\
                     Mode: {} ({})\nThe raw data is still in this archive.\n",
                    env.tool_version,
                    ascii(&msg),
                    ascii(&env.host),
                    ascii(&env.mode),
                    ascii(&env.mode_reason)
                ),
                json: None,
                panic: Some(msg),
            }
        }
    }
}

// =============================================================================================
// Result types (also the summary.json schema)
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Unknown,
    Warn,
    Bad,
}

impl CheckStatus {
    pub fn marker(self) -> &'static str {
        match self {
            CheckStatus::Ok => "[OK]",
            CheckStatus::Warn => "[WARN]",
            CheckStatus::Bad => "[BAD]",
            CheckStatus::Unknown => "[??]",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub id: &'static str,
    pub status: CheckStatus,
    pub title: String,
    pub evidence: Vec<String>,
    /// Part of this check's data was not readable without admin rights.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_admin: bool,
}

impl CheckResult {
    fn new(id: &'static str, status: CheckStatus, title: impl Into<String>) -> Self {
        CheckResult {
            id,
            status,
            title: title.into(),
            evidence: Vec::new(),
            needs_admin: false,
        }
    }
    /// Mark as limited by missing admin rights.
    fn admin(mut self, yes: bool) -> Self {
        self.needs_admin |= yes;
        self
    }
    fn unknown(id: &'static str, title: impl Into<String>, why: impl Into<String>) -> Self {
        CheckResult::new(id, CheckStatus::Unknown, title).ev(why)
    }
    fn ev(mut self, line: impl Into<String>) -> Self {
        self.evidence.push(line.into());
        self
    }
    fn push(&mut self, line: impl Into<String>) {
        self.evidence.push(line.into());
    }
    /// Raise the status (never lowers it).
    fn raise(&mut self, s: CheckStatus) {
        if s > self.status {
            self.status = s;
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub title: &'static str,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Suspect {
    pub rank: usize,
    pub score: u32,
    /// strong | moderate | weak
    pub strength: &'static str,
    pub title: String,
    /// One-line evidence formula, e.g. "WHEA 18 x12 + 0x124 x5".
    pub evidence: String,
    pub next_steps: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub ok: usize,
    pub warn: usize,
    pub bad: usize,
    pub unknown: usize,
    /// Checks whose data was partly unreadable without admin rights.
    pub admin_limited: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub tool: &'static str,
    pub version: String,
    pub generated: String,
    pub window_start: String,
    pub header: Env,
    pub counts: Counts,
    /// Computer name of the analysed Windows install (differs from `header.host` offline).
    pub target_host: Option<String>,
    pub data_gaps: Vec<String>,
    pub sections: Vec<Section>,
    pub top_suspects: Vec<Suspect>,
    pub suspect_notes: Vec<String>,
}

// =============================================================================================
// Environment (header) and inputs
// =============================================================================================

#[derive(Debug, Clone, Serialize)]
pub struct CollectorInfo {
    pub name: String,
    pub status: String,
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Env {
    pub tool_version: String,
    pub host: String,
    pub offline: bool,
    pub mode: String,
    pub mode_reason: String,
    pub detection_error: Option<String>,
    pub other_candidates: Vec<String>,
    pub elevated: bool,
    pub winpe: bool,
    pub days: u32,
    #[serde(skip)]
    pub now: Timestamp,
    #[serde(skip)]
    pub cutoff: Timestamp,
    pub collectors: Vec<CollectorInfo>,
}

/// Status name as used in summary.json.
pub fn collector_status_name(s: CollectorStatus) -> &'static str {
    match s {
        CollectorStatus::Ok => "ok",
        CollectorStatus::Warn => "warn",
        CollectorStatus::Fail => "fail",
        CollectorStatus::Skip => "skip",
        CollectorStatus::Timeout => "timeout",
    }
}

/// Collector display names (exact, as `runner::Collector::name` returns them).
const COLL_BOOT_FILES: &str = "Boot and Startup Repair";
const COLL_BOOT_CONFIG: &str = "Boot config (bcdedit, reagentc)";
const COLL_CRASH_DUMPS: &str = "Crash dumps";
const COLL_WER: &str = "Windows Error Reporting";

/// What the manifest says about one collector, for the files a check depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Coll {
    /// No collector of that name in the manifest.
    Absent,
    /// Ran ok, or warned only about things this check does not depend on.
    Clean,
    /// Failed / timed out / skipped, or warned about a path this check depends on.
    Problem { why: String, admin: bool },
}

/// State of the collector named exactly `name` (case-insensitive) as far as `topics` go: a
/// `warn` counts as clean unless one of its warnings mentions a topic (case-insensitive
/// substring, e.g. `"srt"`). `admin` is set when the problem looks like missing admin rights.
fn collector_health(env: &Env, name: &str, topics: &[&str]) -> Coll {
    let Some(c) = env
        .collectors
        .iter()
        .find(|c| c.name.trim().eq_ignore_ascii_case(name))
    else {
        return Coll::Absent;
    };
    let looks_admin = |s: &str| {
        let l = s.to_ascii_lowercase();
        l.contains("denied")
            || l.contains("admin")
            || l.contains("elevat")
            || l.contains("privilege")
    };
    match c.status.as_str() {
        "ok" => Coll::Clean,
        "warn" => {
            let hit = c.warnings.iter().find(|w| {
                let l = w.to_ascii_lowercase();
                topics.iter().any(|t| l.contains(&t.to_ascii_lowercase()))
            });
            match hit {
                None => Coll::Clean,
                Some(w) => Coll::Problem {
                    why: format!("collector \"{name}\" warned: {}", truncate(w, 220)),
                    admin: looks_admin(w) || !env.elevated,
                },
            }
        }
        other => {
            let err = c.error.as_deref().unwrap_or("");
            Coll::Problem {
                why: format!(
                    "collector \"{name}\" {}{}",
                    match other {
                        "fail" => "FAILED",
                        "timeout" => "TIMED OUT",
                        "skip" => "was skipped",
                        x => x,
                    },
                    if err.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", truncate(err, 200))
                    }
                ),
                admin: looks_admin(err),
            }
        }
    }
}

/// An input: the value, or why it is not available.
pub type In<T> = Result<T, String>;

/// One key event (lenient mirror of `model::KeyEvent`).
#[derive(Debug, Clone, Default)]
pub struct Ev {
    pub time: Option<Timestamp>,
    pub time_raw: String,
    pub channel: String,
    pub provider: String,
    pub id: u32,
    pub level: String,
    pub message: String,
    pub data: Vec<(String, String)>,
}

impl Ev {
    fn from_value(v: &Value) -> Ev {
        // Empty values are kept: unnamed data is positional (`Data0..`), and dropping an empty
        // one would not shift anything (we index by the key's number) but keeps `all_text`
        // and the raw view faithful.
        let data = match field(v, "data") {
            Some(Value::Object(m)) => m
                .iter()
                .map(|(k, v)| (k.clone(), val_str(v).unwrap_or_default()))
                .collect(),
            _ => Vec::new(),
        };
        let time_raw = gs(v, "time").unwrap_or_default();
        Ev {
            time: parse_time(&time_raw),
            time_raw,
            channel: gs(v, "channel").unwrap_or_default(),
            provider: gs(v, "provider").unwrap_or_default(),
            id: gu(v, "event_id").unwrap_or(0) as u32,
            level: gs(v, "level").unwrap_or_default(),
            message: field(v, "message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            data,
        }
    }

    /// Lowercase provider without the `Microsoft-Windows-` prefix.
    fn prov(&self) -> String {
        let p = self.provider.trim().to_ascii_lowercase();
        p.strip_prefix("microsoft-windows-")
            .map(str::to_string)
            .unwrap_or(p)
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .filter(|s| !s.trim().is_empty())
    }

    fn get_any(&self, keys: &[&str]) -> Option<&str> {
        keys.iter().find_map(|k| self.get(k))
    }

    /// Positional data as (0-based index, value): `DataN` → N, `paramN` → N-1 (param1 is the
    /// first), bare `N` → N. Indices come from the key's number, never from the order or
    /// count of the values, so an empty or missing value cannot shift the others. When both
    /// `Data*` and `param*` exist, `Data*` wins.
    fn positional_entries(&self) -> Vec<(usize, &str)> {
        let parse = |k: &str| -> Option<(u8, usize)> {
            let start = k.find(|c: char| c.is_ascii_digit())?;
            let (prefix, num) = k.split_at(start);
            if !num.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            let n: usize = num.parse().ok()?;
            match prefix.to_ascii_lowercase().as_str() {
                "data" => Some((0, n)),
                "param" => Some((1, n.checked_sub(1)?)),
                "" => Some((2, n)),
                _ => None,
            }
        };
        let mut v: Vec<(u8, usize, &str)> = self
            .data
            .iter()
            .filter_map(|(k, val)| parse(k).map(|(fam, n)| (fam, n, val.as_str())))
            .collect();
        let Some(best) = v.iter().map(|x| x.0).min() else {
            return Vec::new();
        };
        v.retain(|x| x.0 == best);
        v.sort_by_key(|x| x.1);
        v.into_iter().map(|x| (x.1, x.2)).collect()
    }

    /// Positional value number `idx` (0-based), non-empty.
    fn positional(&self, idx: usize) -> Option<&str> {
        self.positional_entries()
            .into_iter()
            .find(|x| x.0 == idx)
            .map(|x| x.1)
            .filter(|s| !s.trim().is_empty())
    }

    fn msg_after(&self, label: &str) -> Option<String> {
        after(&self.message, label)
    }

    /// Message plus all data values (for keyword searches).
    fn all_text(&self) -> String {
        let mut s = self.message.clone();
        for (_, v) in &self.data {
            s.push(' ');
            s.push_str(v);
        }
        s
    }

    fn is_error_level(&self) -> bool {
        matches!(
            self.level.trim().to_ascii_lowercase().as_str(),
            "error" | "critical" | "1" | "2"
        )
    }
}

/// Lenient mirror of `model::FileInventoryEntry`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct InvEntry {
    #[serde(deserialize_with = "de_string")]
    pub source: String,
    #[serde(deserialize_with = "de_opt_u64")]
    pub bytes: Option<u64>,
    #[serde(deserialize_with = "de_string")]
    pub modified: String,
    #[serde(deserialize_with = "de_opt_string")]
    pub copied_to: Option<String>,
    #[serde(deserialize_with = "de_string")]
    pub note: String,
}

impl InvEntry {
    fn file_name(&self) -> &str {
        basename(&self.source)
    }
    fn mtime(&self) -> Option<Timestamp> {
        parse_time(&self.modified)
    }
}

/// Lenient mirror of `model::ServiceEntry`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Svc {
    #[serde(deserialize_with = "de_string")]
    pub name: String,
    #[serde(deserialize_with = "de_string")]
    pub display_name: String,
    #[serde(deserialize_with = "de_string")]
    pub kind: String,
    #[serde(deserialize_with = "de_string")]
    pub start: String,
    #[serde(deserialize_with = "de_opt_string")]
    pub state: Option<String>,
    #[serde(deserialize_with = "de_string")]
    pub image_path: String,
    #[serde(deserialize_with = "de_opt_string")]
    pub binary: Option<String>,
    #[serde(deserialize_with = "de_string")]
    pub company: String,
    #[serde(deserialize_with = "de_string")]
    pub file_version: String,
    #[serde(deserialize_with = "de_string")]
    pub file_modified: String,
}

/// Lenient mirror of `model::InstalledProgram`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Prog {
    #[serde(deserialize_with = "de_string")]
    pub name: String,
    #[serde(deserialize_with = "de_string")]
    pub version: String,
    #[serde(deserialize_with = "de_string")]
    pub publisher: String,
    #[serde(deserialize_with = "de_string")]
    pub install_date: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SrtStep {
    #[serde(deserialize_with = "de_string")]
    pub name: String,
    #[serde(deserialize_with = "de_string")]
    pub result: String,
    #[serde(deserialize_with = "de_opt_string")]
    pub error_code: Option<String>,
}

impl SrtStep {
    fn failed(&self) -> bool {
        let r = self.result.to_ascii_lowercase();
        let code_bad = self
            .error_code
            .as_deref()
            .and_then(hex_or_dec)
            .is_some_and(|c| c != 0);
        code_bad || (!r.is_empty() && !r.contains("success"))
    }
    fn describe(&self) -> String {
        let mut s = self.name.clone();
        let code = self.error_code.as_deref().unwrap_or("");
        let result = self.result.trim().trim_end_matches('.');
        if !result.is_empty() {
            s.push_str(&format!(": {result}"));
        }
        if !code.is_empty() {
            s.push_str(&format!(" ({code}"));
            if let Some(m) = win32_error_meaning(code) {
                s.push_str(&format!(" = {m}"));
            }
            s.push(')');
        }
        s
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct SrtSession {
    #[serde(deserialize_with = "de_opt_string")]
    pub system_disk: Option<String>,
    #[serde(deserialize_with = "de_opt_string")]
    pub windows_dir: Option<String>,
    #[serde(deserialize_with = "de_opt_string")]
    pub autochk_run: Option<String>,
    #[serde(deserialize_with = "de_opt_u64")]
    pub root_cause_count: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub tests: Vec<SrtStep>,
    #[serde(deserialize_with = "de_strings")]
    pub root_causes: Vec<String>,
    #[serde(deserialize_with = "de_vec")]
    pub repair_actions: Vec<SrtStep>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct SrtLog {
    #[serde(deserialize_with = "de_opt_string")]
    pub last_successful_boot: Option<String>,
    #[serde(deserialize_with = "de_opt_u64")]
    pub repair_attempts: Option<u64>,
    #[serde(deserialize_with = "de_vec")]
    pub sessions: Vec<SrtSession>,
}

/// A change (update, driver, program) with its time.
#[derive(Debug, Clone)]
pub struct Change {
    pub time: Timestamp,
    /// Only the day is known (YYYYMMDD install dates).
    pub day_only: bool,
    /// Times are local, not UTC (setupapi.dev.log).
    pub local: bool,
    pub kind: &'static str,
    pub what: String,
    /// Lowercase `.sys`/`.inf` file names the install touched (setupapi sections only).
    pub refs: Vec<String>,
}

/// `Change::kind` of a kernel driver's binary mtime: a build/copy date, NOT an install time.
const KIND_DRIVER_FILE_DATE: &str = "driver file date (not install time)";
/// `Change::kind` of a setupapi.dev.log install section (a real install time).
const KIND_DEVICE_INSTALL: &str = "device install";

#[derive(Debug, Clone)]
pub struct Inputs {
    pub env: Env,
    pub events: In<Vec<Ev>>,
    pub events_malformed: usize,
    pub srt: In<SrtLog>,
    pub srt_source: String,
    pub srt_text_present: bool,
    pub bootstat: In<Vec<InvEntry>>,
    pub dumps: In<Vec<InvEntry>>,
    pub wer_dumps: In<Vec<InvEntry>>,
    pub pending_reboot: In<Map<String, Value>>,
    /// `system/smart.json`: one object per physical disk (see `collectors::smart`).
    pub smart: In<Vec<Value>>,
    pub crash_control: In<Map<String, Value>>,
    pub memory_management: In<Map<String, Value>>,
    pub bios_reg: In<Map<String, Value>>,
    pub os_reg: In<Map<String, Value>>,
    pub cim: BTreeMap<String, In<Vec<Value>>>,
    pub services: In<Vec<Svc>>,
    pub programs: In<Vec<Prog>>,
    pub hotfixes: In<Vec<Value>>,
    pub verifier: In<String>,
    pub bcdedit: In<String>,
    pub disk_scan: In<String>,
    pub reagentc: In<String>,
    pub reagent_xml: In<String>,
    pub device_installs: In<Vec<Change>>,
    /// (free, total) bytes of the target's system volume, measured by `run`.
    pub target_free: Option<(u64, u64)>,
    /// Computer name of the target install (registry/ComputerName.json), useful offline.
    pub target_host: Option<String>,
    /// system/smbios_memory.json (DIMM speeds and voltages from the raw SMBIOS table).
    pub smbios: In<SmbiosInfo>,
    /// system/hwinfo_summary.json (HWiNFO sensor logs the user saved).
    pub hwinfo: In<HwinfoSummary>,
    /// system/sensors_summary.json (background sampler during collection).
    pub sensors: In<SamplerSummary>,
    /// Earlier stability tests (`stress/`), newest first: (file name, parsed).
    pub stress: In<Vec<(String, StressFile)>>,
}

type Reader<'a> = &'a dyn Fn(&str) -> Option<Vec<u8>>;

struct Loader<'a> {
    env: &'a Env,
    read: Reader<'a>,
}

impl Loader<'_> {
    fn missing(&self, rel: &str, live_only: bool) -> String {
        if let Some(b) = (self.read)(&format!("{rel}.error.txt")) {
            let t = decode_text(&b);
            let first = t
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim();
            return format!(
                "collector error ({rel}.error.txt): {}",
                truncate(first, 160)
            );
        }
        if live_only && self.env.offline {
            format!(
                "not available offline ({rel} is live-only: CIM/PowerShell/tools of the running OS)"
            )
        } else {
            format!("{rel} not collected")
        }
    }

    fn text(&self, rel: &str, live_only: bool) -> In<String> {
        match (self.read)(rel) {
            Some(b) => Ok(decode_text(&b)),
            None => Err(self.missing(rel, live_only)),
        }
    }

    fn json(&self, rel: &str, live_only: bool) -> In<Value> {
        let t = self.text(rel, live_only)?;
        let t = t.trim().trim_start_matches('\u{feff}').trim();
        if t.is_empty() {
            return Err(format!("{rel} is empty"));
        }
        serde_json::from_str(t).map_err(|e| format!("{rel} is malformed JSON: {e}"))
    }

    fn array(&self, rel: &str, live_only: bool) -> In<Vec<Value>> {
        match self.json(rel, live_only)? {
            Value::Array(a) => Ok(a),
            Value::Null => Ok(Vec::new()),
            Value::Object(o) => Ok(vec![Value::Object(o)]),
            other => Err(format!(
                "{rel}: expected a JSON array, got {}",
                kind_of(&other)
            )),
        }
    }

    fn object(&self, rel: &str, live_only: bool) -> In<Map<String, Value>> {
        match self.json(rel, live_only)? {
            Value::Object(o) => Ok(o),
            Value::Array(a) if a.len() == 1 && a[0].is_object() => {
                Ok(a[0].as_object().cloned().unwrap_or_default())
            }
            other => Err(format!(
                "{rel}: expected a JSON object, got {}",
                kind_of(&other)
            )),
        }
    }

    /// A JSON file deserialized as `T` (both modes).
    fn parsed<T: DeserializeOwned>(&self, rel: &str) -> In<T> {
        serde_json::from_value(self.json(rel, false)?)
            .map_err(|e| format!("{rel} has an unexpected shape: {e}"))
    }

    fn typed<T: DeserializeOwned>(&self, rel: &str, live_only: bool) -> In<Vec<T>> {
        Ok(self
            .array(rel, live_only)?
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect())
    }
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

impl Inputs {
    /// Load every input through `read(rel) -> bytes`. Never fails.
    pub fn load(env: Env, read: Reader<'_>) -> Inputs {
        let ld = Loader { env: &env, read };
        let (events, events_malformed) = match ld.text(model::KEY_EVENTS_JSONL, false) {
            Ok(t) => {
                let (e, bad) = parse_events(&t);
                (Ok(e), bad)
            }
            Err(e) => (Err(e), 0),
        };

        let srt_text = ld.text(SRT_TRAIL_TXT, false).ok();
        let srt_text_present = srt_text.is_some();
        let (srt, srt_source) = match ld.json(SRT_SESSIONS_JSON, false) {
            Ok(v) => match serde_json::from_value::<SrtLog>(v) {
                Ok(s) => (Ok(s), SRT_SESSIONS_JSON.to_string()),
                Err(e) => (
                    Err(format!("{SRT_SESSIONS_JSON} has an unexpected shape: {e}")),
                    String::new(),
                ),
            },
            Err(why) => match &srt_text {
                Some(t) if !t.trim().is_empty() => (
                    Ok(parse_srt_text(t)),
                    format!("{SRT_TRAIL_TXT} (parsed here; {SRT_SESSIONS_JSON} missing)"),
                ),
                _ => (Err(why), String::new()),
            },
        };

        let mut cim = BTreeMap::new();
        for class in model::CIM_CLASSES {
            cim.insert(class.to_string(), ld.array(&model::cim_path(class), true));
        }

        let device_installs = ld
            .text(model::SETUPAPI_DEV_LOG, false)
            .map(|t| parse_setupapi(&t));

        let target_host = ld.object(REG_COMPUTER_NAME_JSON, false).ok().and_then(|m| {
            gs_any(
                &Value::Object(m),
                &["ComputerName", "Hostname", "NV Hostname"],
            )
        });

        Inputs {
            target_host,
            events,
            events_malformed,
            srt,
            srt_source,
            srt_text_present,
            bootstat: ld.typed(model::BOOTSTAT_JSON, false),
            dumps: ld.typed(model::DUMP_INVENTORY_JSON, false),
            wer_dumps: ld.typed(WER_INVENTORY_JSON, false),
            pending_reboot: ld.object(model::PENDING_REBOOT_JSON, false),
            smart: ld.array(model::SMART_JSON, false),
            crash_control: ld.object(model::REG_CRASH_CONTROL_JSON, false),
            memory_management: ld.object(model::REG_MEMORY_MANAGEMENT_JSON, false),
            bios_reg: ld.object(model::REG_BIOS_JSON, false),
            os_reg: ld.object(model::REG_OS_VERSION_JSON, false),
            cim,
            services: ld.typed(model::SERVICES_JSON, false),
            programs: ld.typed(model::INSTALLED_PROGRAMS_JSON, false),
            hotfixes: ld.array(model::HOTFIXES_JSON, false),
            verifier: ld.text(model::VERIFIER_TXT, true),
            bcdedit: ld.text(model::BCDEDIT_ENUM_ALL_TXT, false),
            disk_scan: ld.text(model::CHKDSK_SCAN_TXT, false),
            reagentc: ld.text(model::REAGENTC_INFO_TXT, false),
            reagent_xml: ld.text(REAGENT_XML, false),
            device_installs,
            target_free: None,
            smbios: ld.parsed(model::SMBIOS_MEMORY_JSON),
            hwinfo: ld.parsed(model::HWINFO_SUMMARY_JSON),
            sensors: ld.parsed(model::SENSORS_SUMMARY_JSON),
            stress: load_stress(&ld),
            env: env.clone(),
        }
    }

    fn cim(&self, class: &str) -> Result<&[Value], String> {
        match self.cim.get(class) {
            Some(Ok(v)) => Ok(v),
            Some(Err(e)) => Err(e.clone()),
            None => Err(format!("{class} not loaded")),
        }
    }

    /// Rows of a CIM class, or empty when missing.
    fn cim_rows(&self, class: &str) -> &[Value] {
        self.cim(class).unwrap_or(&[])
    }
}

/// `stress/index.json` (names, newest first) and the files it names.
fn load_stress(ld: &Loader<'_>) -> In<Vec<(String, StressFile)>> {
    let names: Vec<String> = serde_json::from_value(ld.json(model::STRESS_INDEX_JSON, false)?)
        .map_err(|e| format!("{} has an unexpected shape: {e}", model::STRESS_INDEX_JSON))?;
    Ok(names
        .into_iter()
        .filter_map(|n| {
            let t = ld.text(&format!("{}/{n}", model::STRESS_DIR), false).ok()?;
            Some((n, crate::formats::stress::parse(&t)))
        })
        .collect())
}

/// Parse key_events.jsonl; returns (events sorted by time, malformed line count).
pub fn parse_events(text: &str) -> (Vec<Ev>, usize) {
    let mut evs = Vec::new();
    let mut bad = 0;
    for line in text.lines() {
        let l = line.trim().trim_start_matches('\u{feff}');
        if l.is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(l) {
            Ok(v) if v.is_object() => evs.push(Ev::from_value(&v)),
            _ => bad += 1,
        }
    }
    evs.sort_by_key(|e| e.time);
    (evs, bad)
}

/// Minimal English SrtTrail.txt parser (fallback when boot.rs's srt_sessions.json is missing).
pub fn parse_srt_text(t: &str) -> SrtLog {
    let mut log = SrtLog::default();
    let mut cur: Option<SrtSession> = None;
    let mut pending: Option<(bool, String)> = None; // (is repair action, name)
    let mut in_root = false;
    let mut root_buf: Vec<String> = Vec::new();

    fn flush_root(cur: &mut Option<SrtSession>, buf: &mut Vec<String>) {
        if !buf.is_empty() {
            cur.get_or_insert_with(SrtSession::default)
                .root_causes
                .push(buf.join(" "));
            buf.clear();
        }
    }

    for raw in t.lines() {
        let l = raw.trim();
        let low = l.to_ascii_lowercase();
        if in_root {
            if l.starts_with("---") {
                continue;
            }
            if l.is_empty()
                || low.starts_with("repair action")
                || low.starts_with("session details")
            {
                if !(l.is_empty() && root_buf.is_empty()) {
                    flush_root(&mut cur, &mut root_buf);
                    in_root = false;
                }
                if l.is_empty() {
                    continue;
                }
            } else {
                root_buf.push(l.to_string());
                continue;
            }
        }
        if let Some(v) = kv(l, "Last successful boot time") {
            log.last_successful_boot = Some(v);
        } else if let Some(v) = kv(l, "Number of repair attempts") {
            log.repair_attempts = v.trim().parse().ok();
        } else if low.starts_with("session details") {
            if let Some(s) = cur.take() {
                log.sessions.push(s);
            }
            cur = Some(SrtSession::default());
        } else if let Some(v) = kv(l, "System Disk") {
            cur.get_or_insert_with(SrtSession::default).system_disk = Some(v);
        } else if let Some(v) = kv(l, "Windows directory") {
            cur.get_or_insert_with(SrtSession::default).windows_dir = Some(v);
        } else if let Some(v) = kv(l, "AutoChk Run") {
            cur.get_or_insert_with(SrtSession::default).autochk_run = Some(v);
        } else if let Some(v) = kv(l, "Number of root causes") {
            cur.get_or_insert_with(SrtSession::default).root_cause_count = v.trim().parse().ok();
        } else if low.starts_with("root cause found") {
            in_root = true;
        } else if let Some(v) = kv(l, "Repair action") {
            pending = Some((true, v));
        } else if let Some(v) = kv(l, "Name") {
            pending = Some((false, v));
        } else if let Some(v) = kv(l, "Result")
            && let Some((is_repair, name)) = pending.take()
        {
            let (result, code) = match v.to_ascii_lowercase().find("error code") {
                Some(p) => {
                    let code = v
                        .get(p + "error code".len()..)
                        .unwrap_or("")
                        .trim_start_matches([' ', '=', ':'])
                        .trim()
                        .to_string();
                    (
                        v.get(..p).unwrap_or("").trim().to_string(),
                        (!code.is_empty()).then_some(code),
                    )
                }
                None => (v.clone(), None),
            };
            let step = SrtStep {
                name,
                result,
                error_code: code,
            };
            let s = cur.get_or_insert_with(SrtSession::default);
            if is_repair {
                s.repair_actions.push(step);
            } else {
                s.tests.push(step);
            }
        }
    }
    flush_root(&mut cur, &mut root_buf);
    if let Some(s) = cur.take() {
        log.sessions.push(s);
    }
    log
}

/// `Key: value` / `Key = value` (case-insensitive key), value trimmed, non-empty.
fn kv(line: &str, key: &str) -> Option<String> {
    let low = line.to_ascii_lowercase();
    if !low.starts_with(&key.to_ascii_lowercase()) {
        return None;
    }
    let rest = line.get(key.len()..)?.trim_start();
    let rest = rest.strip_prefix(':').or_else(|| rest.strip_prefix('='))?;
    let v = rest.trim();
    (!v.is_empty()).then(|| v.to_string())
}

/// Device/driver installs from setupapi.dev.log (`>>>  [title]` + `>>>  Section start <time>`
/// ... `<<<  Section end`). Each install also records the `.sys`/`.inf` files its section
/// mentions (`flq: Copying '...\nvlddmkm.sys'`), so a driver can be matched to its real
/// install time instead of its binary's file date.
pub fn parse_setupapi(t: &str) -> Vec<Change> {
    const MAX_REFS: usize = 64;
    let mut out = Vec::new();
    let mut title: Option<String> = None;
    let mut cur: Option<Change> = None;
    for line in t.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix(">>>") {
            let rest = rest.trim();
            if let Some(h) = rest.strip_prefix('[') {
                out.extend(cur.take());
                let h = h.trim_end_matches(']').trim();
                let low = h.to_ascii_lowercase();
                title = (low.contains("install") && !low.contains("boot session"))
                    .then(|| h.to_string());
            } else if let Some(ts) = rest.strip_prefix("Section start")
                && let Some(h) = title.take()
                && let Some(time) = parse_time(ts.trim())
            {
                out.extend(cur.take());
                cur = Some(Change {
                    time,
                    day_only: false,
                    local: true,
                    kind: KIND_DEVICE_INSTALL,
                    what: h,
                    refs: Vec::new(),
                });
            }
        } else if l.starts_with("<<<") {
            if l.to_ascii_lowercase().contains("section end") {
                out.extend(cur.take());
            }
        } else if let Some(c) = cur.as_mut() {
            for tok in l.split(|ch: char| ch.is_whitespace() || "'\",;()[]".contains(ch)) {
                let name = basename(tok.trim_end_matches(['.', ':'])).to_ascii_lowercase();
                if (name.ends_with(".sys") || name.ends_with(".inf"))
                    && name.len() > 4
                    && c.refs.len() < MAX_REFS
                    && !c.refs.contains(&name)
                {
                    c.refs.push(name);
                }
            }
        }
    }
    out.extend(cur.take());
    out
}

/// Latest setupapi install whose section touched `file` (lowercase basename, e.g.
/// `nvlddmkm.sys`).
fn install_of<'a>(installs: &'a [Change], file: &str) -> Option<&'a Change> {
    installs
        .iter()
        .filter(|c| c.refs.iter().any(|r| r == file))
        .max_by_key(|c| c.time)
}

/// Lowercase basename of a driver's binary (`binary`, else `image_path`), if it is a `.sys`.
fn driver_file(s: &Svc) -> Option<String> {
    let p = s.binary.as_deref().unwrap_or(&s.image_path);
    let b = basename(p.trim().trim_matches('"')).to_ascii_lowercase();
    b.ends_with(".sys").then_some(b)
}

// =============================================================================================
// Derived facts
// =============================================================================================

#[derive(Debug, Clone, Serialize)]
pub struct Bsod {
    #[serde(skip)]
    pub time: Option<Timestamp>,
    pub code: u32,
    pub params: Vec<String>,
    pub source: &'static str,
    pub dump: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Kp41 {
    pub time: Option<Timestamp>,
    pub bugcheck: Option<u32>,
    pub power_button: bool,
    pub sleep: bool,
}

#[derive(Debug, Clone)]
pub struct AppCrash {
    pub time: Option<Timestamp>,
    pub app: String,
    pub module: String,
    pub exception: String,
}

#[derive(Debug, Clone)]
pub struct Whea {
    pub time: Option<Timestamp>,
    pub id: u32,
    pub fatal: bool,
    pub source: String,
    pub etype: Option<String>,
    pub component: Option<String>,
    pub apic: Option<String>,
    pub pcie: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Tev {
    pub time: Option<Timestamp>,
    pub provider: String,
    pub id: u32,
    pub what: String,
}

#[derive(Debug, Clone, Default)]
pub struct Facts {
    pub bsods: Vec<Bsod>,
    pub wer_bluescreen_dups: usize,
    /// WER BlueScreen reports dropped as re-sends of a crash already counted (same minidump).
    pub wer_bluescreen_resent: usize,
    /// Distinct crashes known only from WER re-sends whose minidump predates the window.
    pub wer_bluescreen_old: usize,
    pub kp41: Vec<Kp41>,
    pub e6008: Vec<Tev>,
    pub app_crashes: Vec<AppCrash>,
    pub app_hangs: Vec<Tev>,
    pub whea: Vec<Whea>,
    pub tdr: Vec<Tev>,
    pub disk_events: Vec<Tev>,
    pub volmgr: Vec<Tev>,
    /// (event, Some(true) = errors found, Some(false) = no errors, None = unknown)
    pub memdiag: Vec<(Tev, Option<bool>)>,
    pub thermal: Vec<Tev>,
    pub low_memory: Vec<Tev>,
    pub service_crashes: Vec<Tev>,
    pub pnp_load_failures: Vec<Tev>,
    pub chkdsk: Vec<Tev>,
    pub boots: usize,
    pub clean_restarts: usize,
    pub updates: Vec<Change>,
    pub first_crash: Option<Timestamp>,
    pub last_crash: Option<Timestamp>,
}

impl Facts {
    pub fn build(i: &Inputs) -> Facts {
        let mut f = Facts::default();
        let Ok(evs) = &i.events else { return f };
        let mut bug: Vec<Bsod> = Vec::new();
        let mut wer: Vec<Bsod> = Vec::new();
        for e in evs {
            let p = e.prov();
            let tev = |what: String| Tev {
                time: e.time,
                provider: e.provider.clone(),
                id: e.id,
                what,
            };
            match (p.as_str(), e.id) {
                ("wer-systemerrorreporting" | "bugcheck", 1001) => {
                    if let Some(b) = bsod_from_bugcheck(e) {
                        bug.push(b);
                    }
                }
                ("windows error reporting", 1001) => {
                    if let Some(b) = bsod_from_wer(e) {
                        wer.push(b);
                    }
                }
                ("kernel-power", 41) => f.kp41.push(kp41_from(e)),
                ("kernel-power", 125 | 137) => f.thermal.push(tev(short_text(e))),
                ("eventlog", 6008) => {
                    let when = [e.positional(1), e.positional(0)]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join(" ");
                    f.e6008.push(tev(when));
                }
                ("application error", 1000) => f.app_crashes.push(app_crash_from(e)),
                ("application hang", 1002) => {
                    let app = e
                        .get("AppName")
                        .map(str::to_string)
                        .or_else(|| e.positional(0).map(str::to_string))
                        .or_else(|| e.msg_after("The program"))
                        .unwrap_or_else(|| "?".into());
                    f.app_hangs.push(tev(app));
                }
                ("whea-logger", _) => f.whea.push(whea_from(e)),
                ("display", 4101) | ("nvlddmkm", _) | ("amdkmdag" | "amdkmdap" | "amdwddmg", _) => {
                    f.tdr.push(tev(short_text(e)))
                }
                ("ntfs", 98) if !ntfs98_is_problem(e) => {}
                ("disk", 7 | 51 | 153) | ("ntfs", 55 | 98 | 137) => {
                    f.disk_events.push(tev(device_of(e)))
                }
                ("volmgr", 45 | 46 | 161) => f.volmgr.push(tev(device_of(e))),
                ("memorydiagnostics-results", _) => {
                    f.memdiag.push((tev(short_text(e)), memdiag_result(e)));
                }
                ("resource-exhaustion-detector", 2004) => f.low_memory.push(tev(short_text(e))),
                ("service control manager", 7031 | 7034) => {
                    let name = e
                        .get("param1")
                        .map(str::to_string)
                        .or_else(|| e.positional(0).map(str::to_string))
                        .or_else(|| {
                            let m = &e.message;
                            let a = m.find("The ")? + 4;
                            let b = m.get(a..)?.find(" service")? + a;
                            Some(m.get(a..b)?.to_string())
                        })
                        .unwrap_or_else(|| "?".into());
                    f.service_crashes.push(tev(name));
                }
                ("kernel-pnp", 219) => {
                    let d = e
                        .get_any(&["DriverName", "Driver"])
                        .map(str::to_string)
                        .or_else(|| e.positional(1).map(str::to_string))
                        .or_else(|| {
                            e.msg_after("The driver")
                                .and_then(|s| s.split_whitespace().next().map(str::to_string))
                        })
                        .unwrap_or_else(|| "?".into());
                    f.pnp_load_failures.push(tev(d));
                }
                ("wininit" | "chkdsk", _) => f.chkdsk.push(tev(e.all_text())),
                ("kernel-general", 12) => f.boots += 1,
                ("user32", 1074) => f.clean_restarts += 1,
                ("windowsupdateclient", 19 | 20) => {
                    if let Some(t) = e.time {
                        let title = e
                            .get_any(&["updateTitle", "UpdateTitle"])
                            .map(str::to_string)
                            .or_else(|| e.positional(0).map(str::to_string))
                            .or_else(|| e.msg_after("following update:"))
                            .unwrap_or_else(|| "?".into());
                        let kind = if e.id == 19 {
                            "update installed"
                        } else {
                            "update FAILED"
                        };
                        f.updates.push(Change {
                            time: t,
                            day_only: false,
                            local: false,
                            kind,
                            what: title,
                            refs: Vec::new(),
                        });
                    }
                }
                ("servicing", 2) => {
                    if let Some(t) = e.time {
                        let pkg = e
                            .get_any(&["PackageIdentifier", "Package"])
                            .map(str::to_string)
                            .or_else(|| e.positional(0).map(str::to_string))
                            .unwrap_or_else(|| "?".into());
                        f.updates.push(Change {
                            time: t,
                            day_only: false,
                            local: false,
                            kind: "package state change",
                            what: pkg,
                            refs: Vec::new(),
                        });
                    }
                }
                _ => {
                    if e.channel.to_ascii_lowercase().contains("thermal") {
                        f.thermal.push(tev(short_text(e)));
                    }
                }
            }
        }

        // De-duplicate BSODs: BugCheck 1001 first, then WER BlueScreen, then Kernel-Power 41
        // codes without either (the dump was probably not written).
        const SAME_CRASH_SECS: i64 = 30 * 60;
        let (wer, resent, old) = collapse_wer_resends(wer, i.env.cutoff);
        f.wer_bluescreen_resent = resent;
        f.wer_bluescreen_old = old;
        let (bsods, dups) = merge_wer_bluescreens(bug, wer);
        let mut bsods = bsods;
        f.wer_bluescreen_dups = dups;
        for k in &f.kp41 {
            if let Some(c) = k.bugcheck
                && c != 0
                && !bsods
                    .iter()
                    .any(|b| b.code == c && near(b.time, k.time, SAME_CRASH_SECS))
            {
                bsods.push(Bsod {
                    time: k.time,
                    code: c,
                    params: Vec::new(),
                    source: "Kernel-Power 41",
                    dump: None,
                });
            }
        }
        bsods.sort_by_key(|b| b.time);
        f.bsods = bsods;

        let crash_times = f
            .bsods
            .iter()
            .map(|b| b.time)
            .chain(f.kp41.iter().map(|k| k.time))
            .chain(f.e6008.iter().map(|e| e.time))
            .flatten();
        for t in crash_times {
            f.first_crash = Some(f.first_crash.map_or(t, |x| x.min(t)));
            f.last_crash = Some(f.last_crash.map_or(t, |x| x.max(t)));
        }
        f
    }

    fn code_counts(&self) -> BTreeMap<u32, usize> {
        let mut m = BTreeMap::new();
        for b in &self.bsods {
            *m.entry(normalize_code(b.code)).or_insert(0) += 1;
        }
        m
    }

    fn whea_fatal(&self) -> usize {
        self.whea.iter().filter(|w| w.fatal).count()
    }
}

/// Windows Memory Diagnostic result: `Some(true)` = errors found, `Some(false)` = clean.
///
/// The event id decides (works offline where `message` is empty): 1101/1201 = "tested the
/// computer's memory and detected no errors", 1102/1202 = "detected hardware errors" (Error
/// level). 1201/1202 are the short System-log results, 1101/1102 the detailed ones. Microsoft
/// does not document the ids on learn.microsoft.com; the pairing is from the provider's
/// message table (relpost.exe) as reproduced by e.g. NinjaOne's "How to read Memory
/// Diagnostics Tool results" and Tom's Hardware/Microsoft Q&A threads quoting 1102 XML.
/// Unknown ids fall back to the message text.
fn memdiag_result(e: &Ev) -> Option<bool> {
    match e.id {
        1101 | 1201 => return Some(false),
        1102 | 1202 => return Some(true),
        _ => {}
    }
    let text = e.all_text().to_ascii_lowercase();
    if text.contains("no errors") {
        Some(false)
    } else if text.contains("detected hardware errors") || text.contains("detected errors") {
        Some(true)
    } else {
        None
    }
}

/// Ntfs 98 is usually Informational "volume ... is healthy. No action is needed.": only a
/// problem at Warning/Error level or when the text mentions corruption / a needed chkdsk.
fn ntfs98_is_problem(e: &Ev) -> bool {
    let text = e.all_text().to_ascii_lowercase();
    if text.contains("is healthy") {
        return false;
    }
    let lvl = e.level.trim().to_ascii_lowercase();
    e.is_error_level()
        || lvl == "warning"
        || lvl == "3"
        || ["corrupt", "chkdsk", "offline", "spot fix", "spotfix"]
            .iter()
            .any(|k| text.contains(k))
}

fn near(a: Option<Timestamp>, b: Option<Timestamp>, secs: i64) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => (a.as_second().saturating_sub(b.as_second())).abs() <= secs,
        _ => false,
    }
}

/// Bugcheck parameters as numbers (hex with or without `0x`; empty/garbage → `None`).
fn param_values(params: &[String]) -> Vec<Option<u64>> {
    params.iter().map(|p| hex_param(p)).collect()
}

/// Do two parameter lists describe the same crash? `None` when either side has no usable
/// parameters (then only time can decide). Compares the positions both sides know.
fn params_match(a: &[String], b: &[String]) -> Option<bool> {
    let (a, b) = (param_values(a), param_values(b));
    let mut compared = 0;
    for (x, y) in a.iter().zip(&b) {
        if let (Some(x), Some(y)) = (x, y) {
            if x != y {
                return Some(false);
            }
            compared += 1;
        }
    }
    (compared > 0).then_some(true)
}

/// Collapse WER BlueScreen re-sends. WER retries queued reports, so one crash can produce
/// dozens of BlueScreen events, days or months later. Reports naming the same minidump are one
/// crash (the earliest report is kept); a report whose minidump name dates the crash well
/// before the event is re-timed to that date, and dropped when that date is before `cutoff`.
/// Returns (reports, re-sends removed, distinct old crashes dropped).
fn collapse_wer_resends(wer: Vec<Bsod>, cutoff: Timestamp) -> (Vec<Bsod>, usize, usize) {
    let mut wer = wer;
    wer.sort_by_key(|b| b.time);
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut old: BTreeSet<String> = BTreeSet::new();
    let (mut out, mut resent) = (Vec::new(), 0);
    for mut w in wer {
        let key = w.dump.as_deref().map(|d| basename(d).to_ascii_lowercase());
        if let Some(k) = &key
            && (seen.contains(k) || old.contains(k))
        {
            resent += 1;
            continue;
        }
        if let (Some(d), Some(t)) = (w.dump.as_deref(), w.time)
            && let Some(crash) = minidump_name_time(d)
            && t.as_second().saturating_sub(crash.as_second()) > WER_RESEND_SECS
        {
            // The name's local date may be a day off UTC: drop only when clearly older.
            if add_secs(crash, 86_400) < cutoff {
                old.extend(key);
                continue;
            }
            w.time = Some(crash);
        }
        seen.extend(key);
        out.push(w);
    }
    (out, resent, old.len())
}

/// Merge WER BlueScreen reports into the BugCheck 1001 list. A WER report is the same crash
/// as an (unclaimed) BugCheck event with the same stop code when the parameters are
/// numerically equal; only when one side lacks parameters does time decide (within 6 h:
/// both are written at the next boot, which can be much later than the crash). Each
/// BugCheck absorbs at most one WER report. Returns (merged list, number of duplicates).
fn merge_wer_bluescreens(bug: Vec<Bsod>, wer: Vec<Bsod>) -> (Vec<Bsod>, usize) {
    const FALLBACK_SECS: i64 = 6 * 3600;
    // Sanity cap for parameter matches (boot loops can repeat identical parameters).
    const PARAM_MATCH_MAX_SECS: i64 = 3 * 86_400;
    let dist = |a: Option<Timestamp>, b: Option<Timestamp>| match (a, b) {
        (Some(a), Some(b)) => a.as_second().saturating_sub(b.as_second()).saturating_abs(),
        _ => i64::MAX,
    };
    let n_bug = bug.len();
    let mut claimed = vec![false; n_bug];
    let mut out = bug;
    let mut dups = 0;
    for w in wer {
        let same_code = |b: &Bsod| normalize_code(b.code) == normalize_code(w.code);
        let same_dump = |b: &Bsod| match (b.dump.as_deref(), w.dump.as_deref()) {
            (Some(x), Some(y)) => basename(x).eq_ignore_ascii_case(basename(y)),
            _ => false,
        };
        // 0) the same minidump file.
        let by_dump = (0..n_bug).find(|&k| !claimed[k] && same_dump(&out[k]));
        // 1) parameters equal (nearest in time if several).
        let by_params = (0..n_bug)
            .filter(|&k| !claimed[k] && same_code(&out[k]))
            .filter(|&k| params_match(&out[k].params, &w.params) == Some(true))
            .filter(|&k| {
                out[k].time.is_none()
                    || w.time.is_none()
                    || near(out[k].time, w.time, PARAM_MATCH_MAX_SECS)
            })
            .min_by_key(|&k| dist(out[k].time, w.time));
        // 2) no comparable parameters: nearest within the fallback window.
        let pick = by_dump.or(by_params).or_else(|| {
            (0..n_bug)
                .filter(|&k| !claimed[k] && same_code(&out[k]))
                .filter(|&k| params_match(&out[k].params, &w.params).is_none())
                .filter(|&k| near(out[k].time, w.time, FALLBACK_SECS))
                .min_by_key(|&k| dist(out[k].time, w.time))
        });
        match pick {
            Some(k) => {
                claimed[k] = true;
                dups += 1;
            }
            None => out.push(w),
        }
    }
    (out, dups)
}

fn short_text(e: &Ev) -> String {
    let m = e.message.trim();
    if !m.is_empty() {
        return truncate(m.lines().next().unwrap_or(""), 120);
    }
    let d = e
        .data
        .iter()
        .take(4)
        .map(|(k, v)| format!("{k}={}", truncate(v, 40)))
        .collect::<Vec<_>>()
        .join(" ");
    truncate(&d, 120)
}

/// `0x0000009f (0x1, 0x2, ...)` or `9f` → (code, params). Always hex.
pub fn parse_bugcheck_text(s: &str) -> Option<(u32, Vec<String>)> {
    let t = s.trim();
    let end = t.find([' ', '(', ',', '.']).unwrap_or(t.len());
    let tok = t.get(..end)?;
    let hex = strip_hex(tok).unwrap_or(tok);
    if hex.is_empty() {
        return None;
    }
    let code = u64::from_str_radix(hex, 16).ok()?;
    let params = match (t.find('('), t.find(')')) {
        (Some(a), Some(b)) if b > a => t
            .get(a + 1..b)
            .unwrap_or("")
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    let code = (code & 0xFFFF_FFFF) as u32;
    (code != 0).then_some((code, params))
}

fn bsod_from_bugcheck(e: &Ev) -> Option<Bsod> {
    let from_data = e
        .get_any(&["param1", "BugcheckCode"])
        .or_else(|| e.positional(0))
        .and_then(parse_bugcheck_text);
    let from_msg = || {
        let low = e.message.to_ascii_lowercase();
        let p = low.find("bugcheck was:")? + "bugcheck was:".len();
        parse_bugcheck_text(e.message.get(p..)?)
    };
    let (code, params) = from_data.or_else(from_msg)?;
    let dump = e
        .get("param2")
        .or_else(|| e.positional(1))
        .filter(|s| s.to_ascii_lowercase().contains(".dmp"))
        .map(str::to_string)
        .or_else(|| {
            let s = e.msg_after("dump was saved in")?;
            let end = s
                .to_ascii_lowercase()
                .find(".dmp")
                .map_or(s.len(), |p| p + 4);
            Some(s.get(..end)?.trim_end_matches('.').to_string())
        });
    Some(Bsod {
        time: e.time,
        code,
        params,
        source: "BugCheck 1001",
        dump,
    })
}

/// Stop code and parameters from the signature values of a WER BlueScreen report
/// (`p[0]` = P1, `p[1]` = P2, ...). Two layouts are in use:
/// - Windows 10/11: P1 = stop code, P2..P5 = parameters, P6 = OS version (`10_0_26200`),
///   P7 = service pack (`0_0`), P8 = product/suite (`768_1`).
/// - Older builds: P1 = OS version (`6.1.7601.2.1.0.256.1`), P2 = locale (`1033`),
///   P3 = stop code, P4..P7 = parameters.
///
/// Parameters stay aligned (a missing one is `""`) with trailing empties removed, so numeric
/// matching compares the right pairs.
pub fn wer_bluescreen_sig(p: &[&str]) -> Option<(u32, Vec<String>)> {
    let at = |i: usize| p.get(i).map_or("", |s| s.trim());
    let looks_version = |s: &str| s.contains('.') || s.contains('_');
    let p1 = at(0);
    let (code_at, params_at) = if looks_version(p1) {
        (2, 3..7)
    } else if !p1.is_empty() {
        (0, 1..5)
    } else if looks_version(at(5)) {
        // Modern layout with the stop code missing: nothing usable.
        return None;
    } else {
        (2, 3..7)
    };
    let (code, _) = parse_bugcheck_text(at(code_at))?;
    let mut params: Vec<String> = params_at.map(|i| at(i).to_string()).collect();
    while params.last().is_some_and(|s| s.is_empty()) {
        params.pop();
    }
    Some((code, params))
}

/// The first `.dmp` path in a WER "attached files" list (one path per line, `\\?\` prefixes
/// removed).
pub fn wer_attached_dump(s: &str) -> Option<String> {
    s.lines()
        .map(|l| l.trim().trim_start_matches(r"\\?\"))
        .find(|l| l.to_ascii_lowercase().ends_with(".dmp"))
        .map(str::to_string)
}

/// The crash date encoded in a Windows minidump name (`MMDDYY-NNNNN-NN.dmp`, local date).
pub fn minidump_name_date(path: &str) -> Option<jiff::civil::Date> {
    let b = basename(path).as_bytes();
    let d = |i: usize| -> Option<i8> {
        let c = *b.get(i)?;
        c.is_ascii_digit().then(|| (c - b'0') as i8)
    };
    if b.get(6) != Some(&b'-') {
        return None;
    }
    let two = |i: usize| Some(d(i)? * 10 + d(i + 1)?);
    jiff::civil::Date::new(2000 + i16::from(two(4)?), two(0)?, two(2)?).ok()
}

/// Noon UTC on the date in a minidump name: within about a day of the crash (the name uses the
/// local date and carries no time).
pub fn minidump_name_time(path: &str) -> Option<Timestamp> {
    minidump_name_date(path)?
        .at(12, 0, 0, 0)
        .in_tz("UTC")
        .ok()
        .map(|z| z.timestamp())
}

/// WER re-sends queued BlueScreen reports (sometimes dozens of times, days or months after the
/// crash). A report whose minidump name dates the crash more than this before the event is a
/// re-send of an old crash.
pub const WER_RESEND_SECS: i64 = 2 * 86_400;

fn bsod_from_wer(e: &Ev) -> Option<Bsod> {
    let is_bs = e
        .data
        .iter()
        .any(|(_, v)| v.trim().eq_ignore_ascii_case("BlueScreen"))
        || e.message.contains("BlueScreen");
    if !is_bs {
        return None;
    }
    // Index (by key number, not by order) of the positional value "BlueScreen".
    let idx = e
        .positional_entries()
        .into_iter()
        .find(|(_, v)| v.trim().eq_ignore_ascii_case("BlueScreen"))
        .map(|(n, _)| n);
    // WER 1001 data: named P1..P10, else positional (bucket, bucket type, event name,
    // response, cab id, P1..P10), else the message's "P1: ..." lines.
    let named = (1..=10).any(|k| e.get(&format!("P{k}")).is_some());
    let p: Vec<String> = (1..=8)
        .map(|k| {
            if named {
                e.get(&format!("P{k}")).unwrap_or("").to_string()
            } else if let Some(i) = idx {
                e.positional(i + 2 + k).unwrap_or("").to_string()
            } else {
                e.msg_after(&format!("P{k}:")).unwrap_or_default()
            }
        })
        .collect();
    let p: Vec<&str> = p.iter().map(String::as_str).collect();
    let (code, params) = wer_bluescreen_sig(&p)?;
    let dump = e
        .get("AttachedFiles")
        .and_then(wer_attached_dump)
        .or_else(|| {
            let low = e.message.to_ascii_lowercase();
            let at = low.find("attached files:")?;
            wer_attached_dump(e.message.get(at..)?)
        })
        .or_else(|| e.data.iter().find_map(|(_, v)| wer_attached_dump(v)));
    Some(Bsod {
        time: e.time,
        code,
        params,
        source: "WER BlueScreen",
        dump,
    })
}

fn kp41_from(e: &Ev) -> Kp41 {
    let num = |k: &str| e.get(k).and_then(hex_or_dec);
    Kp41 {
        time: e.time,
        bugcheck: num("BugcheckCode").map(|c| (c & 0xFFFF_FFFF) as u32),
        power_button: num("PowerButtonTimestamp").is_some_and(|v| v != 0),
        sleep: num("SleepInProgress").is_some_and(|v| v != 0),
    }
}

fn app_crash_from(e: &Ev) -> AppCrash {
    let pick = |name: &str, idx: usize, label: &str| {
        e.get(name)
            .map(str::to_string)
            .or_else(|| e.positional(idx).map(str::to_string))
            .or_else(|| e.msg_after(label))
            .unwrap_or_else(|| "?".into())
    };
    AppCrash {
        time: e.time,
        app: pick("AppName", 0, "Faulting application name"),
        module: pick("ModuleName", 3, "Faulting module name"),
        exception: pick("ExceptionCode", 6, "Exception code"),
    }
}

fn whea_from(e: &Ev) -> Whea {
    let source = e
        .get("ErrorSource")
        .map(|s| match hex_or_dec(s) {
            Some(n) => whea_source_name(n).to_string(),
            None => s.to_string(),
        })
        .or_else(|| e.msg_after("Error Source"))
        .unwrap_or_else(|| "?".into());
    let pcie = match (e.get("Bus"), e.get("Device"), e.get("Function")) {
        (Some(b), Some(d), Some(f)) => {
            let mut s = format!("PCI {b}:{d}.{f}");
            if let (Some(v), Some(dv)) = (e.get("VendorID"), e.get("DeviceID")) {
                s.push_str(&format!(" ven {v} dev {dv}"));
            }
            Some(s)
        }
        _ => e
            .msg_after("Bus:Device:Function")
            .map(|s| format!("PCI {s}")),
    };
    let fatal =
        matches!(e.id, 1 | 18 | 20 | 46) || (e.is_error_level() && !matches!(e.id, 17 | 19 | 47));
    Whea {
        time: e.time,
        id: e.id,
        fatal,
        source,
        etype: e
            .get("ErrorType")
            .map(str::to_string)
            .or_else(|| e.msg_after("Error Type")),
        component: e.msg_after("Component"),
        apic: e
            .get("ApicId")
            .map(str::to_string)
            .or_else(|| e.msg_after("Processor APIC ID")),
        pcie,
    }
}

fn device_of(e: &Ev) -> String {
    if let Some(d) = e.get_any(&["DriveName", "DeviceName", "VolumeName"]) {
        return d.to_string();
    }
    if let Some(d) = e.positional(0)
        && (d.starts_with('\\') || d.ends_with(':'))
    {
        return d.to_string();
    }
    let low = e.message.to_ascii_lowercase();
    if let Some(p) = low.find("\\device\\") {
        let rest = e.message.get(p..).unwrap_or("");
        let end = rest.find([',', ' ', '.']).unwrap_or(rest.len());
        return rest.get(..end).unwrap_or(rest).to_string();
    }
    if let Some(v) = e.msg_after("on volume")
        && let Some(tok) = v.split_whitespace().next()
    {
        return tok.to_string();
    }
    "?".into()
}

fn whea_source_name(n: u64) -> &'static str {
    match n {
        0 => "Machine Check Exception",
        1 => "Corrected Machine Check",
        2 => "Corrected Platform Error",
        3 => "NMI",
        4 => "PCI Express",
        5 => "Generic",
        6 => "INIT",
        7 => "BOOT",
        8 => "SCI Generic",
        12 => "Generic v2",
        13 => "SCI Generic v2",
        14 => "BMC",
        15 => "PMEM",
        16 => "Device Driver",
        _ => "other",
    }
}

fn whea_id_meaning(id: u32) -> &'static str {
    match id {
        1 => "fatal hardware error",
        17 => "corrected PCIe error",
        18 => "FATAL machine check (CPU)",
        19 => "corrected machine check (CPU/cache)",
        20 => "FATAL PCIe error",
        46 => "FATAL memory error",
        47 => "corrected memory error",
        _ => "hardware error event",
    }
}

// =============================================================================================
// Stop codes
// =============================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cat {
    Hw,
    Ram,
    Storage,
    Gpu,
    Driver,
    Boot,
    Verifier,
    Other,
}

pub struct StopCode {
    pub code: u32,
    pub name: &'static str,
    pub hint: &'static str,
    /// Primary category first.
    pub cats: &'static [Cat],
}

const fn sc(code: u32, name: &'static str, hint: &'static str, cats: &'static [Cat]) -> StopCode {
    StopCode {
        code,
        name,
        hint,
        cats,
    }
}

use Cat::{
    Boot as CB, Driver as CD, Gpu as CG, Hw as CH, Other as CO, Ram as CR, Storage as CS,
    Verifier as CV,
};

#[rustfmt::skip]
pub const STOP_CODES: &[StopCode] = &[
    sc(0x0A, "IRQL_NOT_LESS_OR_EQUAL", "driver touched invalid memory at high IRQL; bad driver, else RAM", &[CD, CR]),
    sc(0x19, "BAD_POOL_HEADER", "pool corruption by a driver (AV/filter drivers common); RAM less likely", &[CD, CR]),
    sc(0x1A, "MEMORY_MANAGEMENT", "RAM fault, XMP/EXPO instability, or memory-corrupting driver", &[CR, CD]),
    sc(0x1E, "KMODE_EXCEPTION_NOT_HANDLED", "kernel driver exception; driver named in dump; RAM/OC if random", &[CD, CR]),
    sc(0x24, "NTFS_FILE_SYSTEM", "NTFS corruption or failing disk; chkdsk /f, check SMART", &[CS]),
    sc(0x3B, "SYSTEM_SERVICE_EXCEPTION", "driver exception (GPU, AV, anti-cheat common); RAM if varied", &[CD, CR]),
    sc(0x3D, "INTERRUPT_EXCEPTION_NOT_HANDLED", "driver/hardware interrupt fault", &[CD]),
    sc(0x4E, "PFN_LIST_CORRUPT", "RAM fault or a driver corrupting page lists", &[CR, CD]),
    sc(0x50, "PAGE_FAULT_IN_NONPAGED_AREA", "bad driver/AV, or RAM; sometimes paging from a failing disk", &[CD, CR]),
    sc(0x6B, "PROCESS1_INITIALIZATION_FAILED", "corrupt system files at boot; sfc/dism offline, chkdsk", &[CB, CS]),
    sc(0x74, "BAD_SYSTEM_CONFIG_INFO", "SYSTEM registry hive or BCD corrupt", &[CB]),
    sc(0x77, "KERNEL_STACK_INPAGE_ERROR", "paging read failed: disk/cable/controller, or RAM", &[CS, CR]),
    sc(0x7A, "KERNEL_DATA_INPAGE_ERROR", "paging read failed: failing disk, SATA cable, controller (see param2)", &[CS, CR]),
    sc(0x7B, "INACCESSIBLE_BOOT_DEVICE", "boot disk unreadable: storage driver/controller mode (AHCI/RAID/VMD), disk, FS", &[CS, CB]),
    sc(0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "system thread exception in a driver (name in dump)", &[CD]),
    sc(0x7F, "UNEXPECTED_KERNEL_MODE_TRAP", "CPU trap: overclock/undervolt, RAM, CPU; or kernel stack overflow", &[CH, CR]),
    sc(0x80, "NMI_HARDWARE_FAILURE", "hardware NMI: RAM parity, PCIe card, chipset", &[CH]),
    sc(0x8E, "KERNEL_MODE_EXCEPTION_NOT_HANDLED", "driver bug or RAM", &[CD, CR]),
    sc(0x93, "INVALID_KERNEL_HANDLE", "driver closed an invalid handle", &[CD]),
    sc(0x9C, "MACHINE_CHECK_EXCEPTION", "CPU-reported hardware error (older form of 0x124)", &[CH]),
    sc(0x9F, "DRIVER_POWER_STATE_FAILURE", "driver hung in sleep/wake/power transition (network/USB/GPU/storage)", &[CD]),
    sc(0xA0, "INTERNAL_POWER_ERROR", "power management/hibernation failure; hiberfile, disk space, driver", &[CD]),
    sc(0xBE, "ATTEMPTED_WRITE_TO_READONLY_MEMORY", "driver bug", &[CD]),
    sc(0xC2, "BAD_POOL_CALLER", "driver misused pool memory", &[CD]),
    sc(0xC4, "DRIVER_VERIFIER_DETECTED_VIOLATION", "Driver Verifier caught a driver (verifier is ON)", &[CV, CD]),
    sc(0xC5, "DRIVER_CORRUPTED_EXPOOL", "driver corrupted pool", &[CD]),
    sc(0xC9, "DRIVER_VERIFIER_IOMANAGER_VIOLATION", "Driver Verifier I/O violation (verifier is ON)", &[CV, CD]),
    sc(0xCA, "PNP_DETECTED_FATAL_ERROR", "PnP/driver failure", &[CD]),
    sc(0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "driver bug (network/Wi-Fi/USB/AV common); name in dump", &[CD]),
    sc(0xD5, "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL", "driver use-after-free (verifier)", &[CD]),
    sc(0xE2, "MANUALLY_INITIATED_CRASH", "crash triggered on purpose (keyboard/NMI button)", &[CO]),
    sc(0xEA, "THREAD_STUCK_IN_DEVICE_DRIVER", "GPU driver/GPU hang", &[CG]),
    sc(0xED, "UNMOUNTABLE_BOOT_VOLUME", "boot volume cannot mount: disk, cable, FS corruption; chkdsk /f", &[CS, CB]),
    sc(0xEF, "CRITICAL_PROCESS_DIED", "critical process died: corrupt system files, disk errors, driver", &[CB, CS]),
    sc(0xF4, "CRITICAL_OBJECT_TERMINATION", "critical process ended, usually disk I/O failure (SSD firmware, cable)", &[CS]),
    sc(0xF7, "DRIVER_OVERRAN_STACK_BUFFER", "driver stack buffer overrun", &[CD]),
    sc(0xFC, "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "driver bug or memory corruption", &[CD, CR]),
    sc(0x101, "CLOCK_WATCHDOG_TIMEOUT", "a CPU core stopped responding: CPU, OC/undervolt, BIOS; rarely a driver", &[CH]),
    sc(0x109, "CRITICAL_STRUCTURE_CORRUPTION", "kernel code/data modified: bad driver (cheat/AV hooks) or RAM", &[CD, CR]),
    sc(0x10D, "WDF_VIOLATION", "KMDF driver bug (often USB/peripheral drivers)", &[CD]),
    sc(0x10E, "VIDEO_MEMORY_MANAGEMENT_INTERNAL", "GPU driver", &[CG]),
    sc(0x113, "VIDEO_DXGKRNL_FATAL_ERROR", "graphics kernel/GPU driver", &[CG]),
    sc(0x116, "VIDEO_TDR_FAILURE", "GPU driver could not recover from a hang: driver, GPU OC/heat, PSU", &[CG]),
    sc(0x117, "VIDEO_TDR_TIMEOUT_DETECTED", "GPU hang (TDR)", &[CG]),
    sc(0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", "GPU driver/scheduler", &[CG]),
    sc(0x124, "WHEA_UNCORRECTABLE_ERROR", "fatal hardware error: CPU, RAM, OC/XMP/PBO, PSU, VRM/thermals", &[CH, CR]),
    sc(0x127, "PAGE_NOT_ZERO", "RAM fault", &[CR]),
    sc(0x12B, "FAULTY_HARDWARE_CORRUPTED_PAGE", "RAM fault", &[CR]),
    sc(0x133, "DPC_WATCHDOG_VIOLATION", "driver stuck in DPC: storage (SSD firmware/storahci/iaStor), network, GPU", &[CD, CS]),
    sc(0x139, "KERNEL_SECURITY_CHECK_FAILURE", "corrupted kernel structure: driver bug or RAM", &[CD, CR]),
    sc(0x13A, "KERNEL_MODE_HEAP_CORRUPTION", "driver heap corruption (GPU/audio drivers common)", &[CD]),
    sc(0x141, "VIDEO_ENGINE_TIMEOUT_DETECTED", "GPU engine timeout", &[CG]),
    sc(0x144, "BUGCODE_USB3_DRIVER", "USB3 controller/device/driver", &[CD]),
    sc(0x14F, "PDC_WATCHDOG_TIMEOUT", "modern standby component did not respond", &[CD]),
    sc(0x154, "UNEXPECTED_STORE_EXCEPTION", "memory-compression store: SSD/disk or RAM, sometimes AV", &[CS, CR]),
    sc(0x15F, "CONNECTED_STANDBY_WATCHDOG_TIMEOUT_LIVEDUMP", "modern standby driver hang", &[CD]),
    sc(0x1C7, "STORE_DATA_STRUCTURE_CORRUPTION", "memory store corruption: RAM or disk", &[CR, CS]),
    sc(0x1CA, "SYNTHETIC_WATCHDOG_TIMEOUT", "whole-system hang caught by watchdog (VBS/hypervisor, firmware)", &[CH]),
    sc(0xC000021A, "STATUS_SYSTEM_PROCESS_TERMINATED", "csrss/winlogon died: corrupt system files, bad update", &[CB]),
];

/// `0x1000007E` → `0x7E` (the "extended" variants).
fn normalize_code(code: u32) -> u32 {
    if (0x1000_0000..0x2000_0000).contains(&code) && code & 0x0FFF_FFFF != 0 {
        code & 0x0FFF_FFFF
    } else {
        code
    }
}

pub fn stop_code(code: u32) -> Option<&'static StopCode> {
    let c = normalize_code(code);
    STOP_CODES.iter().find(|s| s.code == c)
}

fn code_str(code: u32) -> String {
    format!("0x{code:X}")
}

fn code_name(code: u32) -> String {
    match stop_code(code) {
        Some(s) => format!("{} {}", code_str(code), s.name),
        None => code_str(code),
    }
}

// =============================================================================================
// Startup Repair root causes
// =============================================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootCause {
    CorruptFile(String),
    Bugcheck(u32),
    Patch,
    Bcd,
    Registry,
    Disk,
    Unspecified,
    NoneFound,
    Other,
}

pub fn classify_root_cause(rc: &str) -> RootCause {
    let l = rc.to_ascii_lowercase();
    if l.trim().is_empty() || l.contains("no root cause") || l.contains("root cause not found") {
        return RootCause::NoneFound;
    }
    if (l.contains("boot critical file") || l.contains("corrupt") || l.contains("missing"))
        && let Some(f) = file_token(rc)
    {
        return RootCause::CorruptFile(f);
    }
    if l.contains("bugcheck") {
        let toks: Vec<&str> = rc.split_whitespace().collect();
        for (n, t) in toks.iter().enumerate() {
            if t.trim_end_matches([':', '.'])
                .eq_ignore_ascii_case("bugcheck")
                && let Some(next) = toks.get(n + 1)
                && let Some((c, _)) = parse_bugcheck_text(next.trim_end_matches(['.', ',']))
            {
                return RootCause::Bugcheck(c);
            }
        }
    }
    if l.contains("patch") || l.contains("update") {
        return RootCause::Patch;
    }
    if l.contains("boot configuration")
        || l.contains("bcd")
        || l.contains("boot manager")
        || l.contains("os loader")
    {
        return RootCause::Bcd;
    }
    if l.contains("registry") {
        return RootCause::Registry;
    }
    if l.contains("disk")
        || l.contains("metadata")
        || l.contains("file system")
        || l.contains("boot sector")
        || l.contains("volume")
    {
        return RootCause::Disk;
    }
    if l.contains("unspecified") {
        return RootCause::Unspecified;
    }
    RootCause::Other
}

fn file_token(s: &str) -> Option<String> {
    s.split_whitespace()
        .map(|t| t.trim_matches(|c: char| "'\".,;:()[]".contains(c)))
        .find(|t| {
            let l = t.to_ascii_lowercase();
            [".sys", ".dll", ".exe", ".efi", ".mui"]
                .iter()
                .any(|e| l.ends_with(e))
        })
        .map(|t| basename(t).to_string())
}

fn root_cause_hint(rc: &RootCause) -> Option<String> {
    Some(match rc {
        RootCause::CorruptFile(f) => format!(
            "boot-critical file {f} is corrupt/missing. If it is third-party, rename it from the WinRE \
             command prompt (e.g. ren C:\\Windows\\System32\\drivers\\{f} {f}.bak; letters differ in WinRE). \
             If it is a Windows file: sfc /scannow /offbootdir=C:\\ /offwindir=C:\\Windows, and \
             chkdsk C: /f (corruption often comes from the disk)."
        ),
        RootCause::Bugcheck(c) => format!(
            "boot crashes with {}: {}",
            code_name(*c),
            stop_code(*c).map_or("see stop code", |s| s.hint)
        ),
        RootCause::Patch => "a recently installed update prevents startup: WinRE > Troubleshoot > \
             Advanced options > Uninstall Updates (latest quality update first), or System Restore"
            .into(),
        RootCause::Bcd => "boot configuration (BCD/boot manager) broken: from WinRE cmd run \
             bootrec /scanos, bootrec /rebuildbcd, or bcdboot C:\\Windows"
            .into(),
        RootCause::Registry => "registry hive corrupt: System Restore from WinRE; chkdsk /f; \
             RegBack copies are empty since Win10 1803"
            .into(),
        RootCause::Disk => "disk/volume metadata problem: chkdsk C: /f /r from WinRE, check disk \
             SMART health, reseat/replace the SATA/NVMe connection"
            .into(),
        RootCause::Unspecified => "generic 'something changed' (driver, update, setting): look at \
             installs before the first failure; try Uninstall Updates / System Restore"
            .into(),
        RootCause::NoneFound | RootCause::Other => return None,
    })
}

/// Common Win32 error codes seen in SrtTrail.
fn win32_error_meaning(code: &str) -> Option<&'static str> {
    Some(match hex_or_dec_lenient(code)? {
        0x2 => "file not found",
        0x3 => "path not found",
        0x5 => "access denied",
        0x13 => "media write protected",
        0x15 => "device not ready",
        0x17 => "data error (CRC): DISK READ FAILURE",
        0x1F => "device not functioning",
        0x32 => "not supported",
        0x57 => "invalid parameter",
        0x490 => "element not found",
        0x45D => "I/O device error: disk/controller",
        0x570 => "file or directory corrupt",
        0x571 => "disk structure corrupt",
        _ => return None,
    })
}

fn is_disk_error_code(code: &str) -> bool {
    matches!(
        hex_or_dec_lenient(code),
        Some(0x15 | 0x17 | 0x1F | 0x45D | 0x570 | 0x571)
    )
}

// =============================================================================================
// Analysis
// =============================================================================================

fn guarded(id: &'static str, f: impl FnOnce() -> CheckResult) -> CheckResult {
    match panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(p) => {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".into());
            CheckResult::unknown(id, "internal error in this check", msg)
        }
    }
}

pub fn analyze(i: &Inputs) -> Summary {
    let f = Facts::build(i);
    type CheckFn = fn(&Inputs, &Facts) -> CheckResult;
    let plan: Vec<(&'static str, Vec<(&'static str, CheckFn)>)> = vec![
        (
            "BOOT FAILURES",
            vec![
                ("boot.startup_repair", check_srt),
                ("boot.hives_bootstat", check_bootstat),
                ("boot.winre_bcd", check_winre_bcd),
                ("boot.chkdsk", check_boot_chkdsk),
                ("boot.disk_scan", check_disk_scan),
            ],
        ),
        (
            "CRASH HISTORY",
            vec![
                ("crash.bsod", check_bsod),
                ("crash.kernel_power_41", check_kp41),
                ("crash.unexpected_shutdown_6008", check_6008),
                ("crash.per_day", check_per_day),
                ("crash.apps", check_app_crashes),
                ("crash.services", check_service_crashes),
            ],
        ),
        (
            "HARDWARE SIGNALS",
            vec![
                ("hw.whea", check_whea),
                ("hw.gpu_tdr", check_tdr),
                ("hw.disk_events", check_disk_events),
                ("hw.memory_diagnostic", check_memdiag),
                ("hw.thermal", check_thermal),
                ("hw.hwinfo", check_hwinfo),
                ("hw.stress", check_stress),
            ],
        ),
        (
            "DUMP READINESS",
            vec![
                ("dump.config", check_dump_config),
                ("dump.pagefile", check_pagefile),
                ("dump.free_space", check_free_space),
                ("dump.write_failures", check_dump_write_failures),
                ("dump.present", check_dumps_present),
            ],
        ),
        (
            "STORAGE HEALTH",
            vec![
                ("storage.physical_disks", check_physical_disks),
                ("storage.smart", check_smart),
                ("storage.reliability", check_reliability),
                ("storage.volumes", check_volumes),
            ],
        ),
        ("MEMORY CONFIG", vec![("memory.modules", check_memory)]),
        (
            "DRIVERS",
            vec![
                ("drivers.problem_devices", check_problem_devices),
                ("drivers.boot_load_failures", check_pnp_219),
                ("drivers.third_party", check_third_party_drivers),
                ("drivers.verifier", check_verifier),
                ("drivers.recent_installs", check_recent_installs),
            ],
        ),
        (
            "SYSTEM",
            vec![
                ("system.os", check_os),
                ("system.bios", check_bios),
                ("system.uptime", check_uptime),
                ("system.pending_reboot", check_pending_reboot),
                ("system.defender", check_defender),
                ("system.low_memory", check_low_memory),
            ],
        ),
    ];
    let sections: Vec<Section> = plan
        .into_iter()
        .map(|(title, checks)| Section {
            title,
            checks: checks
                .into_iter()
                .map(|(id, c)| guarded(id, || c(i, &f)))
                .collect(),
        })
        .collect();

    let mut counts = Counts::default();
    for c in sections.iter().flat_map(|s| &s.checks) {
        match c.status {
            CheckStatus::Ok => counts.ok += 1,
            CheckStatus::Warn => counts.warn += 1,
            CheckStatus::Bad => counts.bad += 1,
            CheckStatus::Unknown => counts.unknown += 1,
        }
        if c.needs_admin {
            counts.admin_limited += 1;
        }
    }
    let (top_suspects, suspect_notes) = suspects(i, &f);
    Summary {
        tool: "crashlogs",
        version: i.env.tool_version.clone(),
        generated: fmt_ts(i.env.now),
        window_start: fmt_ts(i.env.cutoff),
        header: i.env.clone(),
        counts,
        target_host: i.target_host.clone(),
        data_gaps: data_gaps(i),
        sections,
        top_suspects,
        suspect_notes,
    }
}

/// Files under System32\config that are normally 0 bytes: RegBack copies (not filled since
/// Windows 10 1803) and hive transaction logs (`.LOG1`/`.LOG2`, emptied after each flush; on a
/// healthy PC many are 0 bytes). Only an empty base hive (SYSTEM, SOFTWARE, ...) or an empty
/// bootstat.dat indicates damage.
fn zero_bytes_is_normal(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.contains("regback") || p.ends_with(".log1") || p.ends_with(".log2") || p.ends_with(".log")
}

fn data_gaps(i: &Inputs) -> Vec<String> {
    let mut g = Vec::new();
    if let Err(e) = &i.events {
        g.push(format!("key events: {e}"));
    }
    if i.events_malformed > 0 {
        g.push(format!(
            "key events: {} malformed line(s) skipped",
            i.events_malformed
        ));
    }
    // A key_events.jsonl that exists may still be partial: say so, so "no BSODs" etc. are read
    // as "none found in what was collected", not "none happened".
    if let Some(c) = i.env.collectors.iter().find(|c| c.name == "Key events") {
        let partial = c.warnings.iter().find(|w| {
            let w = w.to_ascii_lowercase();
            w.contains("soft deadline") || w.contains("access denied") || w.contains("not read")
        });
        match c.status.as_str() {
            "fail" | "timeout" => g.push(format!(
                "key events: collector {}; crash/hardware history below may be incomplete",
                c.status
            )),
            _ if partial.is_some() => g.push(format!(
                "key events: partial ({}); crash/hardware history below may be incomplete",
                partial.map(String::as_str).unwrap_or_default()
            )),
            _ => {}
        }
    }
    let cim_missing = i.cim.values().filter(|c| c.is_err()).count();
    if cim_missing == i.cim.len() && !i.cim.is_empty() {
        g.push(if i.env.offline {
            "no CIM data (offline mode): storage health, memory modules, problem devices, \
             Defender, uptime are limited"
                .to_string()
        } else {
            "no CIM data at all (PowerShell queries failed?)".to_string()
        });
    } else if cim_missing > 0 {
        let names: Vec<&str> = i
            .cim
            .iter()
            .filter(|(_, v)| v.is_err())
            .map(|(k, _)| k.as_str())
            .collect();
        g.push(format!("CIM classes missing: {}", names.join(", ")));
    }
    if let Err(e) = &i.crash_control {
        g.push(format!("crash dump settings: {e}"));
    }
    if let Err(e) = &i.dumps {
        g.push(format!("dump inventory: {e}"));
    }
    if let Err(e) = &i.services {
        g.push(format!("services/drivers: {e}"));
    }
    g
}

// ---------------------------------------------------------------------------------------------
// 1. Boot failures
// ---------------------------------------------------------------------------------------------

/// Warning topics of the boot collector that concern the Srt folder.
const SRT_TOPICS: &[&str] = &["srt", "startup repair"];

fn check_srt(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "boot.startup_repair";
    let srt = match &i.srt {
        Ok(s) => s,
        Err(why) => {
            if !why.contains("not collected") {
                return CheckResult::unknown(ID, "Startup Repair log not available", why.clone());
            }
            return match collector_health(&i.env, COLL_BOOT_FILES, SRT_TOPICS) {
                Coll::Clean => CheckResult::new(
                    ID,
                    CheckStatus::Ok,
                    "No Startup Repair log (SrtTrail.txt) found on the target",
                )
                .ev("Startup Repair has not run (or its log was removed)"),
                Coll::Absent => CheckResult::unknown(
                    ID,
                    "Startup Repair log: boot collector did not run",
                    why.clone(),
                ),
                Coll::Problem { why: p, admin } => CheckResult::unknown(
                    ID,
                    if admin {
                        "Startup Repair log (Srt folder) not readable: needs admin"
                    } else {
                        "Startup Repair log could not be collected"
                    },
                    p,
                )
                .admin(admin),
            };
        }
    };
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    r.push(format!(
        "last successful boot: {}; repair attempts: {}; sessions: {}; source: {}",
        srt.last_successful_boot.as_deref().unwrap_or("?"),
        srt.repair_attempts.map_or("?".into(), |n| n.to_string()),
        srt.sessions.len(),
        i.srt_source
    ));
    if let Coll::Problem { why, admin } = collector_health(&i.env, COLL_BOOT_FILES, SRT_TOPICS) {
        r.push(format!(
            "note: part of the Srt folder may be missing: {why}"
        ));
        r.needs_admin |= admin;
    }
    if srt.sessions.is_empty() {
        r.status = CheckStatus::Warn;
        r.title = "SrtTrail.txt present but no repair sessions parsed".into();
        r.push("the parser is English-only: on a non-English Windows read logs/srt/SrtTrail.txt directly");
        return r;
    }
    // Group consecutive identical sessions (Startup Repair often repeats itself).
    let mut groups: Vec<(usize, usize, &SrtSession)> = Vec::new();
    for (n, s) in srt.sessions.iter().enumerate() {
        if let Some(last) = groups.last_mut()
            && last.2 == s
        {
            last.1 = n;
            continue;
        }
        groups.push((n, n, s));
    }
    const MAX_GROUPS: usize = 6;
    if groups.len() > MAX_GROUPS {
        r.push(format!(
            "({} older session group(s) omitted; see logs/srt/SrtTrail.txt)",
            groups.len() - MAX_GROUPS
        ));
    }
    let mut real_causes: Vec<String> = Vec::new();
    let mut failed_repairs = 0;
    for (_, _, s) in &groups {
        for rc in &s.root_causes {
            if classify_root_cause(rc) != RootCause::NoneFound && !real_causes.contains(rc) {
                real_causes.push(rc.clone());
            }
        }
        failed_repairs += s.repair_actions.iter().filter(|x| x.failed()).count();
    }
    for (a, b, s) in groups.iter().skip(groups.len().saturating_sub(MAX_GROUPS)) {
        let label = if a == b {
            format!("Session {}", a + 1)
        } else {
            format!("Sessions {}-{} (identical)", a + 1, b + 1)
        };
        r.push(format!(
            "{label}: disk={} windir={} autochk={} root causes={}",
            s.system_disk.as_deref().unwrap_or("?"),
            s.windows_dir.as_deref().unwrap_or("?"),
            s.autochk_run.as_deref().unwrap_or("?"),
            s.root_cause_count
                .map_or_else(|| s.root_causes.len().to_string(), |n| n.to_string())
        ));
        for rc in &s.root_causes {
            r.push(format!("  ROOT CAUSE: {rc}"));
            if let Some(h) = root_cause_hint(&classify_root_cause(rc)) {
                r.push(format!("    -> {h}"));
            }
        }
        let failed: Vec<String> = s
            .tests
            .iter()
            .filter(|t| t.failed())
            .map(SrtStep::describe)
            .collect();
        if !failed.is_empty() {
            r.push(format!("  failed tests: {}", failed.join("; ")));
        }
        if !s.repair_actions.is_empty() {
            let acts: Vec<String> = s.repair_actions.iter().map(SrtStep::describe).collect();
            r.push(format!("  repair actions: {}", acts.join("; ")));
        }
    }
    if !real_causes.is_empty() || failed_repairs > 0 {
        r.status = CheckStatus::Bad;
        r.title = match real_causes.first() {
            Some(c) => format!(
                "Startup Repair failed ({} session(s)); root cause: {}",
                srt.sessions.len(),
                truncate(c, 160)
            ),
            None => format!(
                "Startup Repair failed ({} session(s)), {failed_repairs} failed repair action(s)",
                srt.sessions.len()
            ),
        };
    } else {
        r.status = CheckStatus::Warn;
        r.title = format!(
            "Startup Repair ran {} session(s) but found no root cause",
            srt.sessions.len()
        );
    }
    if !i.env.offline
        && let Some(t) = srt.last_successful_boot.as_deref().and_then(parse_time)
        && t < i.env.cutoff
    {
        r.status = r.status.min(CheckStatus::Warn);
        r.push(format!(
            "note: the last successful boot before these repairs is older than the {}-day window; \
             this may be an old incident",
            i.env.days
        ));
    }
    r
}

fn check_bootstat(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "boot.hives_bootstat";
    let entries = match &i.bootstat {
        Ok(e) => e,
        Err(why) => {
            return CheckResult::unknown(
                ID,
                "bootstat.dat / registry hive metadata not available",
                why.clone(),
            );
        }
    };
    if entries.is_empty() {
        return CheckResult::unknown(
            ID,
            "bootstat.dat / registry hive metadata: no entries",
            "boot/bootstat.json is empty",
        );
    }
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut problems = 0;
    let mut unavailable = 0;
    let soon = add_secs(i.env.now, 86_400);
    let ancient = ts_from_civil(2000, 1, 1, 0, 0, 0).unwrap_or(Timestamp::UNIX_EPOCH);
    for e in entries {
        let note_l = e.note.to_ascii_lowercase();
        let path_l = e.source.to_ascii_lowercase();
        let not_found = note_l.starts_with("not found");
        let meta_unavail = note_l.starts_with("metadata unavailable");
        if meta_unavail {
            unavailable += 1;
        }
        // RegBack copies and hive transaction logs are legitimately empty.
        let regback = zero_bytes_is_normal(&path_l);
        let mut flags: Vec<String> = Vec::new();
        let mut sev = CheckStatus::Ok;
        if !not_found && !meta_unavail && e.bytes == Some(0) && !regback {
            flags.push("ZERO BYTES (corrupt/emptied)".into());
            sev = CheckStatus::Bad;
        }
        if let Some(t) = e.mtime() {
            if t > soon {
                flags.push("mtime in the FUTURE (RTC/CMOS battery?)".into());
                sev = sev.max(CheckStatus::Warn);
            } else if t < ancient {
                flags.push("mtime before 2000 (RTC/CMOS battery?)".into());
                sev = sev.max(CheckStatus::Warn);
            }
        }
        if !e.note.is_empty() {
            let corrupt_note = !not_found
                && !meta_unavail
                && !regback
                && [
                    "empty",
                    "small",
                    "future",
                    "corrupt",
                    "<2000",
                    "before 2000",
                ]
                .iter()
                .any(|k| note_l.contains(k));
            if corrupt_note {
                sev = sev.max(CheckStatus::Warn);
            }
            flags.push(format!("note: {}", e.note));
        }
        if sev > CheckStatus::Ok {
            problems += 1;
            r.raise(sev);
        }
        let line = format!(
            "{} {} bytes, modified {}{}",
            short_windows_path(&e.source),
            e.bytes.map_or("?".into(), |b| b.to_string()),
            e.mtime().map_or_else(|| or_q(&e.modified), fmt_ts),
            if flags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", flags.join("; "))
            }
        );
        if sev > CheckStatus::Ok || path_l.ends_with("bootstat.dat") || entries.len() <= 12 {
            r.push(line);
        }
    }
    if unavailable == entries.len() {
        return CheckResult::unknown(
            ID,
            "bootstat.dat / registry hive metadata unavailable (needs admin)",
            "all entries say 'metadata unavailable' (run elevated)",
        )
        .admin(true);
    }
    if unavailable > 0 {
        r.push(format!(
            "{unavailable} file(s) not checked: metadata unavailable{}",
            if i.env.elevated { "" } else { " (needs admin)" }
        ));
        r.needs_admin |= !i.env.elevated;
    }
    r.title = if problems == 0 {
        format!(
            "bootstat.dat and {} registry hive file(s) look sane",
            entries.len().saturating_sub(1)
        )
    } else {
        format!("{problems} boot/registry hive file(s) look damaged or have odd timestamps")
    };
    r
}

fn check_winre_bcd(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "boot.winre_bcd";
    if i.bcdedit.is_err() && i.reagentc.is_err() && i.reagent_xml.is_err() {
        return CheckResult::unknown(
            ID,
            "BCD / WinRE status not available",
            i.bcdedit.clone().err().unwrap_or_default(),
        );
    }
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut parts: Vec<String> = Vec::new();
    // WinRE: reagentc text (live) or ReAgent.xml (offline).
    let mut winre: Option<bool> = None;
    if let Ok(t) = &i.reagentc {
        let mut status_line = false;
        for l in t.lines() {
            let low = l.to_ascii_lowercase();
            if low.contains("windows re status") {
                status_line = true;
                let v = l
                    .split(':')
                    .nth(1)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                winre = if v.starts_with("enabled") {
                    Some(true)
                } else if v.starts_with("disabled") {
                    Some(false)
                } else {
                    None
                };
            }
        }
        if !status_line && !t.trim().is_empty() {
            let low = t.to_ascii_lowercase();
            if !i.env.elevated
                || low.contains("denied")
                || low.contains("elevat")
                || low.contains("administrator")
            {
                r.push("reagentc /info: not readable without admin rights (needs admin)");
                r.needs_admin = true;
            } else {
                r.push("reagentc /info: output not recognized (non-English?); see boot/reagentc_info.txt");
            }
        }
    }
    if winre.is_none()
        && let Ok(x) = &i.reagent_xml
    {
        winre = reagent_xml_enabled(x);
        if winre.is_some() {
            r.push("WinRE state from ReAgent.xml");
        }
    }
    match winre {
        Some(true) => parts.push("WinRE enabled".into()),
        Some(false) => {
            parts.push("WinRE DISABLED".into());
            r.raise(CheckStatus::Warn);
            r.push("WinRE disabled: no Automatic Repair / Advanced options; enable with reagentc /enable");
        }
        None => parts.push("WinRE status unknown".into()),
    }
    let mut bcd_checked = false;
    let cfg = collector_health(&i.env, COLL_BOOT_CONFIG, &["bcdedit"]);
    if let Ok(t) = &i.bcdedit {
        let low = t.to_ascii_lowercase();
        let sections = bcd_sections(t);
        let idents = sections
            .iter()
            .filter(|s| s.get("identifier").is_some())
            .count();
        if low.contains("access is denied")
            || low.contains("elevated")
            || (idents == 0 && !i.env.elevated)
        {
            // Not elevated: says nothing about the BCD itself.
            r.push("bcdedit: access denied (not run as administrator); BCD not checked");
            parts.push("BCD not checked (needs admin)".into());
            r.needs_admin = true;
        } else if low.contains("could not be opened") || low.contains("cannot find the") {
            r.raise(CheckStatus::Bad);
            r.push("bcdedit: the boot configuration data store could not be opened (BCD missing/corrupt)");
            parts.push("BCD unreadable".into());
            bcd_checked = true;
        } else if idents == 0 {
            parts.push("BCD not checked: unrecognized (non-English?) bcdedit output".into());
            r.push(match &cfg {
                Coll::Problem { why, .. } => format!("no 'identifier' lines parsed; {why}"),
                _ => "no 'identifier' lines parsed; read boot/bcdedit_enum_all.txt directly"
                    .to_string(),
            });
        } else {
            bcd_checked = true;
            check_bcd_loaders(&sections, &mut r, &mut parts);
        }
    } else if let Err(e) = &i.bcdedit {
        r.push(format!("bcdedit: {e}"));
        if let Coll::Problem { why, admin } = &cfg {
            r.push(why.clone());
            r.needs_admin |= *admin;
        }
    }
    r.title = parts.join("; ");
    if r.status == CheckStatus::Ok && (!bcd_checked || winre.is_none()) {
        // Half a picture is not "OK": say what is missing instead.
        r.status = CheckStatus::Unknown;
    }
    r
}

/// One `bcdedit /enum` section: its header line and properties. A property continued on
/// indented lines (`displayorder` lists) collects every value.
#[derive(Debug, Clone, Default)]
struct BcdSection {
    kind: String,
    props: Vec<(String, Vec<String>)>,
}

impl BcdSection {
    fn get(&self, k: &str) -> Option<&str> {
        self.values(k).first().map(String::as_str)
    }
    fn values(&self, k: &str) -> &[String] {
        self.props
            .iter()
            .find(|(pk, _)| pk.eq_ignore_ascii_case(k))
            .map_or(&[], |(_, v)| v.as_slice())
    }
    fn ident(&self) -> &str {
        self.get("identifier").unwrap_or("?")
    }
    fn is_bootmgr(&self) -> bool {
        self.ident().eq_ignore_ascii_case("{bootmgr}")
            || self
                .kind
                .trim()
                .eq_ignore_ascii_case("Windows Boot Manager")
    }
    fn is_loader(&self) -> bool {
        self.kind.trim().eq_ignore_ascii_case("Windows Boot Loader")
            || (self.get("osdevice").is_some() && !self.is_bootmgr())
    }
}

/// Sections of `bcdedit /enum all [/v]` output (header line followed by a `---` line).
fn bcd_sections(t: &str) -> Vec<BcdSection> {
    let lines: Vec<&str> = t.lines().collect();
    let mut out = Vec::new();
    let mut n = 0;
    while n < lines.len() {
        let is_header = !lines[n].trim().is_empty()
            && lines
                .get(n + 1)
                .is_some_and(|l| l.trim_start().starts_with("---"));
        if !is_header {
            n += 1;
            continue;
        }
        let mut s = BcdSection {
            kind: lines[n].trim().to_string(),
            props: Vec::new(),
        };
        n += 2;
        while n < lines.len() && !lines[n].trim().is_empty() {
            let raw = lines[n];
            let l = raw.trim();
            if raw.starts_with([' ', '\t'])
                && let Some(last) = s.props.last_mut()
            {
                last.1.push(l.to_string());
            } else {
                let mut it = l.splitn(2, char::is_whitespace);
                let k = it.next().unwrap_or("").to_string();
                let v = it.next().unwrap_or("").trim().to_string();
                s.props
                    .push((k, if v.is_empty() { Vec::new() } else { vec![v] }));
            }
            n += 1;
        }
        out.push(s);
    }
    out
}

/// Evaluate the Windows Boot Loader entries. A loader whose device is `unknown` is BAD only
/// when it is the one that boots: `{default}`/`{current}`, the boot manager's `default`, or
/// listed in its `displayorder` (or the only loader when there is no boot manager section).
/// Other stale entries are WARN.
fn check_bcd_loaders(sections: &[BcdSection], r: &mut CheckResult, parts: &mut Vec<String>) {
    let loaders: Vec<&BcdSection> = sections.iter().filter(|s| s.is_loader()).collect();
    let bootmgr = sections.iter().find(|s| s.is_bootmgr());
    let mut critical: BTreeSet<String> = ["{default}", "{current}"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    if let Some(bm) = bootmgr {
        for v in bm.values("default").iter().chain(bm.values("displayorder")) {
            critical.insert(v.trim().to_ascii_lowercase());
        }
    }
    let only_one = bootmgr.is_none() && loaders.len() == 1;
    parts.push(format!("{} Windows Boot Loader entr(ies)", loaders.len()));
    if loaders.is_empty() && bootmgr.is_some() {
        r.raise(CheckStatus::Warn);
        r.push("no Windows Boot Loader entry in the BCD");
    }
    for s in &loaders {
        let ident = s.ident();
        let boots = only_one || critical.contains(&ident.trim().to_ascii_lowercase());
        let dev = s.get("device").unwrap_or("?");
        let osdev = s.get("osdevice").unwrap_or("?");
        r.push(format!(
            "loader {ident}{}: device={dev} osdevice={osdev} path={} recoveryenabled={} bootstatuspolicy={}",
            if boots { " (boot entry)" } else { "" },
            s.get("path").unwrap_or("?"),
            s.get("recoveryenabled").unwrap_or("-"),
            s.get("bootstatuspolicy").unwrap_or("-")
        ));
        if dev.eq_ignore_ascii_case("unknown") || osdev.eq_ignore_ascii_case("unknown") {
            if boots {
                r.raise(CheckStatus::Bad);
                r.push(format!("loader {ident}: device is 'unknown' -> the BOOT entry points to a missing partition (bcdboot C:\\Windows)"));
            } else {
                r.raise(CheckStatus::Warn);
                r.push(format!("loader {ident}: device is 'unknown' (stale entry, not the default/boot menu one; usually harmless)"));
            }
        }
        if boots
            && s.get("recoveryenabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("no"))
        {
            r.raise(CheckStatus::Warn);
            r.push(format!(
                "loader {ident}: recoveryenabled No (Automatic Repair turned off)"
            ));
        }
    }
}

/// WinRE enabled per ReAgent.xml (`<InstallState state="1"/>`, non-empty `<WinreBCD id=...>`).
pub fn reagent_xml_enabled(x: &str) -> Option<bool> {
    let attr = |tag: &str, name: &str| -> Option<String> {
        // All needles are ASCII, so every offset below is a char boundary; `get` anyway.
        let p = x.find(&format!("<{tag}"))?;
        let rest = x.get(p..)?;
        let end = rest.find('>')?;
        let el = rest.get(..end)?;
        let a = el.find(&format!("{name}=\""))? + name.len() + 2;
        let b = el.get(a..)?.find('"')? + a;
        Some(el.get(a..b)?.to_string())
    };
    if let Some(s) = attr("InstallState", "state") {
        return Some(s.trim() == "1");
    }
    attr("WinreBCD", "id").map(|id| {
        let id = id.trim();
        !id.is_empty() && id != "{00000000-0000-0000-0000-000000000000}"
    })
}

/// The read-only disk check (`fsutil dirty query`, `fsutil repair state`, plain `chkdsk X:`).
fn check_disk_scan(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "boot.disk_scan";
    let text = match &i.disk_scan {
        Ok(t) => t,
        Err(e) => {
            return CheckResult::unknown(ID, "Read-only disk check not run (--lite?)", e.clone());
        }
    };
    let low = text.to_ascii_lowercase();
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut parts: Vec<String> = Vec::new();
    if low.contains("is dirty") && !low.contains("is not dirty") {
        r.raise(CheckStatus::Warn);
        r.push("fsutil: the volume is marked DIRTY (chkdsk will run at next boot)");
        parts.push("volume dirty".into());
    }
    let chk = low.find("chkdsk").map_or(low.as_str(), |p| &low[p..]);
    if let Some(k) = bad_sector_kb(chk).filter(|k| *k > 0) {
        r.raise(CheckStatus::Bad);
        r.push(format!("chkdsk: {k} KB in BAD SECTORS (failing disk)"));
        parts.push(format!("{k} KB bad sectors"));
    }
    let clean = chk.contains("found no problems");
    let problems = !clean
        && [
            "found problems",
            "errors found",
            "run chkdsk with the /f",
            "corrupt",
        ]
        .iter()
        .any(|k| chk.contains(k));
    if problems {
        r.raise(CheckStatus::Bad);
        r.push("chkdsk found file system problems (repair with `chkdsk C: /f` at next boot)");
        parts.push("file system errors".into());
    }
    if low.contains("access denied") || low.contains("access is denied") {
        r.needs_admin = true;
        if !clean && !problems {
            r.raise(CheckStatus::Unknown);
            parts.push("not checked (needs admin)".into());
        }
    } else if !clean && !problems && parts.is_empty() {
        r.raise(CheckStatus::Unknown);
        parts.push("result not recognised (non-English Windows?)".into());
    }
    for line in text.lines() {
        let l = line.trim();
        let ll = l.to_ascii_lowercase();
        if l.starts_with("=====")
            || ll.contains("found no problems")
            || ll.contains("found problems")
        {
            r.push(l.to_string());
        }
    }
    r.title = if parts.is_empty() {
        "Read-only disk check (chkdsk): no file system problems".into()
    } else {
        format!("Read-only disk check (chkdsk): {}", parts.join(", "))
    };
    r
}

fn check_boot_chkdsk(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "boot.chkdsk";
    if let Err(e) = &i.events {
        return CheckResult::unknown(ID, "boot-time chkdsk results not available", e.clone());
    }
    if f.chkdsk.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No boot-time chkdsk results in the window",
        );
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!("{} chkdsk result event(s)", f.chkdsk.len()),
    );
    // Status over ALL events; only the printed lines are limited (problems first).
    const MAX_LINES: usize = 8;
    let mut problem_lines: Vec<String> = Vec::new();
    let mut other_lines: Vec<String> = Vec::new();
    for c in f.chkdsk.iter().rev() {
        let low = c.what.to_ascii_lowercase();
        let bad_kb = bad_sector_kb(&low);
        let fixed = [
            "made corrections",
            "found problems",
            "corrupt",
            "repaired",
            "fixed",
        ]
        .iter()
        .any(|k| low.contains(k));
        let mut tags = Vec::new();
        if let Some(k) = bad_kb.filter(|k| *k > 0) {
            r.raise(CheckStatus::Bad);
            tags.push(format!("{k} KB in BAD SECTORS"));
        }
        if fixed {
            r.raise(CheckStatus::Warn);
            tags.push("found/fixed problems".to_string());
        }
        let line = format!(
            "{} {} {}{}",
            fmt_opt_ts(c.time),
            c.provider,
            c.id,
            if tags.is_empty() {
                String::new()
            } else {
                format!(": {}", tags.join(", "))
            }
        );
        if tags.is_empty() {
            other_lines.push(line);
        } else {
            problem_lines.push(line);
        }
    }
    let total = problem_lines.len() + other_lines.len();
    let shown_problems = problem_lines.len().min(MAX_LINES);
    let shown_others = other_lines.len().min(MAX_LINES - shown_problems);
    for l in problem_lines.iter().take(shown_problems) {
        r.push(l.clone());
    }
    for l in other_lines.iter().take(shown_others) {
        r.push(l.clone());
    }
    if total > shown_problems + shown_others {
        r.push(format!(
            "({} more event(s) not listed; {} with problems in total)",
            total - shown_problems - shown_others,
            problem_lines.len()
        ));
    }
    if r.status > CheckStatus::Ok {
        r.title = format!(
            "{} chkdsk result event(s); file system problems were found",
            f.chkdsk.len()
        );
    }
    r
}

/// `... 1,234 KB in bad sectors.` → 1234. Char-safe: walks chars backwards from the label
/// (no byte arithmetic around non-ASCII text).
fn bad_sector_kb(low: &str) -> Option<u64> {
    let p = low.find("kb in bad sectors")?;
    let before = low.get(..p)?.trim_end();
    let digits: String = before
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '.')
        .filter(char::is_ascii_digit)
        .collect::<Vec<char>>()
        .into_iter()
        .rev()
        .collect();
    if digits.is_empty() {
        return None;
    }
    // Saturate absurd values instead of failing (u64 parse rejects > 20 digits).
    Some(digits.parse().unwrap_or(u64::MAX))
}

// ---------------------------------------------------------------------------------------------
// 2. Crash history
// ---------------------------------------------------------------------------------------------

fn events_unknown(id: &'static str, title: &str, i: &Inputs) -> Option<CheckResult> {
    i.events
        .as_ref()
        .err()
        .map(|e| CheckResult::unknown(id, format!("{title}: event data not available"), e.clone()))
}

fn check_bsod(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.bsod";
    if let Some(u) = events_unknown(ID, "BSODs", i) {
        return u;
    }
    if f.bsods.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No BSODs (BugCheck 1001 / WER BlueScreen / Kernel-Power 41 code) in the window",
        );
    }
    let counts = f.code_counts();
    let mut by: Vec<(u32, usize)> = counts.into_iter().collect();
    by.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let title_codes: Vec<String> = by
        .iter()
        .take(4)
        .map(|(c, n)| format!("{} x{n}", code_name(*c)))
        .collect();
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Bad,
        format!("{} BSOD(s): {}", f.bsods.len(), title_codes.join(", ")),
    );
    for (c, n) in &by {
        let times: Vec<Option<Timestamp>> = f
            .bsods
            .iter()
            .filter(|b| normalize_code(b.code) == *c)
            .map(|b| b.time)
            .collect();
        r.push(format!(
            "{} x{n} ({}): {}",
            code_name(*c),
            span(&times),
            stop_code(*c).map_or("unlisted stop code; look it up / analyse the dump", |s| s
                .hint)
        ));
    }
    let from_kp = f
        .bsods
        .iter()
        .filter(|b| b.source == "Kernel-Power 41")
        .count();
    if from_kp > 0 {
        r.push(format!(
            "{from_kp} BSOD(s) known only from Kernel-Power 41 (no BugCheck 1001): the dump was probably NOT written"
        ));
    }
    if f.wer_bluescreen_dups > 0 {
        r.push(format!(
            "({} WER BlueScreen report(s) matched BugCheck events and were not double-counted)",
            f.wer_bluescreen_dups
        ));
    }
    if f.wer_bluescreen_resent > 0 || f.wer_bluescreen_old > 0 {
        r.push(format!(
            "(WER re-sent queued BlueScreen reports: {} repeat(s) of the same minidump not counted; {} crash(es) dated before the window by their minidump name left out)",
            f.wer_bluescreen_resent, f.wer_bluescreen_old
        ));
    }
    r.push("timeline (newest last):".to_string());
    let skip = f.bsods.len().saturating_sub(15);
    if skip > 0 {
        r.push(format!("  ({skip} older omitted)"));
    }
    for b in f.bsods.iter().skip(skip) {
        let params = if b.params.is_empty() {
            String::new()
        } else {
            format!(" ({})", b.params.join(", "))
        };
        r.push(format!(
            "  {} {}{params} [{}]{}",
            fmt_opt_ts(b.time),
            code_str(b.code),
            b.source,
            b.dump
                .as_deref()
                .map(|d| format!(" dump: {d}"))
                .unwrap_or_default()
        ));
    }
    r
}

fn check_kp41(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.kernel_power_41";
    if let Some(u) = events_unknown(ID, "Kernel-Power 41", i) {
        return u;
    }
    if f.kp41.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No unexpected reboots (Kernel-Power 41) in the window",
        );
    }
    let with_code = f
        .kp41
        .iter()
        .filter(|k| k.bugcheck.is_some_and(|c| c != 0))
        .count();
    let forced = f
        .kp41
        .iter()
        .filter(|k| k.power_button && k.bugcheck.is_none_or(|c| c == 0))
        .count();
    let unknown_code = f.kp41.iter().filter(|k| k.bugcheck.is_none()).count();
    let hard = f
        .kp41
        .iter()
        .filter(|k| k.bugcheck == Some(0) && !k.power_button)
        .count();
    let mut r = CheckResult::new(
        ID,
        if hard >= 2 || f.kp41.len() >= 3 {
            CheckStatus::Bad
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} unexpected reboot(s): {with_code} after a bugcheck, {hard} with BugcheckCode 0 (power loss / hard hang), {forced} forced power-off",
            f.kp41.len()
        ),
    );
    if hard > 0 {
        r.push("BugcheckCode 0 without power button = the PC lost power or reset itself with no BSOD: PSU, power, thermals, hard hang, or BIOS OC/undervolt");
    }
    if forced > 0 {
        r.push("PowerButtonTimestamp != 0 = someone held the power button: the system had frozen");
    }
    if unknown_code > 0 {
        r.push(format!("{unknown_code} event(s) without BugcheckCode data"));
    }
    let skip = f.kp41.len().saturating_sub(15);
    if skip > 0 {
        r.push(format!("({skip} older omitted)"));
    }
    for k in f.kp41.iter().skip(skip) {
        r.push(format!(
            "  {} code={}{}{}",
            fmt_opt_ts(k.time),
            k.bugcheck.map_or("?".into(), code_str),
            if k.power_button { " POWER-BUTTON" } else { "" },
            if k.sleep { " during-sleep" } else { "" }
        ));
    }
    r
}

fn check_6008(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.unexpected_shutdown_6008";
    if let Some(u) = events_unknown(ID, "EventLog 6008", i) {
        return u;
    }
    if f.e6008.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No 'previous shutdown was unexpected' (EventLog 6008) events",
        );
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Warn,
        format!("{} unexpected shutdown(s) (EventLog 6008)", f.e6008.len()),
    );
    let skip = f.e6008.len().saturating_sub(15);
    if skip > 0 {
        r.push(format!("({skip} older omitted)"));
    }
    for e in f.e6008.iter().skip(skip) {
        r.push(format!(
            "  logged {}; shutdown was at {} (local time)",
            fmt_opt_ts(e.time),
            or_q(&e.what)
        ));
    }
    r
}

fn check_per_day(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.per_day";
    if let Some(u) = events_unknown(ID, "crash frequency", i) {
        return u;
    }
    #[derive(Default)]
    struct Day {
        bsod: usize,
        kp41: usize,
        e6008: usize,
        app: usize,
        whea: usize,
        tdr: usize,
    }
    let mut days: BTreeMap<i64, Day> = BTreeMap::new();
    let mut add = |t: Option<Timestamp>, g: fn(&mut Day)| {
        if let Some(t) = t {
            g(days.entry(t.as_second().div_euclid(86_400)).or_default());
        }
    };
    f.bsods.iter().for_each(|b| add(b.time, |d| d.bsod += 1));
    f.kp41.iter().for_each(|k| add(k.time, |d| d.kp41 += 1));
    f.e6008.iter().for_each(|e| add(e.time, |d| d.e6008 += 1));
    f.app_crashes
        .iter()
        .for_each(|a| add(a.time, |d| d.app += 1));
    f.whea.iter().for_each(|w| add(w.time, |d| d.whea += 1));
    f.tdr.iter().for_each(|t| add(t.time, |d| d.tdr += 1));
    if days.is_empty() {
        return CheckResult::new(ID, CheckStatus::Ok, "No crash-type events in the window");
    }
    let crash_days: Vec<(&i64, usize)> = days
        .iter()
        .map(|(k, d)| (k, d.bsod.max(d.kp41).max(d.e6008)))
        .filter(|(_, n)| *n > 0)
        .collect();
    let worst = crash_days.iter().max_by_key(|x| x.1);
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        match worst {
            Some((d, n)) => format!(
                "{} day(s) with system crashes/unexpected reboots; worst {} ({n})",
                crash_days.len(),
                fmt_day_num(**d)
            ),
            None => "No system crashes; only app/hardware events (per day below)".to_string(),
        },
    );
    if worst.is_some_and(|w| w.1 >= 3) || crash_days.len() >= 5 {
        r.status = CheckStatus::Warn;
    }
    r.push("  date (UTC)   BSOD  KP41  6008   app  WHEA   TDR".to_string());
    let skip = days.len().saturating_sub(31);
    for (d, c) in days.iter().skip(skip) {
        r.push(format!(
            "  {}  {:>4}  {:>4}  {:>4}  {:>4}  {:>4}  {:>4}",
            fmt_day_num(*d),
            c.bsod,
            c.kp41,
            c.e6008,
            c.app,
            c.whea,
            c.tdr
        ));
    }
    r
}

fn check_app_crashes(i: &Inputs, f: &Facts) -> CheckResult {
    let mut r = app_crashes_inner(i, f);
    // The verdict comes from events; WER dump folders (e.g. systemprofile CrashDumps) only add
    // detail, so a denied folder is a note, not a status change.
    if i.events.is_ok()
        && let Coll::Problem { why, admin } =
            collector_health(&i.env, COLL_WER, &["crashdumps", "wer reports"])
    {
        r.push(format!(
            "WER dump inventory incomplete{}: {why}",
            if admin { " (needs admin)" } else { "" }
        ));
        r.needs_admin |= admin;
    }
    r
}

fn app_crashes_inner(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.apps";
    if let Some(u) = events_unknown(ID, "app crashes", i) {
        return u;
    }
    let wer_dumps = i.wer_dumps.as_ref().map_or(0, Vec::len);
    if f.app_crashes.is_empty() && f.app_hangs.is_empty() {
        let mut r = CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No application crashes (Application Error 1000) or hangs (1002)",
        );
        if wer_dumps > 0 {
            r.push(format!(
                "{wer_dumps} WER/CrashDumps dump file(s) present (wer/inventory.json)"
            ));
        }
        return r;
    }
    // Group by faulting module (case-insensitive).
    let mut by_mod: BTreeMap<String, (String, Vec<&AppCrash>)> = BTreeMap::new();
    for c in &f.app_crashes {
        by_mod
            .entry(c.module.to_ascii_lowercase())
            .or_insert_with(|| (c.module.clone(), Vec::new()))
            .1
            .push(c);
    }
    let mut mods: Vec<&(String, Vec<&AppCrash>)> = by_mod.values().collect();
    mods.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let mut r = CheckResult::new(
        ID,
        if f.app_crashes.len() >= 5 {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        format!(
            "{} app crash(es) in {} faulting module(s), {} hang(s)",
            f.app_crashes.len(),
            mods.len(),
            f.app_hangs.len()
        ),
    );
    const SYSTEM_DLLS: &[&str] = &[
        "ntdll.dll",
        "kernelbase.dll",
        "ucrtbase.dll",
        "msvcrt.dll",
        "kernel32.dll",
    ];
    for (name, list) in mods.iter().take(10) {
        let apps = top_counts(list.iter().map(|c| c.app.clone()));
        let exc = top_counts(list.iter().map(|c| c.exception.clone()));
        r.push(format!(
            "{name} x{}: apps {}; exceptions {}",
            list.len(),
            fmt_counts(&apps, 4),
            fmt_counts(&exc, 3)
        ));
        if SYSTEM_DLLS.contains(&name.to_ascii_lowercase().as_str()) && apps.len() >= 3 {
            r.raise(CheckStatus::Warn);
            r.push(format!(
                "  {name} crashes in {} different apps: system-wide instability (RAM/OC) or a shared injected DLL",
                apps.len()
            ));
        }
    }
    if mods.len() > 10 {
        r.push(format!("(+{} more modules)", mods.len() - 10));
    }
    if !f.app_hangs.is_empty() {
        let hangs = top_counts(f.app_hangs.iter().map(|h| h.what.clone()));
        r.push(format!("hangs: {}", fmt_counts(&hangs, 6)));
    }
    if wer_dumps > 0 {
        r.push(format!(
            "{wer_dumps} WER/CrashDumps dump file(s) present (wer/inventory.json)"
        ));
    }
    r
}

fn check_service_crashes(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "crash.services";
    if let Some(u) = events_unknown(ID, "service crashes", i) {
        return u;
    }
    if f.service_crashes.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No service crashes (Service Control Manager 7031/7034)",
        );
    }
    let c = top_counts(f.service_crashes.iter().map(|s| s.what.clone()));
    CheckResult::new(
        ID,
        if f.service_crashes.len() >= 5 {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        format!(
            "{} service crash(es) (SCM 7031/7034)",
            f.service_crashes.len()
        ),
    )
    .ev(fmt_counts(&c, 10))
}

// ---------------------------------------------------------------------------------------------
// 3. Hardware signals
// ---------------------------------------------------------------------------------------------

fn check_whea(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.whea";
    if let Some(u) = events_unknown(ID, "WHEA", i) {
        return u;
    }
    if f.whea.is_empty() {
        return CheckResult::new(ID, CheckStatus::Ok, "No WHEA hardware errors in the window");
    }
    let fatal = f.whea_fatal();
    let mut r = CheckResult::new(
        ID,
        if fatal > 0 {
            CheckStatus::Bad
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} WHEA hardware error(s): {fatal} fatal, {} corrected",
            f.whea.len(),
            f.whea.len() - fatal
        ),
    );
    let mut by_id: BTreeMap<u32, Vec<&Whea>> = BTreeMap::new();
    for w in &f.whea {
        by_id.entry(w.id).or_default().push(w);
    }
    for (id, list) in &by_id {
        let times: Vec<Option<Timestamp>> = list.iter().map(|w| w.time).collect();
        r.push(format!(
            "WHEA-Logger {id} ({}) x{} ({})",
            whea_id_meaning(*id),
            list.len(),
            span(&times)
        ));
        let groups = top_counts(list.iter().map(|w| {
            let mut s = format!("source={}", w.source);
            if let Some(t) = &w.etype {
                s.push_str(&format!(" type={t}"));
            }
            if let Some(c) = &w.component {
                s.push_str(&format!(" component={c}"));
            }
            s
        }));
        r.push(format!("  {}", fmt_counts(&groups, 4)));
        let apics = top_counts(list.iter().filter_map(|w| w.apic.clone()));
        if !apics.is_empty() {
            let note = if apics.len() == 1 && list.len() >= 3 {
                " -> all on ONE core: suspect that core/CPU (or its OC/undervolt)"
            } else {
                ""
            };
            r.push(format!("  APIC IDs: {}{note}", fmt_counts(&apics, 6)));
        }
        let pcie = top_counts(list.iter().filter_map(|w| w.pcie.clone()));
        if !pcie.is_empty() {
            r.push(format!(
                "  PCIe devices: {} (match to a device in pnputil / Device Manager)",
                fmt_counts(&pcie, 4)
            ));
        }
    }
    r
}

fn check_tdr(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.gpu_tdr";
    if let Some(u) = events_unknown(ID, "GPU TDR", i) {
        return u;
    }
    let lkr: Vec<String> = i
        .dumps
        .as_ref()
        .map(|d| {
            d.iter()
                .filter(|e| e.mtime().is_some_and(|t| t >= i.env.cutoff))
                .filter(|e| is_gpu_lkr(&e.source))
                .map(|e| lkr_folder(&e.source).unwrap_or_else(|| e.file_name().to_string()))
                .collect()
        })
        .unwrap_or_default();
    let lkr_problem = collector_health(&i.env, COLL_CRASH_DUMPS, &["livekernelreports"]);
    let r = tdr_inner(i, f, lkr);
    match lkr_problem {
        Coll::Problem { why, admin } => r
            .ev(format!(
                "LiveKernelReports not fully readable{}: {why}",
                if admin { " (needs admin)" } else { "" }
            ))
            .admin(admin),
        _ => r,
    }
}

/// A GPU live kernel report: `LiveKernelReports\WATCHDOG\...` (TDR live dumps) or a folder /
/// file named `VIDEO_TDR*` / `VIDEO_ENGINE_TIMEOUT*`. Exact names only: `PoW32kWatchdog`
/// (power/Win32k watchdog) and other `*watchdog*` folders are not GPU resets.
fn is_gpu_lkr(source: &str) -> bool {
    if !source.to_ascii_lowercase().contains("livekernelreports") {
        return false;
    }
    let f = lkr_folder(source).unwrap_or_default().to_ascii_uppercase();
    let file = basename(source).to_ascii_uppercase();
    let video = |s: &str| s.starts_with("VIDEO_TDR") || s.starts_with("VIDEO_ENGINE_TIMEOUT");
    f == "WATCHDOG" || video(&f) || video(&file)
}

fn tdr_inner(i: &Inputs, f: &Facts, lkr: Vec<String>) -> CheckResult {
    const ID: &str = "hw.gpu_tdr";
    let gpus: Vec<String> = i
        .cim_rows("Win32_VideoController")
        .iter()
        .map(|g| {
            format!(
                "{} (driver {} {})",
                gs(g, "Name").unwrap_or_else(|| "?".into()),
                gs(g, "DriverVersion").unwrap_or_else(|| "?".into()),
                gt(g, "DriverDate").map_or(String::new(), fmt_day)
            )
        })
        .collect();
    if f.tdr.is_empty() && lkr.is_empty() {
        let mut r = CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No GPU driver timeouts/resets (Display 4101, nvlddmkm, amdkmdag)",
        );
        if !gpus.is_empty() {
            r.push(format!("GPU: {}", gpus.join("; ")));
        }
        return r;
    }
    let mut r = CheckResult::new(
        ID,
        if f.tdr.len() >= 5 {
            CheckStatus::Bad
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} GPU timeout/reset event(s), {} GPU live kernel report(s)",
            f.tdr.len(),
            lkr.len()
        ),
    );
    let by = top_counts(f.tdr.iter().map(|t| format!("{} {}", t.provider, t.id)));
    if !by.is_empty() {
        let times: Vec<Option<Timestamp>> = f.tdr.iter().map(|t| t.time).collect();
        r.push(format!("{} ({})", fmt_counts(&by, 5), span(&times)));
    }
    if !lkr.is_empty() {
        r.push(format!(
            "LiveKernelReports: {}",
            fmt_counts(&top_counts(lkr.into_iter()), 5)
        ));
    }
    if !gpus.is_empty() {
        r.push(format!("GPU: {}", gpus.join("; ")));
    }
    r
}

fn lkr_folder(source: &str) -> Option<String> {
    let low = source.to_ascii_lowercase();
    let p = low.find("livekernelreports")? + "livekernelreports".len();
    let rest = source.get(p..)?.trim_start_matches(['\\', '/']);
    let sep = rest.find(['\\', '/'])?;
    Some(rest.get(..sep)?.to_string())
}

fn check_disk_events(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.disk_events";
    if let Some(u) = events_unknown(ID, "disk/NTFS errors", i) {
        return u;
    }
    if f.disk_events.is_empty() && f.volmgr.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No disk/NTFS/volmgr errors (disk 7/51/153, Ntfs 55/98/137, volmgr 45/46/161)",
        );
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Warn,
        format!(
            "{} disk/NTFS error(s), {} volmgr dump-device event(s)",
            f.disk_events.len(),
            f.volmgr.len()
        ),
    );
    let groups = top_counts(f.disk_events.iter().chain(&f.volmgr).map(|e| {
        format!(
            "{} {} ({}) on {}",
            e.provider,
            e.id,
            disk_event_meaning(&e.provider, e.id),
            e.what
        )
    }));
    for (g, n) in groups.iter().take(12) {
        r.push(format!("{g} x{n}"));
    }
    let times: Vec<Option<Timestamp>> = f
        .disk_events
        .iter()
        .chain(&f.volmgr)
        .map(|e| e.time)
        .collect();
    r.push(span(&times));
    let strong = f.disk_events.iter().any(|e| {
        let p = e.provider.to_ascii_lowercase();
        (p == "disk" && e.id == 7) || (p.ends_with("ntfs") && e.id == 55)
    }) || f.volmgr.iter().any(|e| e.id == 161)
        || f.disk_events.len() >= 5;
    if strong {
        r.status = CheckStatus::Bad;
    }
    r
}

fn disk_event_meaning(provider: &str, id: u32) -> &'static str {
    let p = provider.to_ascii_lowercase();
    match (p.trim_start_matches("microsoft-windows-"), id) {
        ("disk", 7) => "bad block",
        ("disk", 51) => "error during paging I/O",
        ("disk", 153) => "I/O retried (timeouts/resets)",
        ("ntfs", 55) => "file system structure corrupt",
        ("ntfs", 98) => "volume needs chkdsk",
        ("ntfs", 137) => "NTFS transaction/resource error",
        ("volmgr", 45) => "crash dump driver failed to load",
        ("volmgr", 46) => "crash dump initialization failed",
        ("volmgr", 161) => "crash dump file creation FAILED",
        _ => "storage event",
    }
}

fn check_memdiag(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.memory_diagnostic";
    if let Some(u) = events_unknown(ID, "Memory Diagnostic", i) {
        return u;
    }
    if f.memdiag.is_empty() {
        return CheckResult::unknown(
            ID,
            "Windows Memory Diagnostic: no results in the window (not run)",
            "RAM has not been tested by Windows recently; memtest86 is more thorough anyway",
        );
    }
    let errors = f.memdiag.iter().filter(|m| m.1 == Some(true)).count();
    let clean = f.memdiag.iter().filter(|m| m.1 == Some(false)).count();
    let mut r = CheckResult::new(
        ID,
        if errors > 0 {
            CheckStatus::Bad
        } else if clean > 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Unknown
        },
        format!(
            "Windows Memory Diagnostic: {} result(s), {errors} with errors, {clean} clean",
            f.memdiag.len()
        ),
    );
    for (e, res) in &f.memdiag {
        r.push(format!(
            "{} id {}: {} ({})",
            fmt_opt_ts(e.time),
            e.id,
            match res {
                Some(true) => "ERRORS DETECTED",
                Some(false) => "no errors",
                None => "result text unavailable (offline); check events/raw",
            },
            e.what
        ));
    }
    r
}

fn check_thermal(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.thermal";
    let zones: Vec<(String, f64)> = i
        .cim_rows("MSAcpi_ThermalZoneTemperature")
        .iter()
        .filter_map(|z| {
            let k = gn(z, "CurrentTemperature")?;
            Some((
                gs(z, "InstanceName").unwrap_or_else(|| "?".into()),
                k / 10.0 - 273.15,
            ))
        })
        .collect();
    let sampled = sensors_line(i);
    if i.events.is_err() && zones.is_empty() {
        let mut r = CheckResult::unknown(
            ID,
            "Thermal events/temperatures not available",
            i.events.clone().err().unwrap_or_default(),
        );
        r.evidence.extend(sampled);
        return r;
    }
    let severe: Vec<&Tev> = f
        .thermal
        .iter()
        .filter(|t| {
            let l = t.what.to_ascii_lowercase();
            l.contains("shut") || l.contains("critical") || l.contains("throttl")
        })
        .collect();
    let hot: Vec<&(String, f64)> = zones.iter().filter(|z| z.1 >= 90.0).collect();
    let mut r = CheckResult::new(
        ID,
        if !severe.is_empty() || !hot.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        format!(
            "{} thermal event(s) ({} mention shutdown/critical/throttling)",
            f.thermal.len(),
            severe.len()
        ),
    );
    if !f.thermal.is_empty() {
        let g = top_counts(f.thermal.iter().map(|t| format!("{} {}", t.provider, t.id)));
        r.push(format!(
            "{} (Kernel-Power 125/137 at boot are usually informational)",
            fmt_counts(&g, 5)
        ));
    }
    for t in severe.iter().take(5) {
        r.push(format!("{} {}", fmt_opt_ts(t.time), t.what));
    }
    if !zones.is_empty() {
        let z: Vec<String> = zones
            .iter()
            .map(|(n, c)| format!("{} {c:.0}C", basename(n)))
            .collect();
        r.push(format!(
            "ACPI thermal zones now: {} (ACPI zones are often inaccurate)",
            z.join(", ")
        ));
    }
    if let Ok(s) = &i.sensors
        && s.max_thermal_c.is_some_and(|t| t >= 90.0)
    {
        r.raise(CheckStatus::Warn);
    }
    r.evidence.extend(sampled);
    r
}

/// One line about the background sampler (CPU clock, load, thermal zones while collecting).
fn sensors_line(i: &Inputs) -> Option<String> {
    let s = i.sensors.as_ref().ok().filter(|s| s.samples > 0)?;
    let mut parts = Vec::new();
    if let (Some(lo), Some(hi)) = (s.min_effective_mhz, s.max_effective_mhz) {
        parts.push(format!(
            "CPU effective clock {lo:.0}-{hi:.0} MHz{}",
            s.rated_mhz
                .map(|r| format!(" (rated {r} MHz)"))
                .unwrap_or_default()
        ));
    }
    if let Some(u) = s.max_cpu_util_pct {
        parts.push(format!("load max {u:.0}%"));
    }
    let zones: Vec<String> = s
        .thermal_zones
        .iter()
        .map(|z| {
            let name = basename(&z.name);
            match &z.note {
                Some(n) if !z.plausible => format!("{name} {:.0} C [{n}]", z.max_c),
                _ => format!("{name} max {:.0} C", z.max_c),
            }
        })
        .collect();
    if !zones.is_empty() {
        parts.push(format!("thermal zones: {}", zones.join(", ")));
    }
    Some(format!(
        "During collection ({} samples over {:.0}s): {}",
        s.samples,
        s.duration_ms as f64 / 1000.0,
        if parts.is_empty() {
            "no sensor data".to_string()
        } else {
            parts.join("; ")
        }
    ))
}

/// WHEA errors counted in the HWiNFO logs (highest "Total Errors" value).
fn hwinfo_whea(i: &Inputs) -> usize {
    i.hwinfo.as_ref().map_or(0, |s| {
        s.files
            .iter()
            .filter_map(|f| f.whea_errors)
            .fold(0.0f64, f64::max) as usize
    })
}

fn check_hwinfo(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "hw.hwinfo";
    const HINT: &str = "optional: run HWiNFO64 sensors-only with logging while gaming";
    let s = match &i.hwinfo {
        Ok(s) => s,
        Err(e) => return CheckResult::unknown(ID, "HWiNFO log search did not run", e.clone()),
    };
    if s.files.is_empty() {
        let mut r = CheckResult::new(ID, CheckStatus::Ok, format!("No HWiNFO log found ({HINT})"));
        for sk in s.skipped.iter().take(3) {
            r.push(format!("{} ({}): {}", sk.source, sk.modified, sk.why));
        }
        return r;
    }
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut cpu_max: Option<f64> = None;
    for f in &s.files {
        r.push(format!(
            "{}: {} rows, {} -> {} (the last row is the moment before a crash if logging ran until it){}",
            basename(&f.source),
            f.rows,
            f.first_row.as_deref().unwrap_or("?"),
            f.last_row.as_deref().unwrap_or("?"),
            if f.truncated { "; last 64 MB only" } else { "" }
        ));
        if let Some(t) = f.cpu_temp_max_c {
            cpu_max = Some(cpu_max.map_or(t, |m| m.max(t)));
            r.push(format!(
                "  CPU max {t:.1} C ({})",
                f.cpu_temp_column.as_deref().unwrap_or("?")
            ));
        }
        if let Some(t) = f.gpu_temp_max_c {
            r.push(format!(
                "  GPU max {t:.1} C ({})",
                f.gpu_temp_column.as_deref().unwrap_or("?")
            ));
        }
        for v in f.voltages.iter().take(8) {
            r.push(format!(
                "  {}{}: {:.3}-{:.3} V, last {:.3} V",
                v.column,
                v.sensor
                    .as_deref()
                    .map(|s| format!(" [{s}]"))
                    .unwrap_or_default(),
                v.min,
                v.max,
                v.last
            ));
        }
        if let Some(w) = f.whea_errors {
            r.push(format!(
                "  WHEA errors: {w:.0} ({})",
                f.whea_column.as_deref().unwrap_or("?")
            ));
        }
        if !f.note.is_empty() {
            r.push(format!("  note: {}", f.note));
        }
    }
    let whea = hwinfo_whea(i);
    let mut issues = Vec::new();
    if whea > 0 {
        r.raise(CheckStatus::Bad);
        issues.push(format!(
            "{whea} WHEA hardware error(s) logged (CPU/RAM instability: test with XMP/EXPO and PBO off)"
        ));
    }
    if let Some(t) = cpu_max.filter(|t| *t >= 95.0) {
        r.raise(CheckStatus::Warn);
        issues.push(format!(
            "CPU reached {t:.0} C (check cooler, paste, fan curve)"
        ));
    }
    r.title = if issues.is_empty() {
        format!(
            "{} HWiNFO log(s): CPU max {}, no WHEA errors",
            s.files.len(),
            cpu_max.map_or("?".into(), |t| format!("{t:.0} C"))
        )
    } else {
        format!("HWiNFO log: {}", issues.join("; "))
    };
    r
}

/// What an earlier crashlogs stability test (`stress/*-stress.txt`) showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StressClass {
    /// No FINISHED line: the PC crashed/froze (or the window was closed) during the test.
    Unfinished,
    Pass,
    Memory,
    Cpu,
    Whea,
    Thermal,
    /// FAIL without a known cause.
    Fail,
    /// The window was closed / Ctrl+C during the test: no evidence either way.
    Cancelled,
}

fn stress_class(s: &StressFile) -> StressClass {
    if s.finished.is_none() {
        return StressClass::Unfinished;
    }
    if s.result
        .as_deref()
        .is_some_and(|r| r.starts_with("CANCELLED"))
    {
        return StressClass::Cancelled;
    }
    match (s.cause.as_deref(), s.result.as_deref()) {
        (Some("memory"), _) => StressClass::Memory,
        (Some("cpu"), _) => StressClass::Cpu,
        (Some("whea"), _) => StressClass::Whea,
        (Some("thermal"), _) => StressClass::Thermal,
        (_, Some("PASS")) => StressClass::Pass,
        _ => StressClass::Fail,
    }
}

/// Crash/unexpected-restart events within 24 h after `start`.
fn crashes_after(f: &Facts, start: Timestamp) -> Vec<String> {
    let end = add_secs(start, 86_400);
    let within = |t: Option<Timestamp>| t.filter(|t| *t >= start && *t <= end);
    let mut v: Vec<(Timestamp, String)> = Vec::new();
    for b in &f.bsods {
        if let Some(t) = within(b.time) {
            v.push((t, format!("BSOD {} at {}", code_name(b.code), fmt_ts(t))));
        }
    }
    for k in &f.kp41 {
        if let Some(t) = within(k.time) {
            let code = k
                .bugcheck
                .map_or(String::new(), |c| format!(", bugcheck {}", code_str(c)));
            v.push((
                t,
                format!(
                    "Kernel-Power 41 (unexpected restart{code}) at {}",
                    fmt_ts(t)
                ),
            ));
        }
    }
    for e in &f.e6008 {
        if let Some(t) = within(e.time) {
            v.push((
                t,
                format!("EventLog 6008 unexpected shutdown at {}", fmt_ts(t)),
            ));
        }
    }
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

fn check_stress(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "hw.stress";
    let tests = match &i.stress {
        Ok(t) => t,
        Err(e) => {
            return CheckResult::unknown(ID, "Earlier stability tests not available", e.clone());
        }
    };
    let Some((name, s)) = tests.first() else {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No crashlogs stability test has run yet",
        )
        .ev("it runs after the archive is saved (default 5 minutes, or: crashlogs.exe stress)");
    };
    let started = s
        .started
        .as_deref()
        .map(ascii)
        .unwrap_or_else(|| "?".into());
    let verdict = s.verdict.as_deref().map(ascii).unwrap_or_default();
    let mut r = match stress_class(s) {
        StressClass::Unfinished => {
            let mut r = CheckResult::new(
                ID,
                CheckStatus::Bad,
                format!(
                    "The previous stability test did not finish - the PC probably crashed under load ({started})"
                ),
            );
            if let Some(p) = s.running_phase() {
                r.push(format!("it stopped during the {} phase", ascii(p)));
            }
            match s.started_time() {
                Some(t) => {
                    let c = crashes_after(f, t);
                    if c.is_empty() {
                        r.push("no BSOD/Kernel-Power 41/6008 event found in the 24h after it started (or the window was just closed)");
                    }
                    for line in c.iter().take(5) {
                        r.push(format!("after it started: {line}"));
                    }
                }
                None => r.push("start time unreadable"),
            }
            r
        }
        StressClass::Pass => CheckResult::new(
            ID,
            CheckStatus::Ok,
            format!("The previous stability test passed ({started})"),
        )
        .ev(verdict),
        StressClass::Thermal => CheckResult::new(
            ID,
            CheckStatus::Warn,
            format!("The previous stability test was stopped: overheating ({started})"),
        )
        .ev(verdict),
        StressClass::Cancelled => CheckResult::new(
            ID,
            CheckStatus::Ok,
            format!(
                "The previous stability test was cancelled (window closed) ({started}): no result"
            ),
        ),
        StressClass::Memory | StressClass::Cpu | StressClass::Whea | StressClass::Fail => {
            CheckResult::new(
                ID,
                CheckStatus::Bad,
                format!("The previous stability test FAILED ({started})"),
            )
            .ev(verdict)
        }
    };
    if s.injected {
        r.push("NOTE: fault injection was active (CRASHLOGS_STRESS_INJECT): a deliberate test of the tool, not a real error");
    }
    if s.error_lines > 0 {
        r.push(format!("{} error line(s) in the test log", s.error_lines));
    }
    if let Some(w) = &s.whea_during {
        r.push(format!("WHEA events during the test: {}", ascii(w)));
    }
    if let Some(t) = &s.throttling {
        r.push(format!("throttling: {}", ascii(t)));
    }
    r.push(format!("file: {}/{}", model::STRESS_DIR, ascii(name)));
    for (n, o) in tests.iter().skip(1).take(4) {
        let what = match stress_class(o) {
            StressClass::Unfinished => "did NOT finish (crash?)",
            StressClass::Pass => "passed",
            StressClass::Thermal => "stopped (overheating)",
            StressClass::Cancelled => "cancelled (window closed)",
            _ => "FAILED",
        };
        r.push(format!(
            "earlier test {}: {what} ({})",
            o.started
                .as_deref()
                .map(ascii)
                .unwrap_or_else(|| "?".into()),
            ascii(n)
        ));
    }
    r
}

// ---------------------------------------------------------------------------------------------
// 4. Dump readiness
// ---------------------------------------------------------------------------------------------

fn dump_type_meaning(n: u64) -> &'static str {
    match n {
        0 => "none (dumps DISABLED)",
        1 => "complete memory dump",
        2 => "kernel memory dump",
        3 => "small memory dump (minidump)",
        7 => "automatic memory dump",
        _ => "unusual value",
    }
}

fn enable_dumps_instructions(offline: bool) -> Vec<String> {
    let mut v = vec![
        "HOW TO ENABLE SMALL MEMORY DUMPS (running Windows, admin cmd):".to_string(),
        "  reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl\" /v CrashDumpEnabled /t REG_DWORD /d 3 /f".to_string(),
        "  reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\CrashControl\" /v MinidumpDir /t REG_EXPAND_SZ /d %SystemRoot%\\Minidump /f".to_string(),
        "  (GUI: sysdm.cpl > Advanced > Startup and Recovery > Settings > Small memory dump; keep a \
         system-managed pagefile on C:)"
            .to_string(),
    ];
    if offline {
        v.push("FROM WinRE (target Windows on E: here; check the letter with dir):".to_string());
        v.push("  reg load HKLM\\OFF E:\\Windows\\System32\\config\\SYSTEM".to_string());
        v.push("  reg query HKLM\\OFF\\Select /v Current   (ControlSet00N; usually 1)".to_string());
        v.push("  reg add \"HKLM\\OFF\\ControlSet001\\Control\\CrashControl\" /v CrashDumpEnabled /t REG_DWORD /d 3 /f".to_string());
        v.push("  reg unload HKLM\\OFF".to_string());
    }
    v
}

fn check_dump_config(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "dump.config";
    let cc = match &i.crash_control {
        Ok(c) => c,
        Err(e) => {
            return CheckResult::unknown(
                ID,
                "Crash dump settings (CrashControl) not available",
                e.clone(),
            );
        }
    };
    let v = Value::Object(cc.clone());
    let Some(t) = gu(&v, "CrashDumpEnabled") else {
        return CheckResult::unknown(
            ID,
            "CrashDumpEnabled not set in CrashControl",
            format!(
                "values present: {}",
                cc.keys().cloned().collect::<Vec<_>>().join(", ")
            ),
        );
    };
    let mut r = CheckResult::new(
        ID,
        match t {
            0 => CheckStatus::Bad,
            1 | 2 | 3 | 7 => CheckStatus::Ok,
            _ => CheckStatus::Warn,
        },
        format!("CrashDumpEnabled={t}: {}", dump_type_meaning(t)),
    );
    let auto = gu(&v, "AutoReboot");
    r.push(format!(
        "AutoReboot={} ({}); DumpFile={}; MinidumpDir={}; AlwaysKeepMemoryDump={}{}",
        auto.map_or("?".into(), |a| a.to_string()),
        match auto {
            Some(0) => "stays on the blue screen: the user can read the stop code",
            Some(_) => "reboots automatically after a BSOD",
            None => "unknown",
        },
        gs(&v, "DumpFile").unwrap_or_else(|| "?".into()),
        gs(&v, "MinidumpDir").unwrap_or_else(|| "?".into()),
        gu(&v, "AlwaysKeepMemoryDump").map_or("-".into(), |a| a.to_string()),
        gs(&v, "DedicatedDumpFile")
            .map(|d| format!("; DedicatedDumpFile={d}"))
            .unwrap_or_default()
    ));
    if t == 0 {
        for l in enable_dumps_instructions(i.env.offline) {
            r.push(l);
        }
    }
    r
}

/// Pagefile entries from `PagingFiles` (REG_MULTI_SZ): (drive letter or '?', min MB, max MB).
type PageFileEntry = (char, Option<u64>, Option<u64>);

fn paging_files(mm: &Map<String, Value>) -> Option<Vec<PageFileEntry>> {
    let v = mm
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PagingFiles"))?
        .1;
    let items: Vec<String> = match v {
        Value::Array(a) => a.iter().filter_map(val_str).collect(),
        Value::String(s) => s
            .split(['\n', '\0'])
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => Vec::new(),
    };
    Some(
        items
            .iter()
            .filter_map(|s| {
                let mut it = s.split_whitespace();
                let path = it.next()?;
                let letter = path.chars().next()?.to_ascii_uppercase();
                let min = it.next().and_then(|x| x.parse().ok());
                let max = it.next().and_then(|x| x.parse().ok());
                Some((letter, min, max))
            })
            .collect(),
    )
}

fn system_drive(i: &Inputs) -> char {
    i.cim_rows("Win32_OperatingSystem")
        .first()
        .and_then(|o| gs(o, "SystemDrive"))
        .and_then(|s| s.chars().next())
        .map_or('C', |c| c.to_ascii_uppercase())
}

fn ram_bytes(i: &Inputs) -> Option<u64> {
    i.cim_rows("Win32_ComputerSystem")
        .first()
        .and_then(|c| gu(c, "TotalPhysicalMemory"))
        .or_else(|| {
            let sum: u64 = sat_sum(
                i.cim_rows("Win32_PhysicalMemory")
                    .iter()
                    .filter_map(|m| gu(m, "Capacity")),
            );
            (sum > 0).then_some(sum)
        })
}

fn check_pagefile(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "dump.pagefile";
    let sys = system_drive(i);
    let usage = i.cim("Win32_PageFileUsage");
    let entries = i.memory_management.as_ref().ok().and_then(paging_files);
    let dump_type = i
        .crash_control
        .as_ref()
        .ok()
        .and_then(|c| gu(&Value::Object(c.clone()), "CrashDumpEnabled"));
    let dedicated = i
        .crash_control
        .as_ref()
        .ok()
        .and_then(|c| gs(&Value::Object(c.clone()), "DedicatedDumpFile"));
    let Some(entries) = entries else {
        if let Ok(u) = usage {
            let mut r = CheckResult::new(
                ID,
                CheckStatus::Ok,
                format!("{} pagefile(s) in use", u.len()),
            );
            for p in u {
                r.push(format!(
                    "{} {} MB",
                    gs(p, "Name").unwrap_or_default(),
                    gu(p, "AllocatedBaseSize").unwrap_or(0)
                ));
            }
            if u.is_empty() {
                r.status = CheckStatus::Bad;
                r.title = "No pagefile in use: crash dumps cannot be written".into();
            }
            return r;
        }
        return CheckResult::unknown(
            ID,
            "Pagefile configuration not available",
            i.memory_management
                .clone()
                .err()
                .unwrap_or_else(|| "PagingFiles value missing".into()),
        );
    };
    let on_sys: Vec<&PageFileEntry> = entries
        .iter()
        .filter(|e| e.0 == '?' || e.0 == sys)
        .collect();
    let desc: Vec<String> = entries
        .iter()
        .map(|(l, a, b)| match (a, b) {
            (Some(0), Some(0)) | (None, None) => format!("{l}: system-managed"),
            _ => format!("{l}: {}-{} MB", a.unwrap_or(0), b.unwrap_or(0)),
        })
        .collect();
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "Pagefile: {}",
            if desc.is_empty() {
                "NONE".into()
            } else {
                desc.join(", ")
            }
        ),
    );
    let dumps_on = dump_type.is_some_and(|t| t != 0);
    if on_sys.is_empty() && dedicated.is_none() {
        r.status = if dumps_on || dump_type.is_none() {
            CheckStatus::Bad
        } else {
            CheckStatus::Warn
        };
        r.title = format!(
            "No pagefile on the system drive {sys}: ({})",
            if desc.is_empty() {
                "none at all".into()
            } else {
                desc.join(", ")
            }
        );
        r.push(format!("kernel crash dumps are written via the pagefile on the boot volume: without one on {sys}: no dump is saved"));
        r.push("fix: sysdm.cpl > Advanced > Performance Settings > Advanced > Virtual memory > System managed size on C:");
    } else if dump_type == Some(1)
        && let Some(ram) = ram_bytes(i)
        && let Some((_, _, Some(max))) = on_sys.first().map(|x| **x)
        && max > 0
        && max.saturating_mul(1024 * 1024) < ram
    {
        r.status = CheckStatus::Warn;
        r.push(format!(
            "complete dump configured but pagefile max {max} MB < RAM {} MB",
            ram / 1024 / 1024
        ));
    }
    if let Ok(u) = usage {
        let s: Vec<String> = u
            .iter()
            .map(|p| {
                format!(
                    "{} {} MB",
                    gs(p, "Name").unwrap_or_default(),
                    gu(p, "AllocatedBaseSize").unwrap_or(0)
                )
            })
            .collect();
        if !s.is_empty() {
            r.push(format!("in use: {}", s.join(", ")));
        }
    }
    if let Some(d) = dedicated {
        r.push(format!("DedicatedDumpFile: {d}"));
    }
    r
}

fn check_free_space(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "dump.free_space";
    let sys = system_drive(i);
    let from_cim = i.cim_rows("Win32_Volume").iter().find_map(|v| {
        let dl = gs(v, "DriveLetter")?;
        if dl.chars().next()?.to_ascii_uppercase() != sys {
            return None;
        }
        Some((gu(v, "FreeSpace")?, gu(v, "Capacity")?))
    });
    let (free, total, src) = match (from_cim, i.target_free) {
        (Some((f, t)), _) => (f, t, format!("{sys}: (Win32_Volume)")),
        (None, Some((f, t))) => (f, t, "target system volume (measured now)".to_string()),
        _ => {
            return CheckResult::unknown(
                ID,
                format!("Free space on {sys}: unknown"),
                "no Win32_Volume data and the volume could not be measured",
            );
        }
    };
    let gb = free as f64 / 1e9;
    let pct = if total > 0 {
        free as f64 * 100.0 / total as f64
    } else {
        0.0
    };
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "Free space on {src}: {gb:.1} GB of {:.0} GB ({pct:.0}%)",
            total as f64 / 1e9
        ),
    );
    if gb < 2.0 {
        r.status = CheckStatus::Bad;
        r.push("under 2 GB: dumps, updates and the pagefile can fail; free space first");
    } else if pct < 10.0 || gb < 5.0 {
        r.status = CheckStatus::Warn;
        r.push("low free space (<10% or <5 GB)");
    }
    let dump_type = i
        .crash_control
        .as_ref()
        .ok()
        .and_then(|c| gu(&Value::Object(c.clone()), "CrashDumpEnabled"));
    let keep = i
        .crash_control
        .as_ref()
        .ok()
        .and_then(|c| gu(&Value::Object(c.clone()), "AlwaysKeepMemoryDump"));
    if gb < 25.0 && matches!(dump_type, Some(1 | 2 | 7)) && keep != Some(1) {
        r.push("under 25 GB free: Windows deletes MEMORY.DMP on client SKUs unless AlwaysKeepMemoryDump=1 (minidumps are kept)");
    }
    r
}

fn check_dump_write_failures(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "dump.write_failures";
    if let Some(u) = events_unknown(ID, "dump write failures", i) {
        return u;
    }
    if f.volmgr.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No dump-write failures (volmgr 45/46/161)",
        );
    }
    let n161 = f.volmgr.iter().filter(|e| e.id == 161).count();
    let mut r = CheckResult::new(
        ID,
        if n161 > 0 {
            CheckStatus::Bad
        } else {
            CheckStatus::Warn
        },
        format!(
            "Crash dumps are failing to write: volmgr 161 x{n161}, 45/46 x{}",
            f.volmgr.len() - n161
        ),
    );
    for e in f.volmgr.iter().rev().take(6) {
        r.push(format!(
            "{} volmgr {} ({})",
            fmt_opt_ts(e.time),
            e.id,
            disk_event_meaning("volmgr", e.id)
        ));
    }
    r.push("161 = dump file creation failed: no/too-small pagefile on the boot volume, low disk space, or a storage problem during the crash");
    r
}

#[derive(Debug, Default)]
struct DumpSet {
    mini: Vec<InvEntry>,
    full: Vec<InvEntry>,
    lkr: Vec<InvEntry>,
}

fn dump_set(d: &[InvEntry]) -> DumpSet {
    let mut s = DumpSet::default();
    for e in d {
        let l = e.source.to_ascii_lowercase();
        if l.contains("livekernelreports") {
            s.lkr.push(e.clone());
        } else if l.ends_with("memory.dmp") {
            s.full.push(e.clone());
        } else {
            s.mini.push(e.clone());
        }
    }
    s.mini.sort_by_key(InvEntry::mtime);
    s
}

fn check_dumps_present(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "dump.present";
    let mini_health = collector_health(&i.env, COLL_CRASH_DUMPS, &["minidump", "memory.dmp"]);
    let lkr_health = collector_health(&i.env, COLL_CRASH_DUMPS, &["livekernelreports"]);
    let d = match &i.dumps {
        Ok(d) => dump_set(d),
        Err(e) => {
            let mut r = CheckResult::unknown(ID, "Dump inventory not available", e.clone());
            if let Coll::Problem { why, admin } = &mini_health {
                r.push(why.clone());
                r.needs_admin |= *admin;
            }
            return r;
        }
    };
    // An unreadable Minidump folder looks exactly like "no dumps": never conclude from it.
    let unreadable = match &mini_health {
        Coll::Problem { why, admin } => Some((why.clone(), *admin)),
        _ if !i.env.elevated && d.mini.is_empty() && d.full.is_empty() => Some((
            "not elevated and no dump files listed: the Minidump folder is normally readable \
             only by administrators"
                .to_string(),
            true,
        )),
        _ => None,
    };
    if let Some((why, admin)) = unreadable {
        let mut r = CheckResult::unknown(
            ID,
            format!(
                "Crash dump folders not readable{}: {} minidump(s), {} MEMORY.DMP listed; {} BSOD(s) seen",
                if admin { " (needs admin)" } else { "" },
                d.mini.len(),
                d.full.len(),
                f.bsods.len()
            ),
            why,
        )
        .admin(admin);
        if let Coll::Problem { why, .. } = &lkr_health {
            r.push(format!("LiveKernelReports: {why}"));
        }
        return r;
    }
    let in_window = d
        .mini
        .iter()
        .filter(|m| m.mtime().is_some_and(|t| t >= i.env.cutoff))
        .count();
    let crashes = f.bsods.len();
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "{} minidump(s) ({in_window} in window), {} MEMORY.DMP, {} LiveKernelReports; {crashes} BSOD(s) seen",
            d.mini.len(),
            d.full.len(),
            d.lkr.len()
        ),
    );
    if crashes > 0 && in_window == 0 && d.full.is_empty() {
        r.status = CheckStatus::Bad;
        r.push("BSODs happened but no dumps exist: dumps disabled, failing to write (see volmgr/pagefile), or cleaned up by Disk Cleanup/Storage Sense");
    } else if crashes > in_window + d.full.len() && i.events.is_ok() {
        r.status = CheckStatus::Warn;
        r.push(format!(
            "fewer dumps ({}) than BSODs ({crashes}): some dumps were not written or were deleted",
            in_window + d.full.len()
        ));
    }
    for m in d.mini.iter().rev().take(8) {
        r.push(format!(
            "{} {} bytes, {}{}",
            m.file_name(),
            m.bytes.map_or("?".into(), |b| b.to_string()),
            m.mtime().map_or_else(|| or_q(&m.modified), fmt_ts),
            if m.copied_to.is_some() {
                ""
            } else {
                " (not copied)"
            }
        ));
    }
    for m in &d.full {
        r.push(format!(
            "MEMORY.DMP {} MB, {} ({}){}",
            m.bytes.unwrap_or(0) / 1024 / 1024,
            m.mtime().map_or_else(|| or_q(&m.modified), fmt_ts),
            if m.copied_to.is_some() {
                "copied"
            } else {
                "not copied (run without --lite to include it)"
            },
            if m.note.is_empty() {
                String::new()
            } else {
                format!("; {}", m.note)
            }
        ));
    }
    if !d.lkr.is_empty() {
        let folders = top_counts(d.lkr.iter().filter_map(|e| lkr_folder(&e.source)));
        r.push(format!("LiveKernelReports: {}", fmt_counts(&folders, 6)));
    }
    if let Coll::Problem { why, admin } = lkr_health {
        r.push(format!(
            "LiveKernelReports not fully readable{}: {why}",
            if admin { " (needs admin)" } else { "" }
        ));
        r.needs_admin |= admin;
    }
    r
}

// ---------------------------------------------------------------------------------------------
// 5. Storage health
// ---------------------------------------------------------------------------------------------

fn health_status(v: Option<&Value>) -> (CheckStatus, String) {
    let Some(v) = v else {
        return (CheckStatus::Unknown, "?".into());
    };
    if let Some(n) = val_u64(v) {
        return match n {
            0 => (CheckStatus::Ok, "Healthy".into()),
            1 => (CheckStatus::Warn, "Warning".into()),
            2 => (CheckStatus::Bad, "Unhealthy".into()),
            _ => (CheckStatus::Unknown, format!("Unknown({n})")),
        };
    }
    let s = val_str(v).unwrap_or_default();
    let l = s.to_ascii_lowercase();
    let st = if l == "healthy" {
        CheckStatus::Ok
    } else if l == "warning" {
        CheckStatus::Warn
    } else if l == "unhealthy" {
        CheckStatus::Bad
    } else {
        CheckStatus::Unknown
    };
    (st, s)
}

fn op_status_names(v: Option<&Value>) -> (CheckStatus, String) {
    let Some(v) = v else {
        return (CheckStatus::Unknown, "?".into());
    };
    let items: Vec<Value> = match v {
        Value::Array(a) => a.clone(),
        other => vec![other.clone()],
    };
    let mut worst = CheckStatus::Ok;
    let mut names = Vec::new();
    for it in &items {
        let (s, name) = match val_u64(it) {
            Some(n) => match n {
                2 => (CheckStatus::Ok, "OK"),
                3 => (CheckStatus::Warn, "Degraded"),
                4 => (CheckStatus::Warn, "Stressed"),
                5 => (CheckStatus::Bad, "Predictive Failure"),
                6 => (CheckStatus::Bad, "Error"),
                7 => (CheckStatus::Bad, "Non-Recoverable Error"),
                10 => (CheckStatus::Warn, "Stopped"),
                11 => (CheckStatus::Ok, "In Service"),
                12 => (CheckStatus::Bad, "No Contact"),
                13 => (CheckStatus::Bad, "Lost Communication"),
                0xD00D => (CheckStatus::Warn, "In Maintenance"),
                _ => (CheckStatus::Warn, "other"),
            },
            None => {
                let s = val_str(it).unwrap_or_default();
                let l = s.to_ascii_lowercase();
                let st = if l == "ok" || l == "online" || l == "in service" {
                    CheckStatus::Ok
                } else if l.contains("fail") || l.contains("error") || l.contains("lost") {
                    CheckStatus::Bad
                } else {
                    CheckStatus::Warn
                };
                names.push(s);
                worst = worst.max(st);
                continue;
            }
        };
        worst = worst.max(s);
        names.push(name.to_string());
    }
    (worst, names.join("+"))
}

fn media_type(v: &Value) -> String {
    match gu(v, "MediaType") {
        Some(3) => "HDD".into(),
        Some(4) => "SSD".into(),
        Some(5) => "SCM".into(),
        Some(_) => "unspecified".into(),
        None => gs(v, "MediaType").unwrap_or_else(|| "?".into()),
    }
}

fn bus_type(v: &Value) -> String {
    match gu(v, "BusType") {
        Some(n) => match n {
            3 => "ATA".into(),
            7 => "USB".into(),
            8 => "RAID".into(),
            10 => "SAS".into(),
            11 => "SATA".into(),
            17 => "NVMe".into(),
            x => format!("bus{x}"),
        },
        None => gs(v, "BusType").unwrap_or_else(|| "?".into()),
    }
}

fn check_physical_disks(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "storage.physical_disks";
    let disks = i.cim("MSFT_PhysicalDisk");
    let drives = i.cim("Win32_DiskDrive");
    if disks.is_err() && drives.is_err() {
        return CheckResult::unknown(
            ID,
            "Physical disk health not available",
            disks.err().unwrap_or_default(),
        );
    }
    let drives = drives.unwrap_or(&[]);
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut n = 0;
    for d in disks.unwrap_or(&[]) {
        n += 1;
        let (hs, hname) = health_status(field(d, "HealthStatus"));
        let (os, oname) = op_status_names(field(d, "OperationalStatus"));
        for s in [hs, os] {
            if s != CheckStatus::Unknown {
                r.raise(s);
            }
        }
        r.push(format!(
            "{} [{} {}, {:.0} GB] health={hname} status={oname}",
            gs(d, "FriendlyName").unwrap_or_else(|| "?".into()),
            media_type(d),
            bus_type(d),
            gu(d, "Size").unwrap_or(0) as f64 / 1e9
        ));
    }
    for d in drives {
        let st = gs(d, "Status").unwrap_or_default();
        if !st.is_empty() && !st.eq_ignore_ascii_case("ok") {
            r.raise(if st.to_ascii_lowercase().contains("pred") {
                CheckStatus::Bad
            } else {
                CheckStatus::Warn
            });
            r.push(format!(
                "{}: Win32_DiskDrive Status={st} (SMART predicts failure if 'Pred Fail')",
                gs(d, "Model").unwrap_or_else(|| "?".into())
            ));
        }
        if n == 0 {
            r.push(format!(
                "{} {:.0} GB status={}",
                gs(d, "Model").unwrap_or_else(|| "?".into()),
                gu(d, "Size").unwrap_or(0) as f64 / 1e9,
                or_q(&st)
            ));
        }
    }
    r.title = match r.status {
        CheckStatus::Ok => format!(
            "{} physical disk(s), all report healthy",
            n.max(drives.len())
        ),
        _ => "A physical disk reports a health problem".into(),
    };
    r
}

fn check_reliability(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "storage.reliability";
    let not_elevated = !i.env.elevated && !i.env.offline;
    let rows = match i.cim("MSFT_StorageReliabilityCounter") {
        Ok(r) => r,
        Err(e) if not_elevated => {
            return CheckResult::unknown(
                ID,
                "Disk reliability counters not available (needs admin)",
                e,
            )
            .admin(true);
        }
        Err(e) => return CheckResult::unknown(ID, "Disk reliability counters not available", e),
    };
    if rows.is_empty() {
        return CheckResult::unknown(
            ID,
            if not_elevated {
                "Disk reliability counters: none reported (needs admin)"
            } else {
                "Disk reliability counters: none reported"
            },
            if not_elevated {
                "Get-StorageReliabilityCounter returns nothing without admin rights"
            } else {
                "empty: the storage driver exposes no counters"
            },
        )
        .admin(not_elevated);
    }
    // Rows without a single counter value (what a non-admin query returns) prove nothing.
    const COUNTERS: &[&str] = &[
        "Temperature",
        "Wear",
        "ReadErrorsUncorrected",
        "WriteErrorsUncorrected",
        "ReadErrorsTotal",
        "PowerOnHours",
    ];
    if rows
        .iter()
        .all(|c| COUNTERS.iter().all(|k| gu(c, k).is_none()))
    {
        return CheckResult::unknown(
            ID,
            if not_elevated {
                "Disk reliability counters empty (needs admin)"
            } else {
                "Disk reliability counters reported no values"
            },
            format!("{} disk(s) listed, every counter is null", rows.len()),
        )
        .admin(not_elevated);
    }
    let names: BTreeMap<String, String> = i
        .cim_rows("MSFT_PhysicalDisk")
        .iter()
        .filter_map(|d| Some((gs(d, "DeviceId")?, gs(d, "FriendlyName")?)))
        .collect();
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!("{} disk(s) with reliability counters", rows.len()),
    );
    for c in rows {
        let id = gs_any(c, &["PhysicalDiskDeviceId", "DeviceId"]).unwrap_or_else(|| "?".into());
        let name = gs(c, "FriendlyName")
            .or_else(|| names.get(&id).cloned())
            .unwrap_or_else(|| format!("disk {id}"));
        let temp = gu(c, "Temperature").filter(|t| *t > 0);
        let tmax = gu(c, "TemperatureMax").filter(|t| *t > 0);
        let wear = gu(c, "Wear");
        let ru = gu(c, "ReadErrorsUncorrected").unwrap_or(0);
        let wu = gu(c, "WriteErrorsUncorrected").unwrap_or(0);
        let mut flags = Vec::new();
        if ru > 0 || wu > 0 {
            r.raise(CheckStatus::Bad);
            flags.push("UNCORRECTED ERRORS");
        }
        if let Some(w) = wear {
            if w >= 90 {
                r.raise(CheckStatus::Bad);
                flags.push("WORN OUT");
            } else if w >= 70 {
                r.raise(CheckStatus::Warn);
                flags.push("high wear");
            }
        }
        if temp.is_some_and(|t| t >= 70) {
            r.raise(CheckStatus::Warn);
            flags.push("HOT");
        }
        r.push(format!(
            "{name}: temp={} (max {}) wear={}% readErrUncorr={ru} writeErrUncorr={wu} readErrTotal={} powerOnHours={}{}",
            temp.map_or("?".into(), |t| format!("{t}C")),
            tmax.map_or("?".into(), |t| format!("{t}C")),
            wear.map_or("?".into(), |w| w.to_string()),
            gu(c, "ReadErrorsTotal").map_or("?".into(), |x| x.to_string()),
            gu(c, "PowerOnHours").map_or("?".into(), |x| x.to_string()),
            if flags.is_empty() { String::new() } else { format!("  [{}]", flags.join(", ")) }
        ));
    }
    if r.status > CheckStatus::Ok {
        r.title = "Disk reliability counters show problems".into();
    }
    r
}

/// SMART verdict for one disk of `system/smart.json` (see `collectors::smart`).
#[derive(Debug, Clone)]
struct SmartVerdict {
    /// `PhysicalDrive0 Samsung SSD 980 [NVMe, 1000 GB]`
    label: String,
    /// `None` when SMART was not readable.
    status: Option<CheckStatus>,
    /// One evidence line.
    line: String,
    /// Not readable because admin rights are missing.
    admin: bool,
    /// BAD reasons (`media errors 3`, ...).
    bad: Vec<String>,
    /// WARN reasons about the media (not temperature, not cable).
    warn: Vec<String>,
    /// WARN reasons about temperature (lifetime counters are common on healthy desktops,
    /// so they do not feed TOP SUSPECTS).
    temp: Vec<String>,
    /// UltraDMA CRC errors (attribute 199): cable/port, not the disk.
    crc: u64,
}

/// Raw count of ATA attribute `id`: low 16 bits for 188 (Seagate packs three counters),
/// low byte for temperatures, low 32 bits otherwise.
fn ata_raw(attrs: &[Value], id: u64) -> Option<u64> {
    let a = attrs.iter().find(|a| gu(a, "id") == Some(id))?;
    let raw = gu(a, "raw")?;
    Some(match id {
        188 => raw & 0xFFFF,
        190 | 194 => raw & 0xFF,
        _ => raw & 0xFFFF_FFFF,
    })
}

fn smart_verdict(d: &Value, elevated: bool) -> SmartVerdict {
    let disk = gs(d, "disk").unwrap_or_else(|| "disk".into());
    let model = gs(d, "model").unwrap_or_default();
    let bus = gs(d, "bus").unwrap_or_default();
    let size = gu(d, "size_bytes")
        .map(|b| format!(", {:.0} GB", b as f64 / 1e9))
        .unwrap_or_default();
    let label = format!("{disk} {} [{}{size}]", or_q(&model), or_q(&bus));
    let mut v = SmartVerdict {
        label: label.clone(),
        status: None,
        line: String::new(),
        admin: false,
        bad: Vec::new(),
        warn: Vec::new(),
        temp: Vec::new(),
        crc: 0,
    };
    let mut info: Vec<String> = Vec::new();
    if let Some(n) = field(d, "nvme").filter(|n| n.is_object()) {
        let cw = gu(n, "critical_warning").unwrap_or(0);
        if cw != 0 {
            let bits = gs(n, "critical_warning_bits").unwrap_or_default();
            v.bad.push(format!(
                "CRITICAL WARNING {cw:#04x} ({})",
                if bits.is_empty() { "?".into() } else { bits }
            ));
        }
        let spare = gu(n, "available_spare");
        let spare_thr = gu(n, "available_spare_threshold");
        if let (Some(s), Some(t)) = (spare, spare_thr)
            && t > 0
            && s < t
        {
            v.bad.push(format!("spare {s}% below threshold {t}%"));
        }
        let media = gu(n, "media_errors").unwrap_or(0);
        if media > 0 {
            v.bad.push(format!("media errors {media}"));
        }
        let used = gu(n, "percentage_used");
        match used {
            Some(u) if u >= 100 => v.bad.push(format!("worn out ({u}% of rated life used)")),
            Some(u) if u >= 90 => v.warn.push(format!("{u}% of rated life used")),
            _ => {}
        }
        let temp = gn(n, "temperature_c");
        if let Some(t) = temp
            && t > 70.0
        {
            v.temp.push(format!("hot ({t:.0}C)"));
        }
        let wt = gu(n, "warning_temp_time_min").unwrap_or(0);
        let ct = gu(n, "critical_temp_time_min").unwrap_or(0);
        // Lifetime counters: a few minutes over the limit is normal on healthy desktops, so
        // only hours at the critical temperature are worth a warning.
        if ct >= 60 {
            v.temp.push(format!(
                "time over temperature limits (lifetime): {wt} min warning, {ct} min critical"
            ));
        } else if wt > 0 || ct > 0 {
            info.push(format!(
                "time over temperature limits (lifetime, normal if small): {wt} min warning, {ct} min critical"
            ));
        }
        info.push(format!(
            "temp {}",
            temp.map_or("?".into(), |t| format!("{t:.0}C"))
        ));
        info.push(format!(
            "{}% used",
            used.map_or("?".into(), |u| u.to_string())
        ));
        info.push(format!(
            "spare {}% (threshold {}%)",
            spare.map_or("?".into(), |s| s.to_string()),
            spare_thr.map_or("?".into(), |s| s.to_string())
        ));
        info.push(format!("media errors {media}"));
        if let Some(h) = gu(n, "power_on_hours") {
            info.push(format!("{h} h powered on"));
        }
        if let Some(u) = gu(n, "unsafe_shutdowns") {
            info.push(format!("{u} unsafe shutdowns"));
        }
        if let Some(e) = gu(n, "error_log_entries") {
            info.push(format!("{e} error log entries"));
        }
        v.status = Some(CheckStatus::Ok);
    } else if let Some(Value::Array(attrs)) = field(d, "ata") {
        for a in attrs {
            let (Some(id), Some(val), Some(thr)) =
                (gu(a, "id"), gu(a, "value"), gu(a, "threshold"))
            else {
                continue;
            };
            if (1..=0xFD).contains(&thr) && val <= thr {
                v.bad.push(format!(
                    "attribute {id} {} at/below its failure threshold ({val} <= {thr})",
                    gs(a, "name").unwrap_or_default()
                ));
            }
        }
        let raw = |id| ata_raw(attrs, id).unwrap_or(0);
        let (realloc, pending, uncorr) = (raw(5), raw(197), raw(198));
        if pending > 0 {
            v.bad.push(format!("{pending} pending sector(s) (197)"));
        }
        if uncorr > 0 {
            v.bad
                .push(format!("{uncorr} uncorrectable sector(s) (198)"));
        }
        if realloc >= 50 {
            v.bad.push(format!("{realloc} reallocated sectors (5)"));
        } else if realloc > 0 {
            v.warn.push(format!("{realloc} reallocated sector(s) (5)"));
        }
        for (id, what) in [
            (187, "reported uncorrectable errors"),
            (188, "command timeouts"),
            (196, "reallocation events"),
        ] {
            let n = raw(id);
            if n > 0 {
                v.warn.push(format!("{n} {what} ({id})"));
            }
        }
        v.crc = raw(199);
        let temp = ata_raw(attrs, 194)
            .filter(|t| *t > 0)
            .or_else(|| ata_raw(attrs, 190).filter(|t| *t > 0));
        if let Some(t) = temp
            && t > 55
        {
            v.temp.push(format!("hot ({t}C)"));
        }
        info.push(format!(
            "temp {}",
            temp.map_or("?".into(), |t| format!("{t}C"))
        ));
        info.push(format!(
            "reallocated {realloc}, pending {pending}, uncorrectable {uncorr}"
        ));
        if let Some(h) = ata_raw(attrs, 9) {
            info.push(format!("{h} h powered on"));
        }
        if attrs.is_empty() {
            v.line = format!("{label}: SMART returned no attributes");
            return v;
        }
        v.status = Some(CheckStatus::Ok);
    } else {
        let why = gs(d, "error").unwrap_or_else(|| "no SMART data recorded".into());
        let l = why.to_ascii_lowercase();
        v.admin = !elevated && (l.contains("denied") || l.contains("administrator"));
        v.line = format!("{label}: SMART not readable: {}", truncate(&why, 200));
        return v;
    }
    let mut flags: Vec<String> = v.bad.iter().map(|b| b.to_ascii_uppercase()).collect();
    flags.extend(v.warn.iter().cloned());
    flags.extend(v.temp.iter().cloned());
    if v.crc > 0 {
        flags.push(format!(
            "{} UltraDMA CRC errors (199): cable/port, not the disk",
            v.crc
        ));
    }
    let st = if !v.bad.is_empty() {
        CheckStatus::Bad
    } else if !v.warn.is_empty() || !v.temp.is_empty() || v.crc > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    v.status = Some(st);
    v.line = format!(
        "{label}: {}{}",
        info.join(", "),
        if flags.is_empty() {
            String::new()
        } else {
            format!("  [{}]", flags.join("; "))
        }
    );
    v
}

fn smart_verdicts(i: &Inputs) -> Vec<SmartVerdict> {
    match &i.smart {
        Ok(rows) => rows
            .iter()
            .filter(|d| d.is_object())
            .map(|d| smart_verdict(d, i.env.elevated || i.env.offline))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn check_smart(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "storage.smart";
    let rows = match &i.smart {
        Ok(r) => r,
        Err(e) => return CheckResult::unknown(ID, "SMART disk health not available", e.clone()),
    };
    let vs = smart_verdicts(i);
    if rows.is_empty() || vs.is_empty() {
        return CheckResult::unknown(
            ID,
            "SMART: no physical disks found",
            "smart.json lists no disks",
        );
    }
    let readable = vs.iter().filter(|v| v.status.is_some()).count();
    let mut r = CheckResult::new(
        ID,
        if readable > 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Unknown
        },
        "",
    );
    for v in &vs {
        if let Some(s) = v.status {
            r.raise(s);
        }
        r.needs_admin |= v.admin;
        r.push(v.line.clone());
    }
    let bad: Vec<&str> = vs
        .iter()
        .filter(|v| v.status == Some(CheckStatus::Bad))
        .map(|v| v.label.as_str())
        .collect();
    let admin = vs.iter().any(|v| v.admin);
    r.title = match r.status {
        CheckStatus::Bad => format!("SMART: disk failing or worn out: {}", bad.join(", ")),
        CheckStatus::Warn => "SMART: disk warning signs".into(),
        CheckStatus::Ok => format!(
            "SMART: {readable} disk(s) healthy{}",
            if readable < vs.len() {
                format!(", {} not readable", vs.len() - readable)
            } else {
                String::new()
            }
        ),
        CheckStatus::Unknown => {
            if admin {
                "SMART not readable (needs admin)".into()
            } else {
                "SMART not readable on any disk".into()
            }
        }
    };
    r
}

fn check_volumes(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "storage.volumes";
    let rows = match i.cim("Win32_Volume") {
        Ok(r) => r,
        Err(e) => {
            if let Some((free, total)) = i.target_free {
                return CheckResult::new(
                    ID,
                    if free.saturating_mul(10) < total {
                        CheckStatus::Warn
                    } else {
                        CheckStatus::Ok
                    },
                    format!(
                        "Target system volume: {:.1} GB free of {:.0} GB (no Win32_Volume data)",
                        free as f64 / 1e9,
                        total as f64 / 1e9
                    ),
                )
                .ev(e);
            }
            return CheckResult::unknown(ID, "Volume free space not available", e);
        }
    };
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut low = 0;
    let mut n = 0;
    for v in rows {
        let Some(dl) = gs(v, "DriveLetter") else {
            continue;
        };
        let (Some(free), Some(cap)) = (gu(v, "FreeSpace"), gu(v, "Capacity")) else {
            continue;
        };
        if cap == 0 {
            continue;
        }
        n += 1;
        let pct = free as f64 * 100.0 / cap as f64;
        let flag = if pct < 10.0 {
            low += 1;
            r.raise(CheckStatus::Warn);
            "  [LOW]"
        } else {
            ""
        };
        r.push(format!(
            "{dl} {} {:.1} GB free of {:.0} GB ({pct:.0}%){flag}",
            gs(v, "FileSystem").unwrap_or_default(),
            free as f64 / 1e9,
            cap as f64 / 1e9
        ));
    }
    r.title = if low > 0 {
        format!("{low} of {n} volume(s) under 10% free")
    } else {
        format!("{n} volume(s), all with >= 10% free")
    };
    r
}

// ---------------------------------------------------------------------------------------------
// 6. Memory config
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct RamInfo {
    modules: usize,
    mixed: Vec<String>,
    xmp: Option<String>,
}

/// Highest JEDEC-standard data rate (MT/s) per SMBIOS memory type. Generous on purpose: this
/// is only the fallback when `Speed` (the module's rating) is unknown, and a false XMP/EXPO
/// claim is worse than a missed one. DDR5 tops out at 8800 in JESD79-5C; LPDDR5/5X (type 35)
/// reach 8533 and the LPDDR5X extensions go to 10667 (soldered, no XMP anyway).
fn jedec_max(mem_type: Option<u64>) -> Option<(u64, &'static str)> {
    match mem_type? {
        24 => Some((2133, "DDR3")),
        26 => Some((3200, "DDR4")),
        29 => Some((2133, "LPDDR3")),
        30 => Some((4266, "LPDDR4")),
        34 => Some((8800, "DDR5")),
        35 => Some((10_667, "LPDDR5/5X")),
        _ => None,
    }
}

/// JEDEC module voltage (mV) per SMBIOS memory type (desktop types only).
fn jedec_voltage(mem_type: Option<u64>) -> Option<(u64, &'static str)> {
    match mem_type? {
        24 => Some((1500, "DDR3")),
        26 => Some((1200, "DDR4")),
        34 => Some((1100, "DDR5")),
        _ => None,
    }
}

/// Populated SMBIOS memory devices as `Win32_PhysicalMemory`-like rows (same keys and
/// units: Capacity in bytes, speeds in MT/s, ConfiguredVoltage in mV).
fn smbios_rows(s: &SmbiosInfo) -> Vec<Value> {
    s.memory_devices
        .iter()
        .filter(|d| d.populated)
        .map(|d| {
            serde_json::json!({
                "DeviceLocator": d.locator,
                "BankLabel": d.bank_locator,
                "Capacity": d.size_mb.map(|m| m.saturating_mul(1 << 20)),
                "Manufacturer": d.manufacturer,
                "PartNumber": d.part_number,
                "Speed": d.speed_mts,
                "ConfiguredClockSpeed": d.configured_speed_mts,
                "SMBIOSMemoryType": d.memory_type_code,
                "ConfiguredVoltage": d.configured_voltage_mv,
            })
        })
        .collect()
}

/// Module rows: CIM `Win32_PhysicalMemory`, else (offline, CIM failed) the SMBIOS table.
/// Returns the rows and their source name.
fn memory_rows(i: &Inputs) -> Result<(Vec<Value>, &'static str), String> {
    let cim_err = match i.cim("Win32_PhysicalMemory") {
        Ok(r) if !r.is_empty() => return Ok((r.to_vec(), "CIM")),
        Ok(_) => "Win32_PhysicalMemory is empty".to_string(),
        Err(e) => e,
    };
    match &i.smbios {
        Ok(s) if s.memory_devices.iter().any(|d| d.populated) => Ok((smbios_rows(s), "SMBIOS")),
        _ => Err(cim_err),
    }
}

/// [`ram_info`] of the module rows, with the SMBIOS table's overclock evidence (it has the
/// configured voltage) when CIM shows none.
fn ram_overall(i: &Inputs) -> RamInfo {
    let mut info = memory_rows(i)
        .map(|(rows, _)| ram_info(&rows))
        .unwrap_or_default();
    if info.xmp.is_none()
        && let Ok(s) = &i.smbios
    {
        info.xmp = ram_info(&smbios_rows(s)).xmp;
    }
    info
}

/// `DIMM_A1 (P0 CHANNEL A): configured 6200 MT/s @ 1.35 V (rated 5200)` for a module that runs above its
/// rating, above the JEDEC maximum speed for its type, or above the JEDEC voltage.
fn dimm_overclock_line(d: &MemoryDevice) -> Option<String> {
    let ty = Some(u64::from(d.memory_type_code));
    let conf = d.configured_speed_mts.map(u64::from);
    let over_rating = matches!((conf, d.speed_mts), (Some(c), Some(s)) if c > u64::from(s));
    let over_jedec = matches!((conf, jedec_max(ty)), (Some(c), Some((m, _))) if c > m);
    let over_volt = matches!(
        (d.configured_voltage_mv, jedec_voltage(ty)),
        (Some(v), Some((n, _))) if u64::from(v) > n + 10
    );
    if !(over_rating || over_jedec || over_volt) {
        return None;
    }
    let label = d.label();
    Some(format!(
        "{label}: configured {} MT/s{} (rated {}{})",
        conf.map_or("?".into(), |c| c.to_string()),
        d.configured_voltage_mv
            .map(|v| format!(" @ {}", volts(v)))
            .unwrap_or_default(),
        d.speed_mts.map_or("?".into(), |s| s.to_string()),
        jedec_voltage(ty)
            .filter(|_| over_volt)
            .map(|(n, name)| format!("; {name} JEDEC {}", volts(n as u16)))
            .unwrap_or_default()
    ))
}

fn ram_info(rows: &[Value]) -> RamInfo {
    let mut info = RamInfo {
        modules: rows.len(),
        ..Default::default()
    };
    let set = |k: &str| -> BTreeSet<String> {
        rows.iter()
            .filter_map(|m| gs(m, k).map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect()
    };
    for (k, label) in [
        ("PartNumber", "part numbers"),
        ("Speed", "rated speeds"),
        ("Capacity", "sizes"),
        ("Manufacturer", "vendors"),
    ] {
        let s = set(k);
        if s.len() > 1 {
            info.mixed.push(format!(
                "{label}: {}",
                s.into_iter().collect::<Vec<_>>().join(" / ")
            ));
        }
    }
    // Evidence must be real: a configured speed is required. Primary signal: configured >
    // the module's own rating (`Speed`, its JEDEC/SPD default), e.g. Speed 5200 /
    // Configured 6200 on "UD5-6400" sticks with EXPO on. Secondary: the *configured* speed
    // is above the JEDEC maximum for the type (some firmware reports Speed == configured with
    // XMP on). A high *rating* alone (an XMP kit running at JEDEC speed) is not an overclock.
    for m in rows {
        let speed = gu(m, "Speed").filter(|s| *s > 0);
        let ty = gu(m, "SMBIOSMemoryType");
        // Weakest signal, overridden by the speed ones below: the firmware runs the module
        // above the JEDEC voltage (EXPO/XMP raise it, e.g. DDR5 1.35 V instead of 1.1 V).
        if info.xmp.is_none()
            && let Some(mv) = gu(m, "ConfiguredVoltage")
            && let Some((nominal, name)) = jedec_voltage(ty)
            && mv > nominal + 10
        {
            info.xmp = Some(format!(
                "{name} configured at {} (JEDEC {}): XMP/EXPO or manual overclock",
                volts(mv as u16),
                volts(nominal as u16)
            ));
        }
        let Some(conf) = gu(m, "ConfiguredClockSpeed").filter(|c| *c > 0) else {
            continue;
        };
        if let Some(speed) = speed
            && conf > speed
        {
            info.xmp = Some(format!(
                "configured {conf} MT/s > module rating {speed} MT/s (XMP/EXPO or manual overclock)"
            ));
        } else if let Some((max, name)) = jedec_max(ty)
            && conf > max
        {
            info.xmp = Some(format!(
                "{name} configured at {conf} MT/s, above the JEDEC maximum {max}: XMP/EXPO profile likely on"
            ));
        }
    }
    info
}

fn check_memory(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "memory.modules";
    let (rows, source) = match memory_rows(i) {
        Ok(r) => r,
        Err(e) if e.ends_with("is empty") => {
            return CheckResult::unknown(ID, "No memory modules reported", e);
        }
        Err(e) => return CheckResult::unknown(ID, "Memory module info not available", e),
    };
    let rows = rows.as_slice();
    let info = ram_overall(i);
    let total: u64 = sat_sum(rows.iter().filter_map(|m| gu(m, "Capacity")));
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!("{} module(s), {} GB total", info.modules, total / (1 << 30)),
    );
    for m in rows {
        r.push(format!(
            "{}: {} GB {} {} rated {} configured {} type {}",
            gs(m, "DeviceLocator")
                .or_else(|| gs(m, "BankLabel"))
                .unwrap_or_else(|| "?".into()),
            gu(m, "Capacity").unwrap_or(0) / (1 << 30),
            gs(m, "Manufacturer").unwrap_or_default(),
            gs(m, "PartNumber").unwrap_or_default(),
            gu(m, "Speed").map_or("?".into(), |s| s.to_string()),
            gu(m, "ConfiguredClockSpeed").map_or("?".into(), |s| s.to_string()),
            gu(m, "SMBIOSMemoryType").map_or("?".into(), |s| s.to_string())
        ));
    }
    if source != "CIM" {
        r.push(format!(
            "(modules from {source}: Win32_PhysicalMemory not available)"
        ));
    }
    // SMBIOS has the configured voltage, which CIM often leaves out.
    if let Ok(s) = &i.smbios {
        for line in s.memory_devices.iter().filter_map(dimm_overclock_line) {
            r.push(line);
        }
    }
    if !info.mixed.is_empty() {
        r.raise(CheckStatus::Warn);
        r.push(format!(
            "MIXED modules ({}): mixed kits are a common source of instability",
            info.mixed.join("; ")
        ));
    }
    if let Some(x) = &info.xmp {
        r.raise(CheckStatus::Warn);
        r.push(format!(
            "{x}; XMP/EXPO is a common cause of WHEA/0x1A/0x50 crashes: test with it disabled"
        ));
    }
    if info.modules == 3 {
        r.push("3 modules: not dual-channel balanced");
    }
    if r.status > CheckStatus::Ok {
        r.title.push_str(&format!(
            ": {}",
            [
                info.xmp.as_ref().map(|_| "running above JEDEC (XMP/EXPO)"),
                (!info.mixed.is_empty()).then_some("mixed modules")
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
        ));
    }
    r
}

// ---------------------------------------------------------------------------------------------
// 7. Drivers
// ---------------------------------------------------------------------------------------------

fn cm_error_meaning(code: u64) -> &'static str {
    match code {
        1 => "not configured correctly",
        3 => "driver corrupted or system low on resources",
        10 => "device cannot start",
        12 => "not enough free resources",
        14 => "restart required",
        18 => "reinstall the drivers",
        19 => "registry configuration incomplete/damaged",
        21 => "being removed",
        22 => "device is disabled",
        24 => "not present / not working / drivers missing",
        28 => "drivers not installed",
        29 => "disabled by firmware",
        31 => "not working properly (driver failed to load)",
        32 => "driver service disabled",
        37 => "driver returned failure (DriverEntry)",
        38 => "previous driver instance still in memory",
        39 => "driver corrupted or missing",
        40 => "driver service key missing",
        41 => "driver loaded but device not found",
        42 => "duplicate device",
        43 => "device reported a problem and was stopped",
        44 => "shut down by an app/service",
        45 => "not connected",
        47 => "prepared for safe removal",
        48 => "driver blocked (known compatibility issue)",
        49 => "registry size limit",
        50 => "waiting on properties",
        51 => "waiting on another device",
        52 => "driver signature cannot be verified",
        54 => "failed reset / ACPI failure",
        _ => "problem",
    }
}

fn check_problem_devices(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "drivers.problem_devices";
    let rows = match i.cim("Win32_PnPEntity") {
        Ok(r) => r,
        Err(e) => return CheckResult::unknown(ID, "Problem devices not available", e),
    };
    let probs: Vec<(u64, &Value)> = rows
        .iter()
        .filter_map(|d| {
            gu(d, "ConfigManagerErrorCode")
                .filter(|c| *c != 0)
                .map(|c| (c, d))
        })
        .collect();
    let real: Vec<&(u64, &Value)> = probs
        .iter()
        .filter(|(c, _)| !matches!(c, 22 | 45 | 47))
        .collect();
    let mut r = CheckResult::new(
        ID,
        if real.is_empty() {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} device(s) with a problem code ({} ignoring disabled/disconnected)",
            probs.len(),
            real.len()
        ),
    );
    for (c, d) in probs.iter().take(20) {
        r.push(format!(
            "code {c} ({}): {} [{}] {}",
            cm_error_meaning(*c),
            gs(d, "Name").unwrap_or_else(|| "?".into()),
            gs(d, "PNPClass").unwrap_or_default(),
            gs(d, "DeviceID")
                .or_else(|| gs(d, "PNPDeviceID"))
                .unwrap_or_default()
        ));
    }
    if probs.len() > 20 {
        r.push(format!("(+{} more)", probs.len() - 20));
    }
    r
}

fn check_pnp_219(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "drivers.boot_load_failures";
    if let Some(u) = events_unknown(ID, "driver load failures", i) {
        return u;
    }
    if f.pnp_load_failures.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No driver load failures at boot (Kernel-PnP 219)",
        );
    }
    let c = top_counts(f.pnp_load_failures.iter().map(|e| e.what.clone()));
    CheckResult::new(
        ID,
        CheckStatus::Warn,
        format!(
            "{} driver load failure(s) at boot (Kernel-PnP 219)",
            f.pnp_load_failures.len()
        ),
    )
    .ev(fmt_counts(&c, 10))
    .ev("WUDFRd failures are common and usually harmless; a storage/chipset driver here matters")
}

fn is_kernel_driver(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k.contains("kernel")
        || k.contains("fs_driver")
        || k.contains("file_system")
        || k == "1"
        || k == "2"
}

const RISKY_DRIVERS: &[(&str, &str)] = &[
    ("vgk", "Riot Vanguard anti-cheat"),
    ("easyanticheat", "EasyAntiCheat"),
    ("bedaisy", "BattlEye anti-cheat"),
    ("winring0", "WinRing0 hardware access (RGB/fan tools)"),
    ("rtcore", "MSI Afterburner/RTCore"),
    ("cpuz", "CPU-Z driver"),
    ("gdrv", "Gigabyte tool driver"),
    ("asio", "ASUS tool driver"),
    ("aswsp", "Avast/AVG"),
    ("mbam", "Malwarebytes"),
    ("npcap", "Npcap"),
];

fn check_third_party_drivers(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "drivers.third_party";
    let svcs = match &i.services {
        Ok(s) => s,
        Err(e) => return CheckResult::unknown(ID, "Driver list not available", e.clone()),
    };
    let drivers: Vec<&Svc> = svcs.iter().filter(|s| is_kernel_driver(&s.kind)).collect();
    let mut third: Vec<&Svc> = drivers
        .iter()
        .copied()
        .filter(|s| !s.company.is_empty() && !s.company.to_ascii_lowercase().contains("microsoft"))
        .filter(|s| !s.start.eq_ignore_ascii_case("disabled"))
        .collect();
    let unknown = drivers
        .iter()
        .filter(|s| s.company.is_empty() && !s.start.eq_ignore_ascii_case("disabled"))
        .count();
    third.sort_by_key(|s| std::cmp::Reverse(parse_time(&s.file_modified)));
    let five_years = add_secs(i.env.now, -5 * 365 * 86_400);
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "{} non-Microsoft kernel driver(s) enabled ({} kernel drivers total, {unknown} with unknown publisher)",
            third.len(),
            drivers.len()
        ),
    );
    let installs: &[Change] = i.device_installs.as_deref().unwrap_or(&[]);
    let mut flagged = 0;
    for s in third.iter().take(30) {
        let mt = parse_time(&s.file_modified);
        let inst = driver_file(s).and_then(|f| install_of(installs, &f));
        let mut tags = Vec::new();
        if mt.is_some_and(|t| t < five_years) {
            tags.push("OLD >5y (file date)".to_string());
            if matches!(s.start.to_ascii_lowercase().as_str(), "boot" | "system") {
                flagged += 1;
            }
        }
        match inst {
            // setupapi times are local: allow 14 h of slack at the window edge.
            Some(c) if c.time >= add_secs(i.env.cutoff, 14 * 3600) => {
                tags.push(format!(
                    "INSTALLED in window ({} local, setupapi)",
                    fmt_ts(c.time).trim_end_matches('Z')
                ));
                flagged += 1;
            }
            Some(c) => tags.push(format!("installed {} (setupapi)", fmt_day(c.time))),
            None if mt.is_some_and(|t| t >= i.env.cutoff) => tags
                .push("file date in window (build/copy date; no install record found)".to_string()),
            None => {}
        }
        let low = format!("{} {}", s.name, s.image_path).to_ascii_lowercase();
        if let Some((_, what)) = RISKY_DRIVERS.iter().find(|(k, _)| low.contains(k)) {
            tags.push(format!("{what}: common BSOD source"));
        }
        r.push(format!(
            "{} [{}{}] {} {} file date {} {}{}",
            s.name,
            s.start,
            s.state
                .as_deref()
                .map(|x| format!(", {x}"))
                .unwrap_or_default(),
            s.company,
            or_q(&s.file_version),
            mt.map_or_else(|| or_q(&s.file_modified), fmt_day),
            s.binary.as_deref().unwrap_or(&s.image_path),
            if tags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", tags.join("; "))
            }
        ));
    }
    if third.len() > 30 {
        r.push(format!(
            "(+{} more, see system/services.json)",
            third.len() - 30
        ));
    }
    if flagged > 0 {
        r.status = CheckStatus::Warn;
    }
    r
}

fn check_verifier(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "drivers.verifier";
    let mut active: Option<bool> = None;
    let mut ev = Vec::new();
    if let Ok(mm) = &i.memory_management {
        let v = Value::Object(mm.clone());
        let drivers = gs(&v, "VerifyDrivers");
        let level = gu(&v, "VerifyDriverLevel");
        if let Some(d) = &drivers {
            active = Some(true);
            ev.push(format!(
                "registry VerifyDrivers={d} VerifyDriverLevel={}",
                level.map_or("?".into(), |l| format!("0x{l:X}"))
            ));
        } else {
            active = Some(false);
        }
    }
    if let Ok(t) = &i.verifier {
        let low = t.to_ascii_lowercase();
        if low.contains("no drivers are currently verified") {
            active = Some(active.unwrap_or(false));
        } else if let Some(p) = low.find("verified drivers:") {
            let names: Vec<&str> = t
                .get(p + "verified drivers:".len()..)
                .unwrap_or("")
                .lines()
                .map(str::trim)
                .filter(|l| {
                    !l.is_empty() && !l.starts_with("----") && !l.starts_with("[crashlogs]")
                })
                .take(10)
                .collect();
            if names
                .first()
                .is_some_and(|n| n.eq_ignore_ascii_case("none"))
                || names.is_empty()
            {
                active = Some(active.unwrap_or(false));
            } else {
                active = Some(true);
                ev.push(format!("verifier /querysettings: {}", names.join(", ")));
            }
        }
    }
    match active {
        None => CheckResult::unknown(
            ID,
            "Driver Verifier state unknown",
            i.verifier
                .clone()
                .err()
                .unwrap_or_else(|| "no verifier output".into()),
        ),
        Some(false) => CheckResult::new(ID, CheckStatus::Ok, "Driver Verifier is off"),
        Some(true) => {
            let mut r = CheckResult::new(
                ID,
                CheckStatus::Bad,
                "Driver Verifier is ACTIVE: it causes deliberate BSODs (0xC4/0xC9/0xD5)",
            );
            r.evidence = ev;
            r.push("turn off after testing: verifier /reset (offline: delete VerifyDrivers/VerifyDriverLevel under Memory Management)");
            r
        }
    }
}

/// Reference time for "what changed before it broke": first crash, else the SrtTrail last
/// successful boot.
fn reference_time(i: &Inputs, f: &Facts) -> Option<(Timestamp, &'static str)> {
    if let Some(t) = f.first_crash {
        return Some((t, "first crash in window"));
    }
    i.srt
        .as_ref()
        .ok()
        .and_then(|s| s.last_successful_boot.as_deref())
        .and_then(parse_time)
        .map(|t| (t, "last successful boot (SrtTrail)"))
}

fn all_changes(i: &Inputs, f: &Facts) -> Vec<Change> {
    let mut v: Vec<Change> = f.updates.clone();
    if let Ok(h) = &i.hotfixes {
        for x in h {
            let t = [
                "InstalledOn",
                "InstallTime",
                "Install Time",
                "InstallDate",
                "installed_on",
                "install_time",
            ]
            .iter()
            .find_map(|k| gt(x, k));
            let name = gs_any(
                x,
                &[
                    "HotFixID",
                    "PackageIdentity",
                    "Package Identity",
                    "PackageName",
                    "Name",
                    "id",
                ],
            );
            if let (Some(t), Some(n)) = (t, name) {
                v.push(Change {
                    time: t,
                    day_only: true,
                    local: false,
                    kind: "hotfix",
                    what: n,
                    refs: Vec::new(),
                });
            }
        }
    }
    if let Ok(p) = &i.programs {
        for x in p {
            if let Some(t) = parse_time(&x.install_date) {
                v.push(Change {
                    time: t,
                    day_only: true,
                    local: false,
                    kind: "program",
                    what: format!("{} {} ({})", x.name, x.version, x.publisher),
                    refs: Vec::new(),
                });
            }
        }
    }
    if let Ok(s) = &i.services {
        for x in s.iter().filter(|s| is_kernel_driver(&s.kind)) {
            if let Some(t) = parse_time(&x.file_modified) {
                // The binary's mtime is usually its build date (copies keep it), so this is
                // listed for context but never counted as an install.
                v.push(Change {
                    time: t,
                    day_only: false,
                    local: false,
                    kind: KIND_DRIVER_FILE_DATE,
                    what: format!("{} {} {}", x.name, or_q(&x.company), x.file_version),
                    refs: driver_file(x).into_iter().collect(),
                });
            }
        }
    }
    if let Ok(d) = &i.device_installs {
        v.extend(d.iter().cloned());
    }
    v.sort_by_key(|c| c.time);
    v
}

/// Changes within 48h before `rf` (day-only within the 2 calendar days before; local times ±14h).
fn changes_before(changes: &[Change], rf: Timestamp) -> Vec<&Change> {
    let r = rf.as_second();
    changes
        .iter()
        .filter(|c| {
            let t = c.time.as_second();
            if c.day_only {
                let d = t.div_euclid(86_400);
                let rd = r.div_euclid(86_400);
                d >= rd - 2 && d <= rd
            } else if c.local {
                t >= r - 48 * 3600 - 14 * 3600 && t <= r + 14 * 3600
            } else {
                t >= r - 48 * 3600 && t <= r
            }
        })
        .collect()
}

fn fmt_change(c: &Change) -> String {
    format!(
        "{} {}: {}",
        if c.day_only {
            fmt_day(c.time)
        } else if c.local {
            format!("{} (local)", fmt_ts(c.time).trim_end_matches('Z'))
        } else {
            fmt_ts(c.time)
        },
        c.kind,
        truncate(&c.what, 120)
    )
}

fn check_recent_installs(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "drivers.recent_installs";
    let Some((rf, what)) = reference_time(i, f) else {
        return CheckResult::unknown(
            ID,
            "Recent installs: no crash or failed boot time to anchor on",
            "no crash events in the window and no SrtTrail last-boot time",
        );
    };
    let changes = all_changes(i, f);
    if changes.is_empty() {
        return CheckResult::unknown(
            ID,
            "Recent installs: no install/update data",
            "no update events, hotfixes, programs, driver dates or setupapi log",
        );
    }
    let all_hits = changes_before(&changes, rf);
    // Driver binary file dates are build/copy dates: listed, but they are not installs.
    let (file_dates, hits): (Vec<&Change>, Vec<&Change>) = all_hits
        .into_iter()
        .partition(|c| c.kind == KIND_DRIVER_FILE_DATE);
    let mut r = CheckResult::new(
        ID,
        if hits.is_empty() {
            CheckStatus::Ok
        } else {
            CheckStatus::Warn
        },
        format!(
            "{} install(s)/update(s) within 48h before the {what} ({})",
            hits.len(),
            fmt_ts(rf)
        ),
    );
    for c in hits.iter().take(20) {
        r.push(fmt_change(c));
    }
    for c in file_dates.iter().take(10) {
        r.push(format!(
            "{} (a file date only: possibly when it was built, not installed)",
            fmt_change(c)
        ));
    }
    if hits.is_empty() {
        let before: Vec<&Change> = changes.iter().filter(|c| c.time <= rf).collect();
        for c in before.iter().rev().take(5) {
            r.push(format!("earlier: {}", fmt_change(c)));
        }
    }
    r
}

// ---------------------------------------------------------------------------------------------
// 8. System
// ---------------------------------------------------------------------------------------------

fn check_os(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "system.os";
    let reg = i.os_reg.as_ref().ok().map(|m| Value::Object(m.clone()));
    let os = i.cim_rows("Win32_OperatingSystem").first();
    if reg.is_none() && os.is_none() {
        return CheckResult::unknown(
            ID,
            "OS version not available",
            i.os_reg.clone().err().unwrap_or_default(),
        );
    }
    let build = reg
        .as_ref()
        .and_then(|r| gs_any(r, &["CurrentBuild", "CurrentBuildNumber"]))
        .or_else(|| os.and_then(|o| gs(o, "BuildNumber")));
    let ubr = reg.as_ref().and_then(|r| gu(r, "UBR"));
    let mut product = reg
        .as_ref()
        .and_then(|r| gs(r, "ProductName"))
        .or_else(|| os.and_then(|o| gs(o, "Caption")))
        .unwrap_or_else(|| "Windows ?".into());
    if build
        .as_deref()
        .and_then(|b| b.parse::<u64>().ok())
        .is_some_and(|b| b >= 22000)
        && product.contains("Windows 10")
    {
        product = product.replace("Windows 10", "Windows 11");
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "{product} {} build {}{}",
            reg.as_ref()
                .and_then(|r| gs(r, "DisplayVersion"))
                .unwrap_or_default(),
            build.unwrap_or_else(|| "?".into()),
            ubr.map(|u| format!(".{u}")).unwrap_or_default()
        ),
    );
    if let Some(t) = reg
        .as_ref()
        .and_then(|r| gu(r, "InstallDate"))
        .and_then(|s| Timestamp::from_second(s as i64).ok())
    {
        r.push(format!("installed {}", fmt_day(t)));
    }
    let cs = i.cim_rows("Win32_ComputerSystem").first();
    let cpu = i.cim_rows("Win32_Processor").first();
    let mut hw = Vec::new();
    if let Some(c) = cs {
        hw.push(format!(
            "{} {}",
            gs(c, "Manufacturer").unwrap_or_default(),
            gs(c, "Model").unwrap_or_default()
        ));
    }
    if let Some(c) = cpu {
        hw.push(gs(c, "Name").unwrap_or_default());
    }
    if let Some(b) = ram_bytes(i) {
        hw.push(format!("{} GB RAM", b.saturating_add(1 << 29) / (1 << 30)));
    }
    if let Some(b) = i.cim_rows("Win32_BaseBoard").first() {
        hw.push(format!(
            "board {} {}",
            gs(b, "Manufacturer").unwrap_or_default(),
            gs(b, "Product").unwrap_or_default()
        ));
    }
    if !hw.is_empty() {
        r.push(hw.join("; "));
    }
    r
}

fn check_bios(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "system.bios";
    let cim = i.cim_rows("Win32_BIOS").first();
    let reg = i.bios_reg.as_ref().ok().map(|m| Value::Object(m.clone()));
    let version = cim
        .and_then(|b| gs(b, "SMBIOSBIOSVersion"))
        .or_else(|| reg.as_ref().and_then(|r| gs(r, "BIOSVersion")));
    let date = cim
        .and_then(|b| gt(b, "ReleaseDate"))
        .or_else(|| reg.as_ref().and_then(|r| gt(r, "BIOSReleaseDate")));
    let vendor = cim
        .and_then(|b| gs(b, "Manufacturer"))
        .or_else(|| reg.as_ref().and_then(|r| gs(r, "BIOSVendor")));
    if version.is_none() && date.is_none() {
        return CheckResult::unknown(
            ID,
            "BIOS version/date not available",
            i.bios_reg
                .clone()
                .err()
                .unwrap_or_else(|| "no BIOS values".into()),
        );
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "BIOS {} {} dated {}",
            vendor.unwrap_or_default(),
            version.unwrap_or_else(|| "?".into()),
            date.map_or("?".into(), fmt_day)
        ),
    );
    if let Some(d) = date {
        let years = (i.env.now.as_second() - d.as_second()) as f64 / (365.25 * 86_400.0);
        if years > 3.0 {
            r.status = CheckStatus::Warn;
            r.push(format!("BIOS is {years:.1} years old: check the vendor for updates (microcode/memory stability fixes)"));
        }
    }
    if let Some(reg) = &reg {
        let sys = [
            gs(reg, "SystemManufacturer"),
            gs(reg, "SystemProductName"),
            gs(reg, "BaseBoardProduct"),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if !sys.is_empty() {
            r.push(sys.join(" / "));
        }
    }
    r
}

fn check_uptime(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "system.uptime";
    let last_boot = i
        .cim_rows("Win32_OperatingSystem")
        .first()
        .and_then(|o| gt(o, "LastBootUpTime"));
    if last_boot.is_none() && i.events.is_err() {
        return CheckResult::unknown(
            ID,
            "Uptime / boot history not available",
            i.events.clone().err().unwrap_or_default(),
        );
    }
    let mut r = CheckResult::new(ID, CheckStatus::Ok, "");
    let mut parts = Vec::new();
    if let Some(b) = last_boot {
        let h = (i.env.now.as_second() - b.as_second()) as f64 / 3600.0;
        parts.push(format!("last boot {} (uptime {h:.1} h)", fmt_ts(b)));
    } else if i.env.offline {
        parts.push("offline: no uptime".into());
    }
    if i.events.is_ok() {
        parts.push(format!(
            "{} boot(s) in window (Kernel-General 12), {} clean restart/shutdown request(s) (User32 1074), {} unexpected (Kernel-Power 41)",
            f.boots,
            f.clean_restarts,
            f.kp41.len()
        ));
    }
    r.title = parts.join("; ");
    r
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => {
            let l = s.trim().to_ascii_lowercase();
            !(l.is_empty() || l == "false" || l == "0" || l == "no")
        }
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn check_pending_reboot(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "system.pending_reboot";
    let m = match &i.pending_reboot {
        Ok(m) => m,
        Err(e) => return CheckResult::unknown(ID, "Pending reboot state not available", e.clone()),
    };
    let flagged: Vec<(&String, &Value)> = m
        .iter()
        .filter(|(k, v)| {
            let k = k.to_ascii_lowercase();
            !(k.contains("error") || k.contains("note")) && truthy(v)
        })
        .collect();
    if flagged.is_empty() {
        return CheckResult::new(ID, CheckStatus::Ok, "No pending reboot");
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Warn,
        format!(
            "Reboot pending: {}",
            flagged
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    for (k, v) in flagged.iter().take(6) {
        let s = match v {
            Value::Array(a) => format!(
                "{} item(s): {}",
                a.len(),
                truncate(
                    &a.iter()
                        .filter_map(val_str)
                        .take(4)
                        .collect::<Vec<_>>()
                        .join(", "),
                    200
                )
            ),
            other => truncate(&val_str(other).unwrap_or_default(), 200),
        };
        r.push(format!("{k}: {s}"));
    }
    r.push("an update/driver install that never finished can loop boot or crash; Startup Repair often trips on it");
    r
}

fn check_defender(i: &Inputs, _f: &Facts) -> CheckResult {
    const ID: &str = "system.defender";
    let rows = match i.cim("MSFT_MpComputerStatus") {
        Ok(r) => r,
        Err(e) => return CheckResult::unknown(ID, "Defender status not available", e),
    };
    let Some(d) = rows.first() else {
        return CheckResult::unknown(
            ID,
            "Defender status: no data",
            "MSFT_MpComputerStatus is empty (Defender removed or replaced?)",
        );
    };
    let av = gb(d, "AntivirusEnabled");
    let rtp = gb(d, "RealTimeProtectionEnabled");
    let sig = gt(d, "AntivirusSignatureLastUpdated");
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Ok,
        format!(
            "Defender: AV {}, real-time {}, signatures {}",
            on_off(av),
            on_off(rtp),
            sig.map_or("?".into(), fmt_day)
        ),
    );
    if av == Some(false) || rtp == Some(false) {
        r.status = CheckStatus::Warn;
        r.push("Defender AV/real-time is off: either a third-party AV is installed (AV filter drivers are a common BSOD source) or protection is disabled");
    }
    if let Some(s) = sig
        && i.env.now.as_second() - s.as_second() > 14 * 86_400
    {
        r.raise(CheckStatus::Warn);
        r.push("signatures older than 14 days");
    }
    if let Some(t) = gb(d, "IsTamperProtected") {
        r.push(format!("tamper protection {}", on_off(Some(t))));
    }
    r
}

fn check_low_memory(i: &Inputs, f: &Facts) -> CheckResult {
    const ID: &str = "system.low_memory";
    if let Some(u) = events_unknown(ID, "low memory", i) {
        return u;
    }
    if f.low_memory.is_empty() {
        return CheckResult::new(
            ID,
            CheckStatus::Ok,
            "No low-virtual-memory events (Resource-Exhaustion 2004)",
        );
    }
    let mut r = CheckResult::new(
        ID,
        CheckStatus::Warn,
        format!(
            "{} low-virtual-memory event(s) (Resource-Exhaustion 2004)",
            f.low_memory.len()
        ),
    );
    for e in f.low_memory.iter().rev().take(5) {
        r.push(format!("{} {}", fmt_opt_ts(e.time), e.what));
    }
    r.push("memory leak or too-small pagefile; can cause app crashes and hangs");
    r
}

fn on_off(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "on",
        Some(false) => "OFF",
        None => "?",
    }
}

// =============================================================================================
// Top suspects
// =============================================================================================

struct Rule {
    score: u32,
    title: String,
    evidence: Vec<String>,
    next: &'static str,
}

impl Rule {
    fn new(title: impl Into<String>, next: &'static str) -> Rule {
        Rule {
            score: 0,
            title: title.into(),
            evidence: Vec::new(),
            next,
        }
    }
    fn add(&mut self, n: usize, per: u32, cap: u32, label: impl Into<String>) {
        if n > 0 {
            self.score = self
                .score
                .saturating_add((n as u32).saturating_mul(per).min(cap));
            self.evidence.push(format!("{} x{n}", label.into()));
        }
    }
    /// Like [`Rule::add`] for a label that already carries per-code counts (`0x124 x5 + ...`).
    fn add_codes(&mut self, n: usize, per: u32, cap: u32, codes: String) {
        if n > 0 {
            self.score = self
                .score
                .saturating_add((n as u32).saturating_mul(per).min(cap));
            self.evidence.push(codes);
        }
    }
    fn flag(&mut self, cond: bool, pts: u32, label: impl Into<String>) {
        if cond {
            self.score = self.score.saturating_add(pts);
            self.evidence.push(label.into());
        }
    }
}

/// Add SMART evidence (system/smart.json) to the storage rule. Returns whether SMART was
/// readable for at least one disk.
fn smart_suspect_evidence(i: &Inputs, st: &mut Rule) -> bool {
    let vs = smart_verdicts(i);
    let failing: Vec<String> = vs
        .iter()
        .filter(|v| v.status == Some(CheckStatus::Bad))
        .map(|v| format!("{}: {}", v.label, v.bad.join(", ")))
        .collect();
    st.add(
        failing.len(),
        10,
        20,
        format!("SMART failing ({})", failing.join("; ")),
    );
    let warned: Vec<String> = vs
        .iter()
        .filter(|v| v.status == Some(CheckStatus::Warn) && !v.warn.is_empty())
        .map(|v| format!("{}: {}", v.label, v.warn.join(", ")))
        .collect();
    st.add(
        warned.len(),
        3,
        6,
        format!("SMART warning signs ({})", warned.join("; ")),
    );
    let crc = vs.iter().filter(|v| v.crc > 0).count();
    st.add(crc, 2, 4, "SATA CRC errors (cable/port)");
    vs.iter().any(|v| v.status.is_some())
}

pub fn suspects(i: &Inputs, f: &Facts) -> (Vec<Suspect>, Vec<String>) {
    let codes = f.code_counts();
    let cat_count = |c: Cat, primary_only: bool| -> usize {
        codes
            .iter()
            .filter(|(code, _)| {
                stop_code(**code).is_some_and(|s| {
                    if primary_only {
                        s.cats.first() == Some(&c)
                    } else {
                        s.cats.contains(&c)
                    }
                })
            })
            .map(|(_, n)| *n)
            .sum()
    };
    let code_list = |c: Cat| -> String {
        codes
            .iter()
            .filter(|(code, _)| stop_code(**code).is_some_and(|s| s.cats.first() == Some(&c)))
            .map(|(code, n)| format!("{} x{n}", code_str(*code)))
            .collect::<Vec<_>>()
            .join(" + ")
    };
    let mut rules: Vec<Rule> = Vec::new();

    let whea_by = |ids: &[u32]| f.whea.iter().filter(|w| ids.contains(&w.id)).count();
    let ram = ram_overall(i);

    // Hardware: CPU / RAM / PSU / overclock.
    let mut hw = Rule::new(
        "CPU/RAM/PSU hardware fault or unstable overclock (WHEA)",
        "load BIOS defaults (disable XMP/EXPO, PBO, undervolt/OC), update BIOS, test with memtest86 and OCCT/Prime95, check CPU temps and PSU",
    );
    let fatal = f.whea_fatal();
    if fatal > 0 {
        let ids = top_counts(f.whea.iter().filter(|w| w.fatal).map(|w| w.id.to_string()));
        hw.add(
            fatal,
            4,
            24,
            format!(
                "WHEA fatal ({})",
                ids.iter()
                    .map(|x| x.0.clone())
                    .collect::<Vec<_>>()
                    .join("/")
            ),
        );
    }
    hw.add(whea_by(&[19]), 1, 8, "WHEA 19 corrected CPU");
    hw.add(whea_by(&[17]), 1, 4, "WHEA 17 corrected PCIe");
    hw.add(hwinfo_whea(i), 2, 8, "WHEA errors in HWiNFO log");
    let hwc = cat_count(Cat::Hw, true);
    if hwc > 0 {
        hw.add_codes(hwc, 4, 20, code_list(Cat::Hw));
    }
    // The newest crashlogs stability test.
    let stress = i
        .stress
        .as_ref()
        .ok()
        .and_then(|v| v.first())
        .filter(|(_, s)| !s.injected)
        .map(|(_, s)| stress_class(s));
    hw.flag(
        stress == Some(StressClass::Unfinished),
        6,
        "crashlogs stability test did not finish (crash under load)",
    );
    hw.flag(
        stress == Some(StressClass::Cpu),
        12,
        "crashlogs stability test: CPU core errors",
    );
    hw.flag(
        matches!(stress, Some(StressClass::Whea | StressClass::Fail)),
        10,
        "crashlogs stability test failed",
    );
    if hw.score > 0 {
        hw.flag(ram.xmp.is_some(), 2, "RAM above JEDEC (XMP/EXPO)");
    }
    rules.push(hw);

    // RAM.
    let mut rm = Rule::new(
        "RAM instability (faulty module or XMP/EXPO)",
        "memtest86 (4 passes), then disable XMP/EXPO; test one module at a time; do not mix kits",
    );
    let ramc = cat_count(Cat::Ram, true);
    if ramc > 0 {
        rm.add_codes(ramc, 3, 18, code_list(Cat::Ram));
    }
    let ram2 = cat_count(Cat::Ram, false).saturating_sub(ramc);
    rm.add(ram2, 1, 4, "stop codes that can also be RAM");
    rm.add(
        f.memdiag.iter().filter(|m| m.1 == Some(true)).count(),
        8,
        16,
        "Windows Memory Diagnostic errors",
    );
    rm.add(whea_by(&[47, 46]), 2, 10, "WHEA memory errors");
    rm.flag(
        stress == Some(StressClass::Memory),
        12,
        "crashlogs stability test: memory errors",
    );
    if rm.score > 0 || ramc + ram2 > 0 {
        rm.flag(ram.xmp.is_some(), 3, "XMP/EXPO active");
        rm.flag(!ram.mixed.is_empty(), 2, "mixed modules");
    }
    let sys_dll_apps = {
        let mut apps: BTreeSet<String> = BTreeSet::new();
        for c in &f.app_crashes {
            let m = c.module.to_ascii_lowercase();
            if ["ntdll.dll", "kernelbase.dll", "ucrtbase.dll"].contains(&m.as_str()) {
                apps.insert(c.app.to_ascii_lowercase());
            }
        }
        apps.len()
    };
    if sys_dll_apps >= 3 {
        rm.flag(
            true,
            2,
            format!("system DLL crashes in {sys_dll_apps} apps"),
        );
    }
    rules.push(rm);

    // Storage.
    let mut st = Rule::new(
        "System disk / storage path (disk, cable, controller, NTFS corruption)",
        "check SMART (CrystalDiskInfo), chkdsk C: /f /r from WinRE, reseat/replace the SATA cable or NVMe, update SSD firmware and storage driver, back up data now",
    );
    let sc_ = cat_count(Cat::Storage, true);
    if sc_ > 0 {
        st.add_codes(sc_, 3, 15, code_list(Cat::Storage));
    }
    let count_disk = |prov: &str, ids: &[u32]| {
        f.disk_events
            .iter()
            .filter(|e| {
                e.provider
                    .to_ascii_lowercase()
                    .trim_start_matches("microsoft-windows-")
                    == prov
                    && ids.contains(&e.id)
            })
            .count()
    };
    st.add(count_disk("disk", &[7]), 3, 12, "disk 7 bad block");
    st.add(
        count_disk("disk", &[51, 153]),
        1,
        6,
        "disk 51/153 I/O errors",
    );
    st.add(count_disk("ntfs", &[55, 98, 137]), 2, 8, "NTFS corruption");
    let unhealthy: Vec<String> = i
        .cim_rows("MSFT_PhysicalDisk")
        .iter()
        .filter(|d| {
            health_status(field(d, "HealthStatus")).0 >= CheckStatus::Warn
                || op_status_names(field(d, "OperationalStatus")).0 == CheckStatus::Bad
        })
        .map(|d| gs(d, "FriendlyName").unwrap_or_else(|| "disk".into()))
        .collect();
    st.add(
        unhealthy.len(),
        8,
        16,
        format!("disk health problem ({})", unhealthy.join(", ")),
    );
    // SMART read natively is preferred; the CIM counters only count when it read nothing.
    let smart_read = smart_suspect_evidence(i, &mut st);
    if !smart_read {
        let uncorr = i
            .cim_rows("MSFT_StorageReliabilityCounter")
            .iter()
            .filter(|c| {
                gu(c, "ReadErrorsUncorrected")
                    .unwrap_or(0)
                    .saturating_add(gu(c, "WriteErrorsUncorrected").unwrap_or(0))
                    > 0
            })
            .count();
        st.add(uncorr, 8, 16, "disk with uncorrected read/write errors");
    }
    let mut srt_files: Vec<String> = Vec::new();
    let mut srt_kinds: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut srt_disk_codes = 0;
    if let Ok(s) = &i.srt {
        for sess in &s.sessions {
            for rc in &sess.root_causes {
                let k = classify_root_cause(rc);
                let key = match &k {
                    RootCause::CorruptFile(f) => {
                        if !srt_files.contains(f) {
                            srt_files.push(f.clone());
                        }
                        "file"
                    }
                    RootCause::Patch => "patch",
                    RootCause::Bcd => "bcd",
                    RootCause::Registry => "registry",
                    RootCause::Disk => "disk",
                    _ => "other",
                };
                *srt_kinds.entry(key).or_insert(0) += 1;
            }
            srt_disk_codes += sess
                .tests
                .iter()
                .chain(&sess.repair_actions)
                .filter(|t| t.error_code.as_deref().is_some_and(is_disk_error_code))
                .count();
        }
    }
    st.flag(
        srt_kinds.contains_key("disk"),
        8,
        "SrtTrail: disk/volume metadata root cause",
    );
    st.add(srt_disk_codes, 2, 6, "SrtTrail disk I/O error codes");
    if st.score > 0 {
        st.add(
            f.volmgr.iter().filter(|e| e.id == 161).count(),
            1,
            3,
            "volmgr 161 dump write failed",
        );
    }
    rules.push(st);

    // Corrupt boot-critical file named by Startup Repair.
    for file in &srt_files {
        let mut r = Rule::new(
            format!("Corrupt/missing boot-critical file {file} (Startup Repair root cause)"),
            "from WinRE cmd: if third-party, rename the file to .bak (or System Restore); if a Windows file, sfc /scannow /offbootdir=C:\\ /offwindir=C:\\Windows; then chkdsk C: /f and check disk health (corruption often starts at the disk)",
        );
        r.flag(true, 12, format!("SrtTrail root cause names {file}"));
        let lf = file.to_ascii_lowercase();
        let changed = all_changes(i, f)
            .iter()
            .filter(|c| c.kind != KIND_DRIVER_FILE_DATE)
            .any(|c| {
                c.refs.contains(&lf)
                    || c.what
                        .to_ascii_lowercase()
                        .contains(lf.trim_end_matches(".sys"))
            });
        r.flag(changed, 2, "same driver appears in recent installs");
        rules.push(r);
    }

    // Boot config / registry.
    let mut bc = Rule::new(
        "Broken boot configuration or registry (Startup Repair)",
        "from WinRE: bootrec /scanos, bootrec /rebuildbcd, bcdboot C:\\Windows; for registry: System Restore",
    );
    bc.add(
        srt_kinds.get("bcd").copied().unwrap_or(0),
        8,
        8,
        "SrtTrail: BCD/boot manager root cause",
    );
    bc.add(
        srt_kinds.get("registry").copied().unwrap_or(0),
        8,
        8,
        "SrtTrail: registry root cause",
    );
    bc.add_codes(cat_count(Cat::Boot, true), 3, 9, code_list(Cat::Boot));
    if let Ok(b) = &i.bootstat {
        let zero = b
            .iter()
            .filter(|e| {
                let n = e.note.to_ascii_lowercase();
                e.bytes == Some(0)
                    && !n.starts_with("not found")
                    && !n.starts_with("metadata unavailable")
                    && !zero_bytes_is_normal(&e.source)
            })
            .count();
        bc.add(zero, 6, 12, "zero-byte hive/boot file");
    }
    rules.push(bc);

    // Recent update / install.
    let mut up = Rule::new(
        "A recent update or driver install",
        "WinRE > Troubleshoot > Advanced options > Uninstall Updates (latest quality update first) or System Restore to before the first crash; roll back the named driver",
    );
    up.add(
        srt_kinds.get("patch").copied().unwrap_or(0),
        10,
        10,
        "SrtTrail: 'a patch is preventing the system from starting'",
    );
    if let Some((rf, _)) = reference_time(i, f) {
        let changes = all_changes(i, f);
        let hits = changes_before(&changes, rf);
        // File dates are not install times: they never score.
        let drv = hits
            .iter()
            .filter(|c| c.kind == KIND_DEVICE_INSTALL)
            .count();
        let upd = hits
            .iter()
            .filter(|c| c.kind != KIND_DEVICE_INSTALL && c.kind != KIND_DRIVER_FILE_DATE)
            .count();
        up.add(drv, 2, 6, "driver installs <=48h before first failure");
        up.add(upd, 1, 4, "updates/programs <=48h before first failure");
    }
    rules.push(up);

    // GPU.
    let mut gpu = Rule::new(
        "GPU driver or GPU (display timeouts / TDR)",
        "clean-install the GPU driver (DDU in safe mode), remove GPU overclock, check GPU temps and PCIe power cables, try another driver version",
    );
    gpu.add_codes(cat_count(Cat::Gpu, true), 4, 16, code_list(Cat::Gpu));
    gpu.add(f.tdr.len(), 2, 10, "GPU TDR events");
    rules.push(gpu);

    // Driver bug.
    let mut drv = Rule::new(
        "A faulty third-party driver (software)",
        "open the minidumps in WinDbg (!analyze -v) to get the driver name; update/remove recently added drivers, AV, anti-cheat, RGB/monitoring tools",
    );
    let dc = cat_count(Cat::Driver, true);
    if dc > 0 {
        drv.add_codes(dc, 2, 14, code_list(Cat::Driver));
    }
    drv.add(
        f.pnp_load_failures.len().min(3),
        1,
        2,
        "Kernel-PnP 219 driver load failures",
    );
    rules.push(drv);

    // Verifier.
    let mut ver = Rule::new(
        "Driver Verifier is on (deliberate BSODs)",
        "verifier /reset, then reboot",
    );
    let verifier_on = i
        .memory_management
        .as_ref()
        .ok()
        .and_then(|m| gs(&Value::Object(m.clone()), "VerifyDrivers"))
        .is_some();
    ver.flag(verifier_on, 6, "VerifyDrivers set in registry");
    ver.add_codes(
        cat_count(Cat::Verifier, true),
        3,
        9,
        code_list(Cat::Verifier),
    );
    rules.push(ver);

    // Power loss / hangs.
    let mut pw = Rule::new(
        "Sudden power loss or hard freeze (PSU, power, thermals, hardware hang)",
        "check PSU and power cables/outlet/UPS, watch temperatures under load (HWiNFO), load BIOS defaults; a forced power-off means the system froze",
    );
    let hard = f
        .kp41
        .iter()
        .filter(|k| k.bugcheck == Some(0) && !k.power_button)
        .count();
    let forced = f
        .kp41
        .iter()
        .filter(|k| k.power_button && k.bugcheck.is_none_or(|c| c == 0))
        .count();
    pw.add(hard, 2, 12, "Kernel-Power 41 code 0 (no BSOD)");
    pw.add(forced, 2, 8, "forced power-off (power button)");
    let severe_thermal = f
        .thermal
        .iter()
        .filter(|t| {
            let l = t.what.to_ascii_lowercase();
            l.contains("shut") || l.contains("critical")
        })
        .count();
    pw.add(severe_thermal, 3, 9, "thermal shutdown/critical events");
    rules.push(pw);

    // Rank.
    rules.retain(|r| r.score > 0);
    rules.sort_by_key(|r| std::cmp::Reverse(r.score));
    let top: Vec<Suspect> = rules
        .into_iter()
        .take(5)
        .enumerate()
        .map(|(n, r)| Suspect {
            rank: n + 1,
            score: r.score,
            strength: if r.score >= 10 {
                "strong"
            } else if r.score >= 5 {
                "moderate"
            } else {
                "weak"
            },
            title: r.title,
            evidence: r.evidence.join(" + "),
            next_steps: r.next.to_string(),
        })
        .collect();

    let mut notes = Vec::new();
    if top.first().is_none_or(|s| s.score < 5) {
        notes.push("Evidence is thin: no rule scored above 'weak'. Treat the list as hints, not conclusions.".to_string());
    }
    let dumps_off = i
        .crash_control
        .as_ref()
        .ok()
        .and_then(|c| gu(&Value::Object(c.clone()), "CrashDumpEnabled"))
        == Some(0);
    if dumps_off {
        notes.push("Crash dumps are DISABLED: BSOD details (faulting driver) cannot be recovered; enable small dumps (see DUMP READINESS).".to_string());
    }
    if f.volmgr.iter().any(|e| e.id == 161) {
        notes.push(
            "volmgr 161: dumps failed to write during crashes, so dump evidence is incomplete."
                .to_string(),
        );
    }
    if let Err(e) = &i.events {
        notes.push(format!(
            "No event data ({e}): crash history and hardware signals are blind."
        ));
    }
    if i.env.offline {
        notes.push("Offline collection: no CIM data (disk health, RAM config, problem devices); rerun live once it boots for those.".to_string());
    }
    (top, notes)
}

// =============================================================================================
// Rendering
// =============================================================================================

pub fn render_text(s: &Summary) -> String {
    let mut o = String::new();
    let rule = "=".repeat(WIDTH);
    let thin = "-".repeat(WIDTH);
    let h = &s.header;
    o.push_str(&format!(
        "CRASHLOGS SUMMARY - crashlogs {}\n{rule}\n",
        s.version
    ));
    match &s.target_host {
        Some(t) if !t.eq_ignore_ascii_case(&h.host) => line(
            &mut o,
            &format!("Host:       {t} (target install; tool ran on {})", h.host),
        ),
        _ => line(&mut o, &format!("Host:       {}", h.host)),
    }
    line(
        &mut o,
        &format!("Mode:       {} - {}", h.mode, h.mode_reason),
    );
    if let Some(e) = &h.detection_error {
        line(&mut o, &format!("!!! DETECTION ERROR: {e}"));
    }
    if !h.other_candidates.is_empty() {
        line(
            &mut o,
            &format!(
                "Other Windows installs found (not used): {}",
                h.other_candidates.join(", ")
            ),
        );
    }
    line(
        &mut o,
        &format!(
            "Window:     last {} days, {} .. {} (all times UTC unless marked local)",
            h.days, s.window_start, s.generated
        ),
    );
    line(
        &mut o,
        &format!(
            "Run:        elevated={} winpe={}",
            yes_no(h.elevated),
            yes_no(h.winpe)
        ),
    );
    let count = |st: &str| h.collectors.iter().filter(|c| c.status == st).count();
    line(
        &mut o,
        &format!(
            "Collectors: {} ok, {} warn, {} FAILED, {} TIMED OUT, {} skipped",
            count("ok"),
            count("warn"),
            count("fail"),
            count("timeout"),
            count("skip")
        ),
    );
    for c in h
        .collectors
        .iter()
        .filter(|c| c.status == "fail" || c.status == "timeout")
    {
        wrap(
            &mut o,
            &format!(
                "[{}] {}: {}",
                c.status,
                c.name,
                c.error.as_deref().unwrap_or("")
            ),
            "  ",
            "      ",
        );
    }
    let skipped: Vec<String> = h
        .collectors
        .iter()
        .filter(|c| c.status == "skip")
        .map(|c| format!("{} ({})", c.name, c.error.as_deref().unwrap_or("")))
        .collect();
    if !skipped.is_empty() {
        wrap(
            &mut o,
            &format!("skipped: {}", skipped.join(", ")),
            "  ",
            "      ",
        );
    }
    for g in &s.data_gaps {
        wrap(&mut o, &format!("data gap: {g}"), "  ", "      ");
    }
    wrap(
        &mut o,
        &format!(
            "At a glance: {} BAD, {} WARN, {} unknown, {} OK{}; top suspect: {}",
            s.counts.bad,
            s.counts.warn,
            s.counts.unknown,
            s.counts.ok,
            if h.elevated {
                String::new()
            } else {
                format!(
                    "; not elevated: {} check(s) limited (marked 'needs admin')",
                    s.counts.admin_limited
                )
            },
            s.top_suspects
                .first()
                .map_or("none (see TOP SUSPECTS)".to_string(), |t| format!(
                    "[{}] {}",
                    t.strength, t.title
                ))
        ),
        "",
        "    ",
    );
    line(
        &mut o,
        "Legend: [OK] fine  [WARN] worth a look  [BAD] likely problem  [??] unknown / data missing",
    );

    for (n, sec) in s.sections.iter().enumerate() {
        o.push_str(&format!("\n{thin}\n{}. {}\n{thin}\n", n + 1, sec.title));
        for c in &sec.checks {
            wrap(
                &mut o,
                &c.title,
                &format!("{:<7}", c.status.marker()),
                "       ",
            );
            for e in &c.evidence {
                // Lines starting with spaces are sub-items of the previous line (no dash).
                let depth = (e.len() - e.trim_start().len()).div_ceil(2).min(3);
                if depth == 0 {
                    wrap(&mut o, e, "       - ", "           ");
                } else {
                    let pre = format!("         {}", "  ".repeat(depth - 1));
                    wrap(&mut o, e.trim_start(), &pre, &format!("{pre}    "));
                }
            }
        }
    }
    o.push_str(&format!(
        "\n{thin}\n{}. TOP SUSPECTS (rules-based; verify against the evidence above)\n{thin}\n",
        s.sections.len() + 1
    ));
    if s.top_suspects.is_empty() {
        line(
            &mut o,
            "No suspect scored: nothing in the collected data points at a cause.",
        );
    }
    for t in &s.top_suspects {
        wrap(
            &mut o,
            &format!(
                "{}. [{}] {} (score {})",
                t.rank, t.strength, t.title, t.score
            ),
            "",
            "     ",
        );
        wrap(
            &mut o,
            &format!("evidence: {}", t.evidence),
            "     ",
            "               ",
        );
        wrap(
            &mut o,
            &format!("next: {}", t.next_steps),
            "     ",
            "           ",
        );
    }
    for n in &s.suspect_notes {
        wrap(&mut o, &format!("note: {n}"), "", "      ");
    }
    o
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn line(o: &mut String, s: &str) {
    wrap(o, s, "", "    ");
}

/// Word-wrap `text` at [`WIDTH`] with `first`/`cont` prefixes; output is ASCII-only. Lines that
/// already fit keep their inner spacing (tables).
fn wrap(out: &mut String, text: &str, first: &str, cont: &str) {
    let text = ascii(text);
    let text = text.trim_end();
    if first.len() + text.len() <= WIDTH {
        out.push_str(first);
        out.push_str(text);
        out.push('\n');
        return;
    }
    let mut cur = String::from(first);
    let mut empty = true;
    for w in text.split(' ').filter(|w| !w.is_empty()) {
        if !empty && cur.len() + 1 + w.len() > WIDTH {
            out.push_str(cur.trim_end());
            out.push('\n');
            cur = String::from(cont);
            empty = true;
        }
        if !empty {
            cur.push(' ');
        }
        cur.push_str(w);
        empty = false;
    }
    out.push_str(cur.trim_end());
    out.push('\n');
}

/// Plain ASCII: common symbols transliterated, control chars → space, the rest → `?`.
pub fn ascii(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\r' | '\n' | '\t' => o.push(' '),
            c if c.is_ascii_control() => {}
            c if c.is_ascii() => o.push(c),
            '\u{00AE}' => o.push_str("(R)"),
            '\u{2122}' => o.push_str("(TM)"),
            '\u{00A9}' => o.push_str("(C)"),
            '\u{00B0}' => o.push_str("deg"),
            '\u{00D7}' => o.push('x'),
            '\u{2192}' => o.push_str("->"),
            '\u{2013}' | '\u{2014}' => o.push('-'),
            '\u{2018}' | '\u{2019}' => o.push('\''),
            '\u{201C}' | '\u{201D}' => o.push('"'),
            '\u{00A0}' | '\u{200E}' | '\u{200F}' | '\u{FEFF}' => o.push(' '),
            _ => o.push('?'),
        }
    }
    o
}

// =============================================================================================
// Small helpers: values, numbers, time, text
// =============================================================================================

fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    let found = obj.get(key).or_else(|| {
        obj.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })?;
    (!found.is_null()).then_some(found)
}

fn val_str(v: &Value) -> Option<String> {
    let s = match v {
        Value::Null => return None,
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Array(a) => a.iter().filter_map(val_str).collect::<Vec<_>>().join(", "),
        Value::Object(_) => {
            return field(v, "value")
                .and_then(val_str)
                .or_else(|| field(v, "DateTime").and_then(val_str));
        }
    };
    (!s.is_empty()).then_some(s)
}

fn val_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let t = s.trim();
            match strip_hex(t) {
                Some(h) => u64::from_str_radix(h, 16).ok().map(|x| x as f64),
                None => t.parse::<f64>().ok(),
            }
        }
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        Value::Array(a) => a.first().and_then(val_f64),
        Value::Object(_) => field(v, "value").and_then(val_f64),
        Value::Null => None,
    }
}

fn val_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64().or_else(|| {
            n.as_f64()
                .filter(|f| *f >= 0.0 && f.is_finite())
                .map(|f| f as u64)
        }),
        Value::String(s) => {
            let t = s.trim();
            hex_or_dec(t).or_else(|| {
                t.parse::<f64>()
                    .ok()
                    .filter(|f| *f >= 0.0 && f.is_finite())
                    .map(|f| f as u64)
            })
        }
        _ => val_f64(v)
            .filter(|f| *f >= 0.0 && f.is_finite())
            .map(|f| f as u64),
    }
}

fn val_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_f64().map(|x| x != 0.0),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" | "enabled" => Some(true),
            "false" | "0" | "no" | "off" | "disabled" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn val_time(v: &Value) -> Option<Timestamp> {
    match v {
        Value::String(s) => parse_time(s),
        Value::Object(_) => field(v, "value")
            .and_then(val_time)
            .or_else(|| field(v, "DateTime").and_then(val_time)),
        _ => None,
    }
}

fn gs(v: &Value, key: &str) -> Option<String> {
    field(v, key).and_then(val_str)
}
fn gs_any(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| gs(v, k))
}
fn gn(v: &Value, key: &str) -> Option<f64> {
    field(v, key).and_then(val_f64)
}
fn gu(v: &Value, key: &str) -> Option<u64> {
    field(v, key).and_then(val_u64)
}
fn gb(v: &Value, key: &str) -> Option<bool> {
    field(v, key).and_then(val_bool)
}
fn gt(v: &Value, key: &str) -> Option<Timestamp> {
    field(v, key).and_then(val_time)
}

fn de_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(val_str(&Value::deserialize(d)?).unwrap_or_default())
}
fn de_opt_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(val_str(&Value::deserialize(d)?))
}
fn de_opt_u64<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(val_u64(&Value::deserialize(d)?))
}
fn de_strings<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(a) => a.iter().filter_map(val_str).collect(),
        other => val_str(&other).into_iter().collect(),
    })
}
fn de_vec<'de, D: Deserializer<'de>, T: DeserializeOwned>(d: D) -> Result<Vec<T>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Array(a) => a
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        Value::Null => Vec::new(),
        other => serde_json::from_value(other).ok().into_iter().collect(),
    })
}

fn strip_hex(t: &str) -> Option<&str> {
    t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))
}

/// `0x..` → hex, else decimal.
fn hex_or_dec(s: &str) -> Option<u64> {
    let t = s.trim();
    match strip_hex(t) {
        Some(h) => u64::from_str_radix(h.trim(), 16).ok(),
        None => t.parse().ok(),
    }
}

/// A bugcheck parameter: always hex, with or without `0x` (`3`, `ffffc00f5a1c7060`,
/// `0x0000000000000003`). Empty or non-hex → `None`.
fn hex_param(s: &str) -> Option<u64> {
    let t = s.trim();
    let h = strip_hex(t).unwrap_or(t).trim_start_matches('0');
    if h.is_empty() {
        // "0", "0x0000" (but not "" / "0x").
        return (!t.is_empty() && strip_hex(t) != Some("")).then_some(0);
    }
    if h.len() > 16 {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// Like [`hex_or_dec`] but takes the first token (`0x2 (something)`).
fn hex_or_dec_lenient(s: &str) -> Option<u64> {
    hex_or_dec(s.split_whitespace().next()?.trim_end_matches(['.', ',']))
}

fn basename(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// `E:\Windows\System32\config\SYSTEM` -> `System32\config\SYSTEM` (drive letters differ in WinRE).
fn short_windows_path(p: &str) -> &str {
    let low = p.to_ascii_lowercase();
    match low.find("\\windows\\") {
        Some(i) => p.get(i + "\\windows\\".len()..).unwrap_or(p),
        None => p,
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(3)).collect();
    t.push_str("...");
    t
}

fn or_q(s: &str) -> String {
    if s.trim().is_empty() {
        "?".into()
    } else {
        s.to_string()
    }
}

/// Text after `label` (case-insensitive) up to `,` / end of line; leading `:`/spaces trimmed.
fn after(hay: &str, label: &str) -> Option<String> {
    let lh = hay.to_ascii_lowercase();
    let pos = lh.find(&label.to_ascii_lowercase())? + label.len();
    let rest = hay.get(pos..)?.trim_start_matches([':', ' ', '\t', '=']);
    let end = rest.find([',', '\r', '\n']).unwrap_or(rest.len());
    let s = rest.get(..end)?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Sum that saturates instead of overflowing (values come from input files).
fn sat_sum(it: impl Iterator<Item = u64>) -> u64 {
    it.fold(0u64, u64::saturating_add)
}

/// Count occurrences, sorted by count desc then name.
fn top_counts(items: impl Iterator<Item = String>) -> Vec<(String, usize)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for it in items {
        *m.entry(it).or_insert(0) += 1;
    }
    let mut v: Vec<(String, usize)> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

fn fmt_counts(v: &[(String, usize)], max: usize) -> String {
    let mut s = v
        .iter()
        .take(max)
        .map(|(k, n)| format!("{k} x{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    if v.len() > max {
        s.push_str(&format!(" (+{} more)", v.len() - max));
    }
    s
}

fn span(times: &[Option<Timestamp>]) -> String {
    let ts: Vec<Timestamp> = times.iter().flatten().copied().collect();
    match (ts.iter().min(), ts.iter().max()) {
        (Some(a), Some(b)) if a == b => fmt_ts(*a),
        (Some(a), Some(b)) => format!("{} .. {}", fmt_ts(*a), fmt_ts(*b)),
        _ => "time unknown".into(),
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn ts_from_civil(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<Timestamp> {
    if !(1970..=2200).contains(&y)
        || !(1..=12).contains(&mo)
        || !(1..=31).contains(&d)
        || h > 23
        || mi > 59
        || s > 60
    {
        return None;
    }
    Timestamp::from_second(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + s.min(59)).ok()
}

fn add_secs(t: Timestamp, s: i64) -> Timestamp {
    Timestamp::from_second(t.as_second().saturating_add(s)).unwrap_or(t)
}

fn fmt_day_num(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fmt_day(t: Timestamp) -> String {
    fmt_day_num(t.as_second().div_euclid(86_400))
}

fn fmt_ts(t: Timestamp) -> String {
    let secs = t.as_second();
    let rem = secs.rem_euclid(86_400);
    format!("{} {:02}:{:02}Z", fmt_day(t), rem / 3600, (rem % 3600) / 60)
}

fn fmt_opt_ts(t: Option<Timestamp>) -> String {
    t.map_or_else(|| "????-??-?? ??:??".into(), fmt_ts)
}

/// Parse the time formats collectors and Windows produce: RFC3339, `/Date(ms)/`, WMI DMTF
/// (`20231201081530.000000+060`), `YYYYMMDD`, `YYYY-MM-DD[ HH:MM:SS]`, `YYYY/MM/DD HH:MM:SS.mmm`,
/// `M/D/YYYY h:mm:ss AM (GMT)`. Times without offset are taken as UTC.
pub fn parse_time(s: &str) -> Option<Timestamp> {
    let t = s.trim().trim_matches('"').trim();
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t
        .strip_prefix("\\/Date(")
        .or_else(|| t.strip_prefix("/Date("))
    {
        let end = rest
            .char_indices()
            .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && c == '-')))
            .map_or(rest.len(), |(i, _)| i);
        let ms: i64 = rest.get(..end)?.parse().ok()?;
        return Timestamp::from_millisecond(ms).ok();
    }
    if let Ok(ts) = t.parse::<Timestamp>() {
        return Some(ts);
    }
    let groups: Vec<&str> = t
        .split(|c: char| !c.is_ascii_digit())
        .filter(|g| !g.is_empty())
        .collect();
    let g0 = *groups.first()?;
    if g0.len() == 14 && t.len() >= 14 {
        let n = |a: usize, b: usize| g0.get(a..b)?.parse::<i64>().ok();
        let ts = ts_from_civil(
            n(0, 4)?,
            n(4, 6)?,
            n(6, 8)?,
            n(8, 10)?,
            n(10, 12)?,
            n(12, 14)?,
        )?;
        let off = match (
            t.get(21..22),
            t.get(22..25).and_then(|x| x.parse::<i64>().ok()),
        ) {
            (Some("+"), Some(m)) => m,
            (Some("-"), Some(m)) => -m,
            _ => 0,
        };
        return Some(add_secs(ts, -off * 60));
    }
    if g0.len() == 8 && groups.len() == 1 {
        let n = |a: usize, b: usize| g0.get(a..b)?.parse::<i64>().ok();
        return ts_from_civil(n(0, 4)?, n(4, 6)?, n(6, 8)?, 0, 0, 0);
    }
    if groups.len() < 3 {
        return None;
    }
    let nums: Vec<i64> = groups
        .iter()
        .take(6)
        .map(|g| g.parse::<i64>().unwrap_or(0))
        .collect();
    let (y, mo, d) = if groups[0].len() == 4 {
        (nums[0], nums[1], nums[2])
    } else if groups[2].len() == 4 {
        if nums[0] > 12 {
            (nums[2], nums[1], nums[0])
        } else {
            (nums[2], nums[0], nums[1])
        }
    } else {
        return None;
    };
    let words: Vec<String> = t
        .split_whitespace()
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let pm = words.iter().any(|w| w == "pm");
    let am = words.iter().any(|w| w == "am");
    let mut h = nums.get(3).copied().unwrap_or(0);
    if pm && h < 12 {
        h += 12;
    } else if am && h == 12 {
        h = 0;
    }
    ts_from_civil(
        y,
        mo,
        d,
        h,
        nums.get(4).copied().unwrap_or(0),
        nums.get(5).copied().unwrap_or(0),
    )
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const NOW: &str = "2026-12-13T12:00:00Z";

    fn env(offline: bool) -> Env {
        let now: Timestamp = NOW.parse().unwrap();
        Env {
            tool_version: "0.1.0".into(),
            host: "TESTPC".into(),
            offline,
            mode: if offline {
                "OFFLINE (E:\\Windows)".into()
            } else {
                "LIVE (C:\\Windows)".into()
            },
            mode_reason: "test".into(),
            detection_error: None,
            other_candidates: vec![],
            elevated: true,
            winpe: offline,
            days: 30,
            now,
            cutoff: add_secs(now, -30 * 86_400),
            collectors: vec![
                CollectorInfo {
                    name: "Event logs".into(),
                    status: "ok".into(),
                    error: None,
                    warnings: vec![],
                },
                CollectorInfo {
                    name: "Boot and Startup Repair".into(),
                    status: "ok".into(),
                    error: None,
                    warnings: vec![],
                },
            ],
        }
    }

    fn load(files: &[(&str, String)], offline: bool) -> Inputs {
        let map: HashMap<String, Vec<u8>> = files
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone().into_bytes()))
            .collect();
        Inputs::load(env(offline), &|rel: &str| map.get(rel).cloned())
    }

    fn ev(
        time: &str,
        channel: &str,
        provider: &str,
        id: u32,
        level: &str,
        data: &[(&str, &str)],
        msg: &str,
    ) -> String {
        let d: Map<String, Value> = data
            .iter()
            .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
            .collect();
        serde_json::json!({
            "time": time, "channel": channel, "provider": provider, "event_id": id, "level": level,
            "record_id": 1, "computer": "TESTPC", "message": msg, "data": d
        })
        .to_string()
    }

    fn day(d: u32, h: u32) -> String {
        format!("2026-12-{d:02}T{h:02}:00:00.000Z")
    }

    #[test]
    fn empty_hive_logs_are_normal_but_empty_hive_is_bad() {
        let entry = |src: &str, bytes: u64| {
            serde_json::json!({"source": src, "bytes": bytes,
                "modified": "2026-12-01T00:00:00Z", "copied_to": null, "note": ""})
        };
        // A healthy PC: several 0-byte transaction logs (seen on a real elevated run).
        let healthy = serde_json::json!([
            entry(r"C:\Windows\bootstat.dat", 67584),
            entry(r"C:\Windows\System32\config\SYSTEM", 30_000_000),
            entry(r"C:\Windows\System32\config\SECURITY.LOG1", 0),
            entry(r"C:\Windows\System32\config\SECURITY.LOG2", 0),
            entry(r"C:\Windows\System32\config\DRIVERS.LOG1", 0),
        ])
        .to_string();
        let i = load(&[(model::BOOTSTAT_JSON, healthy)], false);
        let r = check_bootstat(&i, &Facts::default());
        assert_eq!(r.status, CheckStatus::Ok, "{r:?}");
        let broken =
            serde_json::json!([entry(r"C:\Windows\System32\config\SYSTEM", 0)]).to_string();
        let i = load(&[(model::BOOTSTAT_JSON, broken)], false);
        assert_eq!(
            check_bootstat(&i, &Facts::default()).status,
            CheckStatus::Bad
        );
    }

    #[test]
    fn disk_scan_result() {
        let run = |s: &str| {
            let i = load(&[(model::CHKDSK_SCAN_TXT, s.to_string())], false);
            check_disk_scan(&i, &Facts::default()).status
        };
        let ok = "===== fsutil dirty query C: =====\nVolume - C: is NOT Dirty\n===== chkdsk C: =====\n\
                  Windows has scanned the file system and found no problems.\n   0 KB in bad sectors.\n";
        assert_eq!(run(ok), CheckStatus::Ok);
        let bad = "===== chkdsk C: =====\nWindows has scanned the file system and found problems.\n\
                   Run CHKDSK with the /F (fix) option to correct these.\n   12 KB in bad sectors.\n";
        assert_eq!(run(bad), CheckStatus::Bad);
        let dirty = "Volume - C: is Dirty\n===== chkdsk C: =====\nfound no problems\n";
        assert_eq!(run(dirty), CheckStatus::Warn);
        assert_eq!(
            run("===== chkdsk C: =====\nDas Dateisystem ist in Ordnung\n"),
            CheckStatus::Unknown
        );
        let i = load(&[], false);
        assert_eq!(
            check_disk_scan(&i, &Facts::default()).status,
            CheckStatus::Unknown
        );
    }

    #[test]
    fn cancelled_stress_test_is_not_a_crash() {
        let s = crate::formats::stress::parse(
            "STARTED 2026-12-13T10:00:00Z\nPHASE memory START 2026-12-13T10:00:01Z\n\
             FINISHED 2026-12-13T10:01:00Z RESULT: CANCELLED (window closed or Ctrl+C)\n",
        );
        assert_eq!(stress_class(&s), StressClass::Cancelled);
        let s =
            crate::formats::stress::parse("STARTED 2026-12-13T10:00:00Z\nPHASE memory START x\n");
        assert_eq!(stress_class(&s), StressClass::Unfinished);
    }

    #[test]
    fn partial_key_events_is_a_data_gap() {
        let mut i = load(&[], false);
        i.env.collectors.push(CollectorInfo {
            name: "Key events".into(),
            status: "warn".into(),
            error: None,
            warnings: vec!["soft deadline reached: skipped Application".into()],
        });
        assert!(
            data_gaps(&i).iter().any(|g| g.contains("partial")),
            "{:?}",
            data_gaps(&i)
        );
        i.env.collectors.last_mut().unwrap().status = "timeout".into();
        assert!(
            data_gaps(&i)
                .iter()
                .any(|g| g.contains("collector timeout"))
        );
    }

    #[test]
    fn bcdedit_access_denied_is_not_corruption() {
        let denied = "The boot configuration data store could not be opened.\nAccess is denied.\n";
        let i = load(&[(model::BCDEDIT_ENUM_ALL_TXT, denied.to_string())], false);
        let r = check_winre_bcd(&i, &Facts::default());
        assert_ne!(r.status, CheckStatus::Bad, "{r:?}");
        let corrupt = "The boot configuration data store could not be opened.\nThe system cannot find the file specified.\n";
        let i = load(&[(model::BCDEDIT_ENUM_ALL_TXT, corrupt.to_string())], false);
        assert_eq!(
            check_winre_bcd(&i, &Facts::default()).status,
            CheckStatus::Bad
        );
    }

    fn find<'a>(s: &'a Summary, id: &str) -> &'a CheckResult {
        s.sections
            .iter()
            .flat_map(|x| &x.checks)
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("no check {id}"))
    }

    fn assert_ascii_and_sections(text: &str) {
        assert!(text.is_ascii(), "SUMMARY.txt must be ASCII");
        for h in [
            "BOOT FAILURES",
            "CRASH HISTORY",
            "HARDWARE SIGNALS",
            "DUMP READINESS",
            "STORAGE HEALTH",
            "MEMORY CONFIG",
            "DRIVERS",
            "SYSTEM",
            "TOP SUSPECTS",
        ] {
            assert!(text.contains(h), "missing section {h}");
        }
    }

    // ---- (a) WHEA-heavy hardware scenario --------------------------------------------------

    fn whea_files() -> Vec<(&'static str, String)> {
        let mut lines = Vec::new();
        for n in 0..12 {
            lines.push(ev(
                &day(1 + n % 10, 3),
                "System",
                "Microsoft-Windows-WHEA-Logger",
                18,
                "Error",
                &[("ErrorSource", "0"), ("ApicId", "4"), ("ErrorType", "9")],
                "",
            ));
        }
        for n in 0..20 {
            lines.push(ev(
                &day(1 + n % 10, 5),
                "System",
                "Microsoft-Windows-WHEA-Logger",
                19,
                "Warning",
                &[("ErrorSource", "1"), ("ApicId", "4")],
                "",
            ));
        }
        for n in 0..5 {
            lines.push(ev(&day(2 + n, 8), "System", "Microsoft-Windows-WER-SystemErrorReporting", 1001, "Error",
                &[("param1", "0x00000124 (0x0000000000000000, 0xffffb38b8e4ad028, 0x00000000be000000, 0x00000000800400a5)"),
                  ("param2", "C:\\Windows\\Minidump\\120226-1-01.dmp")], ""));
            lines.push(ev(
                &day(2 + n, 8),
                "System",
                "Microsoft-Windows-Kernel-Power",
                41,
                "Critical",
                &[
                    ("BugcheckCode", "292"),
                    ("PowerButtonTimestamp", "0"),
                    ("SleepInProgress", "0"),
                ],
                "",
            ));
        }
        let mem = serde_json::json!([
            {"Capacity": 17179869184u64, "Speed": 2133, "ConfiguredClockSpeed": 3600, "SMBIOSMemoryType": 26, "PartNumber": "CMK16GX4M2B3600C18", "Manufacturer": "Corsair", "DeviceLocator": "DIMM_A2"},
            {"Capacity": "17179869184", "Speed": "2133", "ConfiguredClockSpeed": "3600", "SMBIOSMemoryType": 26, "PartNumber": "CMK16GX4M2B3600C18", "Manufacturer": "Corsair", "DeviceLocator": "DIMM_B2"}
        ]);
        let inv: Vec<Value> = (0..5).map(|n| serde_json::json!({
            "source": format!("C:\\Windows\\Minidump\\12{:02}26-1-01.dmp", 2 + n), "bytes": 1_234_567,
            "modified": day(2 + n, 8), "copied_to": format!("dumps/minidump/{n}.dmp"), "note": ""})).collect();
        vec![
            (model::KEY_EVENTS_JSONL, lines.join("\n")),
            ("system/cim/Win32_PhysicalMemory.json", mem.to_string()),
            (model::REG_CRASH_CONTROL_JSON, r#"{"CrashDumpEnabled": 7, "AutoReboot": 1, "DumpFile": "%SystemRoot%\\MEMORY.DMP"}"#.into()),
            (model::REG_MEMORY_MANAGEMENT_JSON, r#"{"PagingFiles": ["?:\\pagefile.sys"]}"#.into()),
            (model::DUMP_INVENTORY_JSON, Value::Array(inv).to_string()),
            ("system/cim/Win32_Volume.json", r#"[{"DriveLetter":"C:","FreeSpace":200000000000,"Capacity":500000000000,"FileSystem":"NTFS"}]"#.into()),
            ("system/cim/MSFT_PhysicalDisk.json", r#"[{"FriendlyName":"Samsung SSD 980","MediaType":4,"BusType":17,"HealthStatus":0,"OperationalStatus":[2],"Size":500000000000,"DeviceId":"0"}]"#.into()),
        ]
    }

    #[test]
    fn whea_heavy_scenario() {
        let i = load(&whea_files(), false);
        let s = analyze(&i);
        assert_eq!(find(&s, "hw.whea").status, CheckStatus::Bad);
        assert!(
            find(&s, "hw.whea").title.contains("12 fatal"),
            "{:?}",
            find(&s, "hw.whea")
        );
        assert!(
            find(&s, "hw.whea")
                .evidence
                .iter()
                .any(|e| e.contains("ONE core"))
        );
        let bsod = find(&s, "crash.bsod");
        assert_eq!(bsod.status, CheckStatus::Bad);
        assert!(
            bsod.title.starts_with("5 BSOD(s)"),
            "KP41 duplicates must not be counted: {}",
            bsod.title
        );
        assert!(bsod.title.contains("WHEA_UNCORRECTABLE_ERROR"));
        assert_eq!(find(&s, "memory.modules").status, CheckStatus::Warn);
        assert_eq!(find(&s, "dump.config").status, CheckStatus::Ok);
        assert_eq!(find(&s, "dump.pagefile").status, CheckStatus::Ok);
        assert_eq!(find(&s, "dump.present").status, CheckStatus::Ok);
        assert_eq!(find(&s, "storage.physical_disks").status, CheckStatus::Ok);
        let top = &s.top_suspects[0];
        assert!(top.title.contains("CPU/RAM/PSU"), "{top:?}");
        assert_eq!(top.strength, "strong");
        assert!(top.evidence.contains("0x124 x5"), "{}", top.evidence);
        let text = render_text(&s);
        assert_ascii_and_sections(&text);
    }

    // ---- (b) boot failure scenario -----------------------------------------------------------

    fn boot_files() -> Vec<(&'static str, String)> {
        let srt = serde_json::json!({
            "last_successful_boot": "12/10/2026 7:15:02 AM (GMT)",
            "repair_attempts": 6,
            "sessions": [
                {"system_disk": "\\Device\\Harddisk0", "windows_dir": "C:\\Windows", "autochk_run": "0", "root_cause_count": 1,
                 "tests": [{"name": "Check for updates", "result": "Completed successfully.", "error_code": "0x0"},
                           {"name": "Boot critical file test", "result": "Failed.", "error_code": "0x2"}],
                 "root_causes": ["Boot critical file c:\\windows\\system32\\drivers\\badfilter.sys is corrupt."],
                 "repair_actions": [{"name": "File repair", "result": "Failed.", "error_code": "0x2"}]},
                {"system_disk": "\\Device\\Harddisk0", "windows_dir": "C:\\Windows", "autochk_run": "0", "root_cause_count": 1,
                 "tests": [{"name": "Check for updates", "result": "Completed successfully.", "error_code": "0x0"},
                           {"name": "Boot critical file test", "result": "Failed.", "error_code": "0x2"}],
                 "root_causes": ["Boot critical file c:\\windows\\system32\\drivers\\badfilter.sys is corrupt."],
                 "repair_actions": [{"name": "File repair", "result": "Failed.", "error_code": "0x2"}]}
            ]
        });
        let lines = [
            ev(
                &day(9, 20),
                "System",
                "Microsoft-Windows-WindowsUpdateClient",
                19,
                "Information",
                &[("updateTitle", "2026-12 Cumulative Update (KB5099999)")],
                "",
            ),
            ev(
                &day(10, 9),
                "System",
                "Microsoft-Windows-Kernel-Power",
                41,
                "Critical",
                &[("BugcheckCode", "0"), ("PowerButtonTimestamp", "0")],
                "",
            ),
            ev(
                &day(10, 9),
                "System",
                "volmgr",
                161,
                "Error",
                &[],
                "Dump file creation failed due to error during dump creation.",
            ),
            ev(&day(11, 9), "System", "volmgr", 161, "Error", &[], ""),
        ];
        let svcs = serde_json::json!([
            {"name": "badfilter", "display_name": "Bad Filter", "kind": "kernel_driver", "start": "boot", "state": null,
             "image_path": "\\SystemRoot\\System32\\drivers\\badfilter.sys", "binary": "E:\\Windows\\System32\\drivers\\badfilter.sys",
             "company": "Acme Corp", "file_version": "1.0", "file_modified": "2026-12-09T21:00:00Z"}
        ]);
        let bootstat = serde_json::json!([
            {"source": "E:\\Windows\\bootstat.dat", "bytes": 67584, "modified": "2026-12-11T09:00:00Z", "copied_to": null, "note": ""},
            {"source": "E:\\Windows\\System32\\config\\SYSTEM", "bytes": 0, "modified": "2026-12-11T09:00:00Z", "copied_to": null, "note": "empty hive"},
            {"source": "E:\\Windows\\System32\\config\\RegBack\\SYSTEM", "bytes": 0, "modified": "2026-01-01T00:00:00Z", "copied_to": null, "note": "0-byte RegBack is normal since Win10 1803"},
            {"source": "E:\\Windows\\System32\\config\\SAM", "bytes": 0, "modified": "", "copied_to": null, "note": "metadata unavailable: access denied"}
        ]);
        vec![
            (SRT_SESSIONS_JSON, srt.to_string()),
            (model::KEY_EVENTS_JSONL, lines.join("\n")),
            (model::REG_CRASH_CONTROL_JSON, r#"{"CrashDumpEnabled": 0, "AutoReboot": 1}"#.into()),
            (model::REG_MEMORY_MANAGEMENT_JSON, r#"{"PagingFiles": [""]}"#.into()),
            (model::SERVICES_JSON, svcs.to_string()),
            (model::BOOTSTAT_JSON, bootstat.to_string()),
            (model::DUMP_INVENTORY_JSON, "[]".into()),
            (REAGENT_XML, "<?xml version='1.0'?><WindowsRE version=\"2.0\"><WinreBCD id=\"{abc}\"/><InstallState state=\"1\"/></WindowsRE>".into()),
        ]
    }

    #[test]
    fn boot_failure_scenario() {
        let i = load(&boot_files(), true);
        let s = analyze(&i);
        let srt = find(&s, "boot.startup_repair");
        assert_eq!(srt.status, CheckStatus::Bad);
        assert!(srt.title.contains("badfilter.sys"), "{}", srt.title);
        assert!(
            srt.evidence
                .iter()
                .any(|e| e.contains("Sessions 1-2 (identical)")),
            "{:?}",
            srt.evidence
        );
        assert!(srt.evidence.iter().any(|e| e.contains("file not found")));
        let dc = find(&s, "dump.config");
        assert_eq!(dc.status, CheckStatus::Bad);
        assert!(
            dc.evidence
                .iter()
                .any(|e| e.contains("CrashDumpEnabled /t REG_DWORD /d 3"))
        );
        assert!(
            dc.evidence.iter().any(|e| e.contains("reg load HKLM\\OFF")),
            "offline instructions"
        );
        assert_eq!(find(&s, "dump.write_failures").status, CheckStatus::Bad);
        assert_eq!(
            find(&s, "dump.pagefile").status,
            CheckStatus::Warn,
            "no pagefile but dumps disabled"
        );
        let bs = find(&s, "boot.hives_bootstat");
        assert_eq!(bs.status, CheckStatus::Bad, "{bs:?}");
        assert_eq!(
            bs.evidence
                .iter()
                .filter(|e| e.contains("ZERO BYTES"))
                .count(),
            1,
            "RegBack/unavailable are not corruption: {:?}",
            bs.evidence
        );
        assert_eq!(find(&s, "boot.winre_bcd").title, "WinRE enabled");
        let ri = find(&s, "drivers.recent_installs");
        assert_eq!(ri.status, CheckStatus::Warn);
        assert!(ri.evidence.iter().any(|e| e.contains("KB5099999")));
        assert!(ri.evidence.iter().any(|e| e.contains("badfilter")));
        let top = &s.top_suspects[0];
        assert!(top.title.contains("badfilter.sys"), "{:?}", s.top_suspects);
        assert!(s.suspect_notes.iter().any(|n| n.contains("DISABLED")));
        assert_ascii_and_sections(&render_text(&s));
    }

    // ---- (c) offline: message="" everywhere, no CIM ----------------------------------------------

    #[test]
    fn offline_no_messages_no_cim() {
        let lines = [
            ev(
                &day(5, 10),
                "System",
                "Microsoft-Windows-WER-SystemErrorReporting",
                1001,
                "2",
                &[
                    (
                        "param1",
                        "0x0000009f (0x0000000000000003, 0xffffc00f5a1c7060, 0xffff8000f08cfa30, 0xffffc00f6c8ba010)",
                    ),
                    ("param2", "C:\\Windows\\MEMORY.DMP"),
                ],
                "",
            ),
            ev(
                &day(5, 10),
                "Application",
                "Windows Error Reporting",
                1001,
                "4",
                &[
                    ("Data0", "0"),
                    ("Data1", "0"),
                    ("Data2", "BlueScreen"),
                    ("Data3", "Not available"),
                    ("Data4", "0"),
                    ("Data5", "10.0.22631.2.0.0.256.48"),
                    ("Data6", "1033"),
                    ("Data7", "9f"),
                    ("Data8", "3"),
                ],
                "",
            ),
            ev(
                &day(6, 10),
                "Application",
                "Windows Error Reporting",
                1001,
                "4",
                &[
                    ("Data0", "0"),
                    ("Data1", "0"),
                    ("Data2", "BlueScreen"),
                    ("Data3", "x"),
                    ("Data4", "0"),
                    ("Data5", "10.0"),
                    ("Data6", "1033"),
                    ("Data7", "d1"),
                    ("Data8", "0"),
                ],
                "",
            ),
            ev(
                &day(5, 10),
                "System",
                "Microsoft-Windows-Kernel-Power",
                41,
                "1",
                &[("BugcheckCode", "159"), ("PowerButtonTimestamp", "0")],
                "",
            ),
            ev(
                &day(7, 11),
                "System",
                "Microsoft-Windows-Kernel-Power",
                41,
                "1",
                &[
                    ("BugcheckCode", "0"),
                    ("PowerButtonTimestamp", "133950000000000000"),
                ],
                "",
            ),
            ev(
                &day(7, 11),
                "System",
                "EventLog",
                6008,
                "2",
                &[("Data0", "11:02:03 AM"), ("Data1", "12/7/2026")],
                "",
            ),
            ev(
                &day(8, 12),
                "Application",
                "Application Error",
                1000,
                "2",
                &[
                    ("Data0", "game.exe"),
                    ("Data1", "1.0"),
                    ("Data2", "0"),
                    ("Data3", "nvwgf2umx.dll"),
                    ("Data4", "31.0"),
                    ("Data5", "0"),
                    ("Data6", "0xc0000005"),
                ],
                "",
            ),
            ev(
                &day(8, 13),
                "Application",
                "Application Error",
                1000,
                "2",
                &[
                    ("AppName", "chrome.exe"),
                    ("ModuleName", "ntdll.dll"),
                    ("ExceptionCode", "c0000374"),
                ],
                "",
            ),
            ev(
                &day(8, 14),
                "System",
                "Microsoft-Windows-WHEA-Logger",
                19,
                "3",
                &[("ErrorSource", "1")],
                "",
            ),
            ev(
                "garbage",
                "System",
                "disk",
                7,
                "2",
                &[("Data0", "\\Device\\Harddisk0\\DR0")],
                "",
            ),
            ev(
                &day(9, 1),
                "System",
                "Microsoft-Windows-Ntfs",
                98,
                "4",
                &[("DriveName", "C:")],
                "",
            ),
            ev(
                &day(9, 2),
                "System",
                "Microsoft-Windows-Ntfs",
                98,
                "Information",
                &[("DriveName", "D:")],
                "Volume D: is healthy. No action is needed.",
            ),
        ];
        let mut text = lines.join("\n");
        text.push_str("\nnot json at all\n");
        let files = vec![
            (model::KEY_EVENTS_JSONL, text),
            (model::REG_CRASH_CONTROL_JSON, r#"{"CrashDumpEnabled": "0x3", "AutoReboot": "1"}"#.into()),
            (model::REG_BIOS_JSON, r#"{"BIOSVersion": "F2", "BIOSReleaseDate": "03/15/2019", "SystemManufacturer": "Gigabyte"}"#.into()),
        ];
        let i = load(&files, true);
        assert_eq!(i.events_malformed, 1);
        let s = analyze(&i);
        let bsod = find(&s, "crash.bsod");
        assert_eq!(bsod.status, CheckStatus::Bad);
        assert!(
            bsod.title.starts_with("2 BSOD(s)"),
            "WER 9f dup + KP41 dup collapse, d1 separate: {}",
            bsod.title
        );
        assert!(bsod.title.contains("DRIVER_POWER_STATE_FAILURE"));
        assert!(bsod.title.contains("0xD1"));
        let kp = find(&s, "crash.kernel_power_41");
        assert!(kp.title.contains("1 forced power-off"), "{}", kp.title);
        let apps = find(&s, "crash.apps");
        assert!(
            apps.evidence
                .iter()
                .any(|e| e.starts_with("nvwgf2umx.dll x1")),
            "{:?}",
            apps.evidence
        );
        assert!(apps.evidence.iter().any(|e| e.starts_with("ntdll.dll x1")));
        let disk = find(&s, "hw.disk_events");
        assert_eq!(disk.status, CheckStatus::Bad);
        assert!(
            disk.title.starts_with("1 disk/NTFS"),
            "healthy Ntfs 98 ignored: {}",
            disk.title
        );
        assert_eq!(
            find(&s, "dump.config").title,
            "CrashDumpEnabled=3: small memory dump (minidump)"
        );
        for id in [
            "storage.physical_disks",
            "memory.modules",
            "drivers.problem_devices",
            "system.defender",
        ] {
            let c = find(&s, id);
            assert_eq!(c.status, CheckStatus::Unknown, "{id}");
            assert!(
                c.evidence.iter().any(|e| e.contains("offline")),
                "{id}: {:?}",
                c.evidence
            );
        }
        assert_eq!(
            find(&s, "system.bios").status,
            CheckStatus::Warn,
            "BIOS from 2019 is old"
        );
        assert_eq!(
            find(&s, "boot.startup_repair").status,
            CheckStatus::Ok,
            "absent SrtTrail is not an error"
        );
        assert!(s.data_gaps.iter().any(|g| g.contains("offline")));
        assert_ascii_and_sections(&render_text(&s));
    }

    // ---- (d) empty staging dir ---------------------------------------------------------------------

    #[test]
    fn empty_staging() {
        let mut e = env(false);
        e.collectors.clear();
        let i = Inputs::load(e, &|_: &str| None);
        let s = analyze(&i);
        for c in s.sections.iter().flat_map(|x| &x.checks) {
            assert!(
                matches!(c.status, CheckStatus::Unknown | CheckStatus::Ok),
                "{c:?}"
            );
            assert!(!c.title.is_empty(), "{c:?}");
        }
        assert!(s.top_suspects.is_empty());
        assert!(s.suspect_notes.iter().any(|n| n.contains("thin")));
        let text = render_text(&s);
        assert_ascii_and_sections(&text);
        assert!(serde_json::to_string(&s).is_ok());
    }

    #[test]
    fn malformed_inputs_never_panic() {
        let junk = vec![
            (model::KEY_EVENTS_JSONL, "{\"event_id\": \"x\", \"data\": 5}\n[1,2]\n{}".to_string()),
            (SRT_SESSIONS_JSON, r#"{"sessions": [{"tests": "nope", "root_causes": [1, null, "Registry is corrupt"]}], "repair_attempts": "7"}"#.into()),
            (model::BOOTSTAT_JSON, "{".into()),
            (model::DUMP_INVENTORY_JSON, r#"[{"source": 5, "bytes": "12"}, "x"]"#.into()),
            (model::PENDING_REBOOT_JSON, r#"{"RebootPending": true, "PendingFileRenameOperations": ["\\??\\C:\\x"], "errors": ["x"]}"#.into()),
            ("system/cim/Win32_PhysicalMemory.json", "".into()),
            ("system/cim/MSFT_PhysicalDisk.json", r#"{"FriendlyName": "single object", "HealthStatus": "Warning", "OperationalStatus": "OK"}"#.into()),
            ("system/cim/Win32_BIOS.json.error.txt", "PowerShell exploded\n".into()),
            (model::REG_CRASH_CONTROL_JSON, "[]".into()),
        ];
        let i = load(&junk, false);
        let s = analyze(&i);
        assert_eq!(
            find(&s, "boot.startup_repair").status,
            CheckStatus::Bad,
            "registry root cause"
        );
        assert_eq!(find(&s, "system.pending_reboot").status, CheckStatus::Warn);
        assert_eq!(find(&s, "storage.physical_disks").status, CheckStatus::Warn);
        assert!(
            i.cim
                .get("Win32_BIOS")
                .unwrap()
                .as_ref()
                .unwrap_err()
                .contains("PowerShell exploded")
        );
        assert_eq!(find(&s, "boot.hives_bootstat").status, CheckStatus::Unknown);
        assert_ascii_and_sections(&render_text(&s));
    }

    #[test]
    fn sysinfo_contract_details() {
        let files = vec![
            (model::REG_CRASH_CONTROL_JSON, r#"{"CrashDumpEnabled": 7}"#.to_string()),
            (model::REG_MEMORY_MANAGEMENT_JSON, r#"{"PagingFiles": []}"#.into()),
            ("system/cim/Win32_PageFileUsage.json", "[]".into()),
            (model::PENDING_REBOOT_JSON, "{}".into()),
            (REG_COMPUTER_NAME_JSON, r#"{"ComputerName": "GAMING-PC"}"#.into()),
            ("system/cim/Win32_PnPEntity.json", "[]".into()),
            ("system/cim/MSFT_StorageReliabilityCounter.json",
             r#"[{"PhysicalDiskDeviceId":"0","FriendlyName":"WD Blue","Temperature":41,"Wear":3,"ReadErrorsUncorrected":2,"WriteErrorsUncorrected":0}]"#.into()),
            (model::HOTFIXES_JSON, r#"[{"HotFixID":"KB5099999","InstalledOn":"2026-12-09"}]"#.into()),
            ("system/cim/Win32_OperatingSystem.json", r#"[{"Caption":"Microsoft Windows 11 Pro","BuildNumber":"26100","LastBootUpTime":"2026-12-13T08:00:00Z","SystemDrive":"C:"}]"#.into()),
        ];
        let i = load(&files, false);
        let s = analyze(&i);
        assert_eq!(find(&s, "dump.pagefile").status, CheckStatus::Bad);
        assert_eq!(find(&s, "system.pending_reboot").status, CheckStatus::Ok);
        assert_eq!(find(&s, "drivers.problem_devices").status, CheckStatus::Ok);
        let rel = find(&s, "storage.reliability");
        assert_eq!(rel.status, CheckStatus::Bad);
        assert!(
            rel.evidence[0].starts_with("WD Blue:"),
            "{:?}",
            rel.evidence
        );
        assert!(find(&s, "system.uptime").title.contains("uptime 4.0 h"));
        let text = render_text(&s);
        assert!(text.contains("Host:       GAMING-PC (target install; tool ran on TESTPC)"));
        assert!(
            s.top_suspects.iter().any(|t| t.title.contains("storage")),
            "{:?}",
            s.top_suspects
        );
    }

    // ---- SMART (system/smart.json) ------------------------------------------------------------

    fn nvme_disk(n: u32, extra: Value) -> Value {
        let mut h = serde_json::json!({
            "critical_warning": 0, "critical_warning_bits": [], "temperature_c": 38,
            "available_spare": 100, "available_spare_threshold": 10, "percentage_used": 3,
            "data_units_read": 1000, "data_units_written": 2000, "power_cycles": 500,
            "power_on_hours": 4321, "unsafe_shutdowns": 17, "media_errors": 0,
            "error_log_entries": 5, "warning_temp_time_min": 0, "critical_temp_time_min": 0
        });
        if let (Some(o), Some(e)) = (h.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                o.insert(k.clone(), v.clone());
            }
        }
        serde_json::json!({"disk": format!("PhysicalDrive{n}"), "model": "Samsung SSD 980 1TB",
            "serial": "S1", "firmware": "1B4Q", "bus": "NVMe", "size_bytes": 1_000_204_886_016u64,
            "method": "nvme-log", "nvme": h})
    }

    fn ata_disk(n: u32, attrs: &[(u64, u64, u64, u64)]) -> Value {
        let a: Vec<Value> = attrs
            .iter()
            .map(|&(id, value, threshold, raw)| {
                serde_json::json!({"id": id, "name": "x", "value": value, "worst": value,
                    "threshold": threshold, "raw": raw})
            })
            .collect();
        serde_json::json!({"disk": format!("PhysicalDrive{n}"), "model": "WDC WD10EZEX",
            "serial": "W1", "firmware": "01", "bus": "SATA", "method": "ata-smart", "ata": a})
    }

    fn healthy_ata() -> Vec<(u64, u64, u64, u64)> {
        vec![
            (5, 200, 140, 0),
            (9, 99, 0, 12_000),
            (194, 110, 0, 0x0000_2D00_0024),
            (197, 200, 0, 0),
            (198, 100, 0, 0),
            (199, 200, 0, 0),
        ]
    }

    fn smart_summary(disks: Vec<Value>, elevated: bool) -> Summary {
        let mut e = env(false);
        e.elevated = elevated;
        let files = vec![(model::SMART_JSON, Value::Array(disks).to_string())];
        analyze(&load_env(&files, e))
    }

    #[test]
    fn smart_ok_with_unreadable_usb() {
        let usb = serde_json::json!({"disk": "PhysicalDrive2", "model": "USB stick", "serial": "",
            "firmware": "", "bus": "USB", "method": null,
            "error": "USB-attached disk: SMART through USB bridges (SAT pass-through) is not read in this version"});
        let s = smart_summary(
            vec![nvme_disk(0, Value::Null), ata_disk(1, &healthy_ata()), usb],
            true,
        );
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Ok, "{c:?}");
        assert!(
            c.title.contains("2 disk(s) healthy, 1 not readable"),
            "{c:?}"
        );
        assert!(c.evidence[0].contains("4321 h powered on"), "{c:?}");
        assert!(c.evidence[0].contains("17 unsafe shutdowns"), "{c:?}");
        assert!(c.evidence[0].contains("5 error log entries"), "{c:?}");
        assert!(c.evidence[1].contains("temp 36C"), "{c:?}");
        assert!(
            c.evidence[2].contains("SMART not readable: USB-attached"),
            "{c:?}"
        );
        assert!(!c.needs_admin);
        assert!(s.top_suspects.iter().all(|t| !t.title.contains("storage")));
    }

    #[test]
    fn smart_warn_signs() {
        let mut attrs = healthy_ata();
        attrs[0].3 = 3; // 3 reallocated sectors
        attrs[5].3 = 12; // CRC errors: cable
        attrs[2].3 = 58; // 58 C
        let s = smart_summary(
            vec![
                nvme_disk(
                    0,
                    serde_json::json!({"percentage_used": 92, "temperature_c": 74,
                    "warning_temp_time_min": 30}),
                ),
                ata_disk(1, &attrs),
            ],
            true,
        );
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Warn, "{c:?}");
        let all = c.evidence.join("\n");
        for want in [
            "92% of rated life used",
            "hot (74C)",
            "30 min warning",
            "3 reallocated sector(s) (5)",
            "12 UltraDMA CRC errors (199): cable/port, not the disk",
            "hot (58C)",
        ] {
            assert!(all.contains(want), "missing {want:?} in {all}");
        }
        let st = s
            .top_suspects
            .iter()
            .find(|t| t.title.contains("storage"))
            .expect("storage suspect");
        assert!(st.evidence.contains("SMART warning signs"), "{st:?}");
        assert!(st.evidence.contains("SATA CRC errors"), "{st:?}");

        // Small temperature lifetime counters alone: info only, no WARN and no storage suspect
        // (seen on a healthy desktop: a few minutes over the warning temperature).
        let s = smart_summary(
            vec![nvme_disk(
                0,
                serde_json::json!({"warning_temp_time_min": 4, "critical_temp_time_min": 3}),
            )],
            true,
        );
        assert_eq!(find(&s, "storage.smart").status, CheckStatus::Ok);
        assert!(
            s.top_suspects.iter().all(|t| !t.title.contains("storage")),
            "{:?}",
            s.top_suspects
        );
    }

    #[test]
    fn smart_bad_nvme_and_ata() {
        let mut attrs = healthy_ata();
        attrs[3].3 = 8; // 8 pending sectors
        attrs.push((1, 40, 51, 0)); // normalized value below threshold
        let s = smart_summary(
            vec![
                nvme_disk(
                    0,
                    serde_json::json!({"critical_warning": 5,
                        "critical_warning_bits": ["available_spare_low", "reliability_degraded"],
                        "available_spare": 4, "media_errors": 2}),
                ),
                ata_disk(1, &attrs),
            ],
            true,
        );
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Bad, "{c:?}");
        assert!(c.title.contains("PhysicalDrive0") && c.title.contains("PhysicalDrive1"));
        let all = c.evidence.join("\n");
        for want in [
            "CRITICAL WARNING 0X05 (AVAILABLE_SPARE_LOW, RELIABILITY_DEGRADED)",
            "SPARE 4% BELOW THRESHOLD 10%",
            "MEDIA ERRORS 2",
            "8 PENDING SECTOR(S) (197)",
            "ATTRIBUTE 1 X AT/BELOW ITS FAILURE THRESHOLD (40 <= 51)",
        ] {
            assert!(all.contains(want), "missing {want:?} in {all}");
        }
        let top = &s.top_suspects[0];
        assert!(top.title.contains("storage"), "{:?}", s.top_suspects);
        assert!(top.evidence.contains("SMART failing"), "{top:?}");
        assert_eq!(top.strength, "strong");

        // Worn out NVMe alone is BAD; 5 >= 50 reallocated is BAD.
        let mut attrs = healthy_ata();
        attrs[0].3 = 50;
        let s = smart_summary(
            vec![
                nvme_disk(0, serde_json::json!({"percentage_used": 100})),
                ata_disk(1, &attrs),
            ],
            true,
        );
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Bad, "{c:?}");
        assert!(c.evidence[0].contains("WORN OUT"), "{c:?}");
        assert!(c.evidence[1].contains("50 REALLOCATED SECTORS"), "{c:?}");
    }

    #[test]
    fn smart_prefers_smart_over_cim_in_suspects() {
        // CIM says uncorrected errors, SMART (readable) says healthy: no CIM evidence scored.
        let mut e = env(false);
        e.elevated = true;
        let files = vec![
            (
                model::SMART_JSON,
                Value::Array(vec![nvme_disk(0, Value::Null)]).to_string(),
            ),
            (
                "system/cim/MSFT_StorageReliabilityCounter.json",
                r#"[{"ReadErrorsUncorrected": 3, "WriteErrorsUncorrected": 0, "Temperature": 40}]"#
                    .to_string(),
            ),
        ];
        let s = analyze(&load_env(&files, e));
        // The CIM check itself is kept.
        assert_eq!(find(&s, "storage.reliability").status, CheckStatus::Bad);
        assert!(
            s.top_suspects
                .iter()
                .all(|t| !t.evidence.contains("uncorrected read/write")),
            "{:?}",
            s.top_suspects
        );
    }

    #[test]
    fn smart_unreadable() {
        let denied = |n: u32| {
            serde_json::json!({"disk": format!("PhysicalDrive{n}"), "model": "Disk", "serial": "",
                "firmware": "", "bus": "NVMe", "method": null,
                "error": "access denied: reading SMART needs administrator rights (Access is denied. (0x80070005))"})
        };
        let s = smart_summary(vec![denied(0), denied(1)], false);
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Unknown, "{c:?}");
        assert!(c.needs_admin);
        assert!(c.title.contains("needs admin"), "{c:?}");
        assert!(c.evidence[0].contains("SMART not readable: access denied"));
        // Elevated but unsupported: unknown, not admin-limited.
        let raid = serde_json::json!({"disk": "PhysicalDrive0", "model": "Intel Raid 0 Volume",
            "serial": "", "firmware": "", "bus": "RAID", "method": null,
            "error": "behind a RAID / Intel RST controller: the driver does not pass SMART through (x)"});
        let c = find(&smart_summary(vec![raid], true), "storage.smart").clone();
        assert_eq!(c.status, CheckStatus::Unknown);
        assert!(!c.needs_admin);
        // Missing / empty / malformed file.
        let s = analyze(&load(&[], false));
        let c = find(&s, "storage.smart");
        assert_eq!(c.status, CheckStatus::Unknown);
        assert!(c.evidence[0].contains("not collected"), "{c:?}");
        assert_eq!(
            find(&smart_summary(vec![], true), "storage.smart").status,
            CheckStatus::Unknown
        );
        let s = analyze(&load(&[(model::SMART_JSON, "{not json".into())], false));
        assert_eq!(find(&s, "storage.smart").status, CheckStatus::Unknown);
    }

    // ---- unit pieces ----------------------------------------------------------------------------

    #[test]
    fn time_formats() {
        let t = |s: &str| parse_time(s).map(fmt_ts);
        assert_eq!(
            t("2026-12-01T08:15:30.123Z").as_deref(),
            Some("2026-12-01 08:15Z")
        );
        assert_eq!(
            t("/Date(1764576930000)/").as_deref(),
            Some("2025-12-01 08:15Z")
        );
        assert_eq!(
            t("\\/Date(1764576930000)\\/").as_deref(),
            Some("2025-12-01 08:15Z")
        );
        assert_eq!(
            t("20231201081530.000000+060").as_deref(),
            Some("2023-12-01 07:15Z")
        );
        assert_eq!(t("20231201").as_deref(), Some("2023-12-01 00:00Z"));
        assert_eq!(
            t("12/10/2026 7:15:02 PM (GMT)").as_deref(),
            Some("2026-12-10 19:15Z")
        );
        assert_eq!(
            t("12/10/2026 12:05:00 AM").as_deref(),
            Some("2026-12-10 00:05Z")
        );
        assert_eq!(
            t("2026/12/01 08:15:30.123").as_deref(),
            Some("2026-12-01 08:15Z")
        );
        assert_eq!(t("03/15/2019").as_deref(), Some("2019-03-15 00:00Z"));
        assert_eq!(t("").as_deref(), None);
        assert_eq!(t("garbage").as_deref(), None);
        assert_eq!(
            val_time(&serde_json::json!({"value": "/Date(0)/", "DateTime": "x"}))
                .map(fmt_ts)
                .as_deref(),
            Some("1970-01-01 00:00Z")
        );
        assert_eq!(civil_from_days(days_from_civil(2024, 2, 29)), (2024, 2, 29));
    }

    #[test]
    fn stop_code_table() {
        assert!(STOP_CODES.len() >= 40);
        for c in [
            0x0A, 0x1A, 0x1E, 0x3B, 0x50, 0x7E, 0x7F, 0x9F, 0xA0, 0xC2, 0xC5, 0xD1, 0xEF, 0xF4,
            0x101, 0x116, 0x117, 0x119, 0x124, 0x133, 0x139, 0x13A, 0x154, 0x15F, 0x1C7, 0x7B,
            0xED, 0x24, 0x77, 0x7A, 0x93, 0x109, 0x10D, 0x113, 0x141, 0x144, 0x14F, 0x1CA, 0x19,
            0x9C,
        ] {
            assert!(stop_code(c).is_some(), "missing {c:#x}");
        }
        assert_eq!(
            stop_code(0x1000007E).map(|s| s.name),
            Some("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED")
        );
        let mut seen = BTreeSet::new();
        assert!(
            STOP_CODES
                .iter()
                .all(|s| seen.insert(s.code) && s.hint.is_ascii()),
            "duplicate or non-ASCII"
        );
        assert_eq!(
            parse_bugcheck_text("0x0000009f (0x3, 0x4)"),
            Some((0x9F, vec!["0x3".into(), "0x4".into()]))
        );
        assert_eq!(parse_bugcheck_text("9f"), Some((0x9F, vec![])));
        assert_eq!(parse_bugcheck_text("0x0"), None);
    }

    #[test]
    fn bugcheck_from_message_only() {
        let line = ev(
            &day(3, 3),
            "System",
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            "Error",
            &[],
            "The computer has rebooted from a bugcheck.  The bugcheck was: 0x00000133 (0x0000000000000001, 0x0000000000001e00, 0xfffff8057a2fb320, 0x0000000000000000). A dump was saved in: C:\\Windows\\MEMORY.DMP. Report Id: x.",
        );
        let (evs, _) = parse_events(&line);
        let b = bsod_from_bugcheck(&evs[0]).unwrap();
        assert_eq!(b.code, 0x133);
        assert_eq!(b.params.len(), 4);
        assert_eq!(b.dump.as_deref(), Some("C:\\Windows\\MEMORY.DMP"));
        let app = ev(
            &day(3, 3),
            "Application",
            "Application Error",
            1000,
            "Error",
            &[],
            "Faulting application name: foo.exe, version: 1.0.0.0, time stamp: 0x1\nFaulting module name: bar.dll, version: 2.0, time stamp: 0x2\nException code: 0xc0000005",
        );
        let (evs, _) = parse_events(&app);
        let c = app_crash_from(&evs[0]);
        assert_eq!(
            (c.app.as_str(), c.module.as_str(), c.exception.as_str()),
            ("foo.exe", "bar.dll", "0xc0000005")
        );
    }

    #[test]
    fn srt_text_fallback_and_root_causes() {
        let t = "Startup Repair diagnosis and repair log\r\n---------------------------\r\nLast successful boot time: 12/1/2026 8:00:00 AM (GMT)\r\nNumber of repair attempts: 6\r\n\r\nSession details\r\n---------------------------\r\nSystem Disk = \\Device\\Harddisk0\r\nWindows directory = C:\\Windows\r\nAutoChk Run = 0\r\nNumber of root causes = 1\r\n\r\nTest Performed: \r\n---------------------------\r\nName: Check for updates\r\nResult: Completed successfully. Error code =  0x0\r\nTime taken = 0 ms\r\n\r\nTest Performed: \r\n---------------------------\r\nName: Disk metadata test\r\nResult: Completed successfully. Error code =  0x0\r\nTime taken = 15 ms\r\n\r\nRoot cause found: \r\n---------------------------\r\nA patch is preventing the system from starting.\r\n\r\nRepair action: Uninstall latest updates\r\nResult: Failed. Error code =  0x490\r\nTime taken = 120000 ms\r\n\r\n---------------------------\r\n---------------------------\r\n";
        let log = parse_srt_text(t);
        assert_eq!(log.repair_attempts, Some(6));
        assert_eq!(log.sessions.len(), 1);
        let s = &log.sessions[0];
        assert_eq!(s.tests.len(), 2);
        assert_eq!(
            s.root_causes,
            vec!["A patch is preventing the system from starting.".to_string()]
        );
        assert_eq!(s.repair_actions[0].error_code.as_deref(), Some("0x490"));
        assert!(s.repair_actions[0].failed());
        assert!(!s.tests[0].failed());
        // Loader falls back to the raw text when srt_sessions.json is missing.
        let i = load(&[(SRT_TRAIL_TXT, t.to_string())], true);
        assert!(i.srt_source.contains("parsed here"));
        let r = check_srt(&i, &Facts::default());
        assert_eq!(r.status, CheckStatus::Bad);
        assert!(r.evidence.iter().any(|e| e.contains("Uninstall Updates")));

        assert_eq!(
            classify_root_cause(
                "Boot critical file c:\\windows\\system32\\drivers\\vsock.sys is corrupt."
            ),
            RootCause::CorruptFile("vsock.sys".into())
        );
        assert_eq!(
            classify_root_cause("Unknown Bugcheck: Bugcheck 7e. Parameters = 0xffffffffc0000005"),
            RootCause::Bugcheck(0x7E)
        );
        assert_eq!(
            classify_root_cause("Boot configuration data store is corrupted."),
            RootCause::Bcd
        );
        assert_eq!(
            classify_root_cause("Registry is corrupted."),
            RootCause::Registry
        );
        assert_eq!(
            classify_root_cause("Disk metadata is corrupted."),
            RootCause::Disk
        );
        assert_eq!(
            classify_root_cause(
                "Unspecified changes to system configuration might have caused the problem."
            ),
            RootCause::Unspecified
        );
        assert_eq!(
            classify_root_cause("No root cause found"),
            RootCause::NoneFound
        );
    }

    #[test]
    fn misc_parsers() {
        assert_eq!(
            reagent_xml_enabled(
                "<WindowsRE><WinreBCD id=\"{x}\"/><InstallState state=\"0\"/></WindowsRE>"
            ),
            Some(false)
        );
        assert_eq!(
            reagent_xml_enabled("<WindowsRE><WinreBCD id=\"{1234}\"/></WindowsRE>"),
            Some(true)
        );
        assert_eq!(bad_sector_kb("     1,024 kb in bad sectors."), Some(1024));
        assert_eq!(bad_sector_kb("0 kb in bad sectors"), Some(0));
        let log = ">>>  [Device Install (Hardware initiated) - PCI\\VEN_10DE&DEV_2484]\n>>>  Section start 2026/12/09 22:15:30.123\n<<<  Section end 2026/12/09 22:16:00.000\n>>>  [Boot Session: 2026/12/01 08:00:00.500]\n";
        let c = parse_setupapi(log);
        assert_eq!(c.len(), 1);
        assert!(c[0].local && c[0].what.contains("VEN_10DE"));
        let bcd = "Windows Boot Loader\n-------------------\nidentifier              {current}\ndevice                  unknown\nosdevice                partition=C:\nrecoveryenabled         No\n\n";
        let l = bcd_sections(bcd);
        assert_eq!(l.len(), 1);
        assert!(l[0].is_loader());
        assert_eq!(l[0].ident(), "{current}");
        let mut out = String::new();
        wrap(&mut out, &"word ".repeat(60), "  - ", "    ");
        assert!(out.lines().all(|l| l.len() <= WIDTH));
        assert_eq!(
            ascii("Intel\u{00AE} Core\u{2122} 90\u{00B0}C \u{00E9}"),
            "Intel(R) Core(TM) 90degC ?"
        );
    }

    // ---- end to end ----------------------------------------------------------------------------

    #[test]
    fn end_to_end_writes_summary() {
        let mut files: BTreeMap<&str, String> = BTreeMap::new();
        for (rel, content) in whea_files().into_iter().chain(boot_files()) {
            // Both scenarios have events: merge them; other files: boot scenario wins.
            match files.get_mut(rel) {
                Some(existing) if rel == model::KEY_EVENTS_JSONL => {
                    existing.push('\n');
                    existing.push_str(&content);
                }
                _ => {
                    files.insert(rel, content);
                }
            }
        }
        let mut e = env(false);
        e.host = "E2EHOST".into();
        e.collectors[0].status = "timeout".into();
        e.collectors[0].error = Some("timed out after 300s".into());
        let read = |rel: &str| files.get(rel).map(|c| c.clone().into_bytes());
        let out = summarize(e, &read, None);
        assert!(out.panic.is_none());
        let text = out.text;
        assert_ascii_and_sections(&text);
        assert!(text.contains("Host:       E2EHOST"));
        assert!(text.contains("[timeout] Event logs: timed out after 300s"));
        assert!(text.contains("[BAD]  Startup Repair failed"));
        assert!(text.contains("WHEA_UNCORRECTABLE_ERROR"));
        let json: Value = serde_json::from_slice(&out.json.unwrap()).unwrap();
        assert_eq!(json["sections"].as_array().map(Vec::len), Some(8));
        assert!(
            json["top_suspects"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
    }

    // ---- review regressions ---------------------------------------------------------------------

    fn coll(name: &str, status: &str, warnings: &[&str], error: Option<&str>) -> CollectorInfo {
        CollectorInfo {
            name: name.into(),
            status: status.into(),
            error: error.map(str::to_string),
            warnings: warnings.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn load_env(files: &[(&str, String)], e: Env) -> Inputs {
        let map: HashMap<String, Vec<u8>> = files
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone().into_bytes()))
            .collect();
        Inputs::load(e, &|rel: &str| map.get(rel).cloned())
    }

    fn bugcheck_line(d: u32, code_and_params: &str) -> String {
        ev(
            &day(d, 8),
            "System",
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            "Error",
            &[("param1", code_and_params)],
            "",
        )
    }

    // (1) collector_state counted warn as success and "boot" matched the bcdedit collector.
    #[test]
    fn srt_needs_exact_collector_and_clean_warn() {
        let mut e = env(false);
        e.elevated = false;
        e.collectors = vec![
            coll("Boot config (bcdedit, reagentc)", "ok", &[], None),
            coll(
                COLL_BOOT_FILES,
                "warn",
                &[
                    "Startup Repair logs: cannot access C:\\Windows\\System32\\LogFiles\\Srt: Access is denied. (os error 5) (not running as admin)",
                ],
                None,
            ),
        ];
        let r = check_srt(&load_env(&[], e.clone()), &Facts::default());
        assert_eq!(r.status, CheckStatus::Unknown, "{r:?}");
        assert!(r.needs_admin && r.title.contains("needs admin"), "{r:?}");

        e.collectors[1] = coll(
            COLL_BOOT_FILES,
            "timeout",
            &[],
            Some("timed out after 300s"),
        );
        let r = check_srt(&load_env(&[], e.clone()), &Facts::default());
        assert_eq!(r.status, CheckStatus::Unknown, "timed-out collector: {r:?}");

        e.collectors[1] = coll(COLL_BOOT_FILES, "fail", &[], Some("boom"));
        assert_eq!(
            check_srt(&load_env(&[], e.clone()), &Facts::default()).status,
            CheckStatus::Unknown
        );

        // Boot files collector absent: the bcdedit collector must not stand in for it.
        e.collectors.remove(1);
        assert_eq!(
            check_srt(&load_env(&[], e.clone()), &Facts::default()).status,
            CheckStatus::Unknown
        );

        // A warning about something else (Panther) does not taint the Srt verdict.
        e.collectors.push(coll(
            COLL_BOOT_FILES,
            "warn",
            &["Panther: cannot access C:\\Windows\\Panther: Access is denied."],
            None,
        ));
        assert_eq!(
            check_srt(&load_env(&[], e), &Facts::default()).status,
            CheckStatus::Ok
        );
    }

    // (2) An unreadable Minidump folder must not produce "BAD: no dumps exist".
    #[test]
    fn dumps_present_unknown_when_unreadable() {
        let events = bugcheck_line(5, "0x0000009f (0x3, 0x1, 0x2, 0x4)");
        let base = vec![
            (model::KEY_EVENTS_JSONL, events),
            (model::DUMP_INVENTORY_JSON, "[]".to_string()),
        ];
        // Elevated, collector clean: BAD is right.
        let mut e = env(false);
        e.collectors.push(coll(COLL_CRASH_DUMPS, "ok", &[], None));
        let s = analyze(&load_env(&base, e.clone()));
        assert_eq!(find(&s, "dump.present").status, CheckStatus::Bad);

        // Access denied to Minidump.
        let mut e2 = e.clone();
        e2.collectors.pop();
        e2.collectors.push(coll(
            COLL_CRASH_DUMPS,
            "warn",
            &["Minidump: access denied to 1 item(s), e.g. C:\\Windows\\Minidump (Access is denied. (os error 5))"],
            None,
        ));
        let s = analyze(&load_env(&base, e2));
        let r = find(&s, "dump.present");
        assert_eq!(r.status, CheckStatus::Unknown, "{r:?}");
        assert!(r.needs_admin);

        // Failed / timed out collector.
        for st in ["fail", "timeout"] {
            let mut e3 = e.clone();
            e3.collectors.pop();
            e3.collectors
                .push(coll(COLL_CRASH_DUMPS, st, &[], Some("x")));
            let s = analyze(&load_env(&base, e3));
            assert_eq!(
                find(&s, "dump.present").status,
                CheckStatus::Unknown,
                "{st}"
            );
        }

        // Not elevated and nothing listed.
        let mut e4 = e.clone();
        e4.elevated = false;
        let s = analyze(&load_env(&base, e4));
        let r = find(&s, "dump.present");
        assert_eq!(r.status, CheckStatus::Unknown, "{r:?}");
        assert!(r.title.contains("needs admin"));
    }

    // (3) DDR5-6400 at stock is not XMP; Speed 5200 / Configured 6200 is.
    #[test]
    fn memory_xmp_detection() {
        let rows = |v: Value| v.as_array().cloned().unwrap_or_default();
        let stock_ddr5 = rows(serde_json::json!([
            {"Speed": 6400, "ConfiguredClockSpeed": 6400, "SMBIOSMemoryType": 34},
            {"Speed": 6400, "ConfiguredClockSpeed": 6400, "SMBIOSMemoryType": 34}
        ]));
        assert!(ram_info(&stock_ddr5).xmp.is_none());
        let lpddr5 = rows(serde_json::json!([
            {"Speed": 7500, "ConfiguredClockSpeed": 7500, "SMBIOSMemoryType": 35}
        ]));
        assert!(ram_info(&lpddr5).xmp.is_none());
        // Real machine: "UD5-6400" modules with EXPO on.
        let expo = rows(serde_json::json!([
            {"Speed": 5200, "ConfiguredClockSpeed": 6200, "SMBIOSMemoryType": 34, "PartNumber": "UD5-6400"}
        ]));
        assert!(ram_info(&expo).xmp.is_some());
        // Speed reported == configured, but above the DDR4 JEDEC maximum.
        let ddr4 = rows(serde_json::json!([
            {"Speed": 3600, "ConfiguredClockSpeed": 3600, "SMBIOSMemoryType": 26}
        ]));
        assert!(ram_info(&ddr4).xmp.is_some());
        // Rating above JEDEC but configured at JEDEC speed: not an overclock.
        let xmp_off = rows(serde_json::json!([
            {"Speed": 3600, "ConfiguredClockSpeed": 2133, "SMBIOSMemoryType": 26}
        ]));
        assert!(ram_info(&xmp_off).xmp.is_none());
        // No configured speed: no claim.
        let unknown = rows(serde_json::json!([{"Speed": 9999, "SMBIOSMemoryType": 34}]));
        assert!(ram_info(&unknown).xmp.is_none());

        // Suspect weight: stock DDR5 adds no "XMP/EXPO active" evidence.
        let files = vec![
            (model::KEY_EVENTS_JSONL, bugcheck_line(5, "0x0000001a (0x41790, 0x1, 0x2, 0x3)")),
            (
                "system/cim/Win32_PhysicalMemory.json",
                serde_json::json!([{"Speed": 6400, "ConfiguredClockSpeed": 6400, "SMBIOSMemoryType": 34, "Capacity": 17179869184u64}]).to_string(),
            ),
        ];
        let s = analyze(&load(&files, false));
        assert_eq!(find(&s, "memory.modules").status, CheckStatus::Ok);
        assert!(
            s.top_suspects.iter().all(|t| !t.evidence.contains("XMP")),
            "{:?}",
            s.top_suspects
        );
    }

    /// SMBIOS: voltage/speed evidence lines, voltage-only EXPO detection, offline fallback.
    #[test]
    fn memory_smbios_evidence() {
        let raw = crate::formats::smbios::tests::sample_raw();
        let info = crate::formats::smbios::parse_raw_smbios(&raw).unwrap();
        let smbios = serde_json::to_string(&info).unwrap();

        // Offline: no CIM, the SMBIOS table alone gives the modules and the EXPO evidence.
        let s = analyze(&load(&[(model::SMBIOS_MEMORY_JSON, smbios.clone())], true));
        let r = find(&s, "memory.modules");
        assert_eq!(r.status, CheckStatus::Warn, "{r:?}");
        assert!(r.title.starts_with("2 module(s), 48 GB"), "{}", r.title);
        assert!(
            r.evidence
                .iter()
                .any(|l| l
                    == "DIMM_A1 (P0 CHANNEL A): configured 6200 MT/s @ 1.35 V (rated 5200; DDR5 JEDEC 1.1 V)"),
            "{:?}",
            r.evidence
        );
        assert!(r.evidence.iter().any(|l| l.contains("modules from SMBIOS")));

        // CIM at stock speed but SMBIOS shows 1.35 V: voltage-only evidence counts.
        let cim = serde_json::json!([{"DeviceLocator": "DIMM_A1", "Speed": 5200,
            "ConfiguredClockSpeed": 5200, "SMBIOSMemoryType": 34, "Capacity": 17179869184u64}])
        .to_string();
        let mut stock = info.clone();
        stock.memory_devices.truncate(1);
        stock.memory_devices[0].configured_speed_mts = Some(5200);
        let s = analyze(&load(
            &[
                ("system/cim/Win32_PhysicalMemory.json", cim.clone()),
                (
                    model::SMBIOS_MEMORY_JSON,
                    serde_json::to_string(&stock).unwrap(),
                ),
            ],
            false,
        ));
        let r = find(&s, "memory.modules");
        assert_eq!(r.status, CheckStatus::Warn, "{r:?}");
        assert!(
            r.evidence
                .iter()
                .any(|l| l.contains("DDR5 configured at 1.35 V (JEDEC 1.1 V)"))
        );

        // Stock voltage and speed: no evidence, OK.
        stock.memory_devices[0].configured_voltage_mv = Some(1100);
        let s = analyze(&load(
            &[
                ("system/cim/Win32_PhysicalMemory.json", cim),
                (
                    model::SMBIOS_MEMORY_JSON,
                    serde_json::to_string(&stock).unwrap(),
                ),
            ],
            false,
        ));
        assert_eq!(find(&s, "memory.modules").status, CheckStatus::Ok);
    }

    #[test]
    fn hwinfo_check() {
        let none = serde_json::json!({"searched": ["C:\\Users\\bob\\Desktop"], "files": [], "skipped": []});
        let s = analyze(&load(
            &[(model::HWINFO_SUMMARY_JSON, none.to_string())],
            false,
        ));
        let r = find(&s, "hw.hwinfo");
        assert_eq!(r.status, CheckStatus::Ok);
        assert!(r.title.contains("No HWiNFO log found"), "{}", r.title);

        let file = |temp: f64, whea: Option<f64>| {
            serde_json::json!({"files": [{
                "source": "C:\\Users\\bob\\Desktop\\HWiNFO64.CSV", "rows": 1200,
                "first_row": "13.12.2026 20:00:01.123", "last_row": "13.12.2026 20:40:01.123",
                "cpu_temp_max_c": temp, "cpu_temp_column": "CPU (Tctl/Tdie) [°C]",
                "whea_errors": whea, "whea_column": "Total Errors [#]",
                "voltages": [{"column": "Vcore [V]", "min": 0.65, "max": 1.42, "last": 1.1}]
            }]})
            .to_string()
        };
        let s = analyze(&load(
            &[(model::HWINFO_SUMMARY_JSON, file(80.0, Some(0.0)))],
            false,
        ));
        let r = find(&s, "hw.hwinfo");
        assert_eq!(r.status, CheckStatus::Ok, "{r:?}");
        assert!(r.evidence.iter().any(|l| l.contains("20:40:01")));
        assert!(
            r.evidence
                .iter()
                .any(|l| l.contains("Vcore [V]: 0.650-1.420 V"))
        );

        let s = analyze(&load(
            &[(model::HWINFO_SUMMARY_JSON, file(96.5, None))],
            false,
        ));
        let r = find(&s, "hw.hwinfo");
        assert_eq!(r.status, CheckStatus::Warn, "{r:?}");
        assert!(
            r.title.contains("97 C") || r.title.contains("96 C"),
            "{}",
            r.title
        );

        let s = analyze(&load(
            &[(model::HWINFO_SUMMARY_JSON, file(70.0, Some(3.0)))],
            false,
        ));
        let r = find(&s, "hw.hwinfo");
        assert_eq!(r.status, CheckStatus::Bad, "{r:?}");
        assert!(r.title.contains("3 WHEA"), "{}", r.title);

        // Missing summary: the collector did not run.
        let s = analyze(&load(&[], false));
        assert_eq!(find(&s, "hw.hwinfo").status, CheckStatus::Unknown);
    }

    #[test]
    fn sensors_line_in_thermal_check() {
        let sum = serde_json::json!({"samples": 30, "duration_ms": 60000,
        "min_effective_mhz": 2900.0, "max_effective_mhz": 5100.0, "rated_mhz": 4200,
        "max_cpu_util_pct": 97.0, "max_thermal_c": 45.0,
        "thermal_zones": [
            {"name": "\\_TZ.TZ00", "min_c": 40.0, "max_c": 45.0, "samples": 30, "plausible": true},
            {"name": "\\_TZ.TZ01", "min_c": 27.85, "max_c": 27.85, "samples": 30, "plausible": false,
             "note": "implausible: constant 27.8 C (firmware placeholder, not a sensor)"}
        ]});
        let files = vec![
            (model::KEY_EVENTS_JSONL, String::new()),
            (model::SENSORS_SUMMARY_JSON, sum.to_string()),
        ];
        let s = analyze(&load(&files, false));
        let r = find(&s, "hw.thermal");
        assert_eq!(r.status, CheckStatus::Ok, "{r:?}");
        let line = r
            .evidence
            .iter()
            .find(|l| l.starts_with("During collection (30 samples over 60s)"))
            .unwrap_or_else(|| panic!("{:?}", r.evidence));
        assert!(line.contains("2900-5100 MHz (rated 4200 MHz)"), "{line}");
        assert!(
            line.contains("27 C [implausible") || line.contains("28 C [implausible"),
            "{line}"
        );
    }

    // (4) PoW32kWatchdog is not a GPU TDR; old WATCHDOG reports are outside the window.
    #[test]
    fn tdr_live_kernel_reports_exact_and_windowed() {
        let inv = |entries: &[(&str, &str)]| {
            Value::Array(
                entries
                    .iter()
                    .map(
                        |(src, m)| serde_json::json!({"source": src, "bytes": 1000, "modified": m}),
                    )
                    .collect(),
            )
            .to_string()
        };
        let files = vec![
            (model::KEY_EVENTS_JSONL, String::new()),
            (
                model::DUMP_INVENTORY_JSON,
                inv(&[
                    (
                        "C:\\Windows\\LiveKernelReports\\PoW32kWatchdog\\PoW32kWatchdog-20261201-1000.dmp",
                        "2026-12-01T10:00:00Z",
                    ),
                    (
                        "C:\\Windows\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20250101-1000.dmp",
                        "2025-01-01T10:00:00Z",
                    ),
                ]),
            ),
        ];
        let s = analyze(&load(&files, false));
        assert_eq!(
            find(&s, "hw.gpu_tdr").status,
            CheckStatus::Ok,
            "{:?}",
            find(&s, "hw.gpu_tdr")
        );

        let files = vec![
            (model::KEY_EVENTS_JSONL, String::new()),
            (
                model::DUMP_INVENTORY_JSON,
                inv(&[
                    (
                        "C:\\Windows\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20261205-1000.dmp",
                        "2026-12-05T10:00:00Z",
                    ),
                    (
                        "C:\\Windows\\LiveKernelReports\\VIDEO_TDR_TIMEOUT_DETECTED-20261206.dmp",
                        "2026-12-06T10:00:00Z",
                    ),
                ]),
            ),
        ];
        let s = analyze(&load(&files, false));
        let r = find(&s, "hw.gpu_tdr");
        assert_eq!(r.status, CheckStatus::Warn);
        assert!(
            r.title.contains("2 GPU live kernel report(s)"),
            "{}",
            r.title
        );
    }

    // (5) bad_sector_kb panicked on non-ASCII before the number.
    #[test]
    fn bad_sector_kb_non_ascii() {
        assert_eq!(bad_sector_kb("caf\u{e9}0 kb in bad sectors"), Some(0));
        assert_eq!(bad_sector_kb("\u{e9}\u{e9} 12 kb in bad sectors"), Some(12));
        assert_eq!(bad_sector_kb("\u{65e5}\u{672c}kb in bad sectors"), None);
        assert_eq!(bad_sector_kb("kb in bad sectors"), None);
        assert_eq!(
            bad_sector_kb("99999999999999999999999999 kb in bad sectors"),
            Some(u64::MAX)
        );
        let f = Facts {
            chkdsk: vec![Tev {
                time: None,
                provider: "Wininit".into(),
                id: 1001,
                what: "Lecteur \u{e9}  4 KB in bad sectors \u{1F642}".into(),
            }],
            ..Default::default()
        };
        let i = load(&[(model::KEY_EVENTS_JSONL, String::new())], false);
        assert_eq!(check_boot_chkdsk(&i, &f).status, CheckStatus::Bad);
    }

    /// Deterministic garbage: fragments that steer the parsers into their slicing paths,
    /// mixed with multi-byte characters, control characters and random code points.
    struct Garbage(u64);

    impl Garbage {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn text(&mut self) -> String {
            const FRAGS: &[&str] = &[
                "\u{e9}",
                "\u{fc}\u{df}",
                "\u{65e5}\u{672c}",
                "\u{1F642}",
                "\u{FEFF}",
                "\0",
                "\r\n",
                "\n",
                "\t",
                " ",
                "  ",
                ":",
                "=",
                ",",
                ".",
                "(",
                ")",
                "'",
                "\"",
                "\\",
                "/",
                "0x",
                "0X",
                "-",
                "kb in bad sectors",
                "KB in bad sectors",
                "Error Code",
                "error code = 0x2",
                "Result:",
                "Name:",
                "Repair action:",
                "Root cause found:",
                "---------",
                "Session details",
                "Windows Boot Loader",
                "Windows Boot Manager",
                "identifier",
                "{bootmgr}",
                "{current}",
                "device",
                "unknown",
                "displayorder",
                "default",
                "osdevice",
                "LiveKernelReports\\",
                "WATCHDOG\\",
                "VIDEO_TDR",
                "\\Windows\\",
                "\\Device\\",
                "on volume",
                "dump was saved in",
                ".dmp",
                "bugcheck was:",
                "Bugcheck",
                "BlueScreen",
                "P3:",
                "P4:",
                "The ",
                " service",
                ">>>  [Device Install - x]",
                ">>>  Section start 2026/12/01 10:00:00.000",
                "<<<  Section end",
                "flq: Copying 'C:\\x\\nv.sys'",
                "<InstallState state=\"",
                "<WinreBCD id=\"",
                ">",
                "verified drivers:",
                "/Date(",
                ")/",
                "20261201081530.000000+060",
                "12/7/2026 11:02:03 PM",
                "2026-12-01T08:00:00Z",
                "99999999999999999999999",
                "ffffffffffffffff",
                "1,024",
                "Bus:Device:Function",
                "Error Source",
                "Processor APIC ID",
                "Faulting module name",
                "following update:",
                ".sys",
                ".inf",
            ];
            let n = (self.next() % 24) as usize;
            let mut s = String::new();
            for _ in 0..n {
                let r = self.next();
                if r.is_multiple_of(5) {
                    // A random scalar value (any plane).
                    let c = char::from_u32((r >> 8) as u32 % 0x11_0000).unwrap_or('\u{fffd}');
                    s.push(c);
                } else {
                    s.push_str(FRAGS[(r >> 3) as usize % FRAGS.len()]);
                }
            }
            s
        }
    }

    // (5) Every text parser over non-ASCII/garbage input must not panic.
    #[test]
    fn parsers_never_panic_on_garbage() {
        let mut g = Garbage(0x9E37_79B9_7F4A_7C15);
        for _ in 0..4000 {
            let t = g.text();
            let low = t.to_ascii_lowercase();
            let _ = parse_events(&t);
            let _ = parse_srt_text(&t);
            let _ = parse_setupapi(&t);
            let _ = parse_bugcheck_text(&t);
            let _ = classify_root_cause(&t);
            let _ = reagent_xml_enabled(&t);
            let secs = bcd_sections(&t);
            let mut r = CheckResult::new("x", CheckStatus::Ok, "");
            check_bcd_loaders(&secs, &mut r, &mut Vec::new());
            let _ = bad_sector_kb(&t);
            let _ = bad_sector_kb(&low);
            for label in [
                "P3:",
                "Error Source",
                "on volume",
                "\u{e9}",
                "dump was saved in",
            ] {
                let _ = after(&t, label);
            }
            for key in ["Result", "Name", "Repair action"] {
                let _ = kv(&t, key);
            }
            let _ = lkr_folder(&t);
            let _ = is_gpu_lkr(&t);
            let _ = short_windows_path(&t);
            let _ = basename(&t);
            let _ = file_token(&t);
            let _ = parse_time(&t);
            let _ = hex_or_dec(&t);
            let _ = hex_or_dec_lenient(&t);
            let _ = hex_param(&t);
            let _ = win32_error_meaning(&t);
            for n in 0..6 {
                let _ = truncate(&t, n);
            }
            let mut out = String::new();
            wrap(&mut out, &t, "", "  ");
            assert!(out.is_ascii());
            // Event-based extractors with garbage in the message and every data value.
            let e = Ev {
                time: parse_time(&t),
                time_raw: t.clone(),
                channel: t.clone(),
                provider: t.clone(),
                id: (g.next() % 2000) as u32,
                level: t.clone(),
                message: t.clone(),
                data: vec![
                    ("param1".into(), t.clone()),
                    ("param2".into(), g.text()),
                    ("Data2".into(), "BlueScreen".into()),
                    ("Data7".into(), g.text()),
                    ("Data8".into(), String::new()),
                    ("P3".into(), g.text()),
                    ("BugcheckCode".into(), g.text()),
                    ("ErrorSource".into(), g.text()),
                    (g.text(), g.text()),
                ],
            };
            let _ = bsod_from_bugcheck(&e);
            let _ = bsod_from_wer(&e);
            let _ = app_crash_from(&e);
            let _ = whea_from(&e);
            let _ = device_of(&e);
            let _ = kp41_from(&e);
            let _ = short_text(&e);
            let _ = memdiag_result(&e);
            let _ = ntfs98_is_problem(&e);
            let _ = e.positional(3);
        }
    }

    // (5) Whole pipeline with garbage in every staged file: no check may hit a panic.
    #[test]
    fn analyze_never_panics_on_garbage_files() {
        let mut g = Garbage(0xD1B5_4A32_D192_ED03);
        let rels: Vec<String> = [
            model::KEY_EVENTS_JSONL,
            SRT_SESSIONS_JSON,
            SRT_TRAIL_TXT,
            model::BOOTSTAT_JSON,
            model::DUMP_INVENTORY_JSON,
            WER_INVENTORY_JSON,
            model::BCDEDIT_ENUM_ALL_TXT,
            model::REAGENTC_INFO_TXT,
            REAGENT_XML,
            model::SETUPAPI_DEV_LOG,
            model::VERIFIER_TXT,
            model::SERVICES_JSON,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for round in 0..60u32 {
            let mut files: Vec<(&str, String)> = Vec::new();
            for r in &rels {
                files.push((r.as_str(), g.text()));
            }
            // Also garbage *inside* valid JSON shapes.
            let evs: Vec<String> = (0..20)
                .map(|n| {
                    let prov = [
                        "Microsoft-Windows-WER-SystemErrorReporting",
                        "Windows Error Reporting",
                        "Wininit",
                        "Microsoft-Windows-Kernel-Power",
                        "Service Control Manager",
                        "disk",
                        "Microsoft-Windows-MemoryDiagnostics-Results",
                        "Application Error",
                    ][n % 8];
                    let id = [1001, 1001, 1001, 41, 7031, 7, 1202, 1000][n % 8];
                    let (a, b, c) = (g.text(), g.text(), g.text());
                    ev(
                        &day(1 + (n as u32 % 12), 3),
                        "System",
                        prov,
                        id,
                        &g.text(),
                        &[
                            ("param1", &a),
                            ("Data2", "BlueScreen"),
                            ("Data7", &b),
                            ("BugcheckCode", &c),
                        ],
                        &g.text(),
                    )
                })
                .collect();
            files[0].1 = format!("{}\n{}", evs.join("\n"), files[0].1);
            let inv =
                serde_json::json!([{"source": g.text(), "modified": g.text(), "bytes": u64::MAX}]);
            files[4].1 = inv.to_string();
            let svc = serde_json::json!([{"name": g.text(), "kind": "kernel_driver", "binary": g.text(), "company": g.text(), "file_modified": g.text()}]);
            files[11].1 = svc.to_string();
            let mut e = env(round.is_multiple_of(2));
            e.elevated = !round.is_multiple_of(3);
            e.collectors.push(coll(
                COLL_CRASH_DUMPS,
                "warn",
                &[&g.text()],
                Some(&g.text()),
            ));
            let s = analyze(&load_env(&files, e));
            for c in s.sections.iter().flat_map(|x| &x.checks) {
                assert!(!c.title.contains("internal error"), "round {round}: {c:?}");
            }
            assert!(render_text(&s).is_ascii());
        }
    }

    // (6) Status over all chkdsk events, not just the newest 8.
    #[test]
    fn chkdsk_status_uses_all_events() {
        let mut lines = vec![ev(
            &day(1, 1),
            "Application",
            "Microsoft-Windows-Wininit",
            1001,
            "Information",
            &[],
            "Checking file system on C: ... 16 KB in bad sectors.",
        )];
        for n in 0..12 {
            lines.push(ev(
                &day(2 + n, 1),
                "Application",
                "Microsoft-Windows-Wininit",
                1001,
                "Information",
                &[],
                "Windows has scanned the file system and found no problems. 0 KB in bad sectors.",
            ));
        }
        let s = analyze(&load(&[(model::KEY_EVENTS_JSONL, lines.join("\n"))], false));
        let r = find(&s, "boot.chkdsk");
        assert_eq!(r.status, CheckStatus::Bad, "{r:?}");
        assert!(
            r.evidence
                .iter()
                .any(|e| e.contains("16 KB in BAD SECTORS"))
        );
        assert!(r.evidence.len() <= 9, "{:?}", r.evidence);
    }

    // (7) Empty event values must not shift positional data.
    #[test]
    fn empty_event_values_keep_positions() {
        let wer = ev(
            &day(5, 10),
            "Application",
            "Windows Error Reporting",
            1001,
            "4",
            &[
                ("Data0", "0"),
                ("Data1", "5"),
                ("Data2", "BlueScreen"),
                ("Data3", ""),
                ("Data4", ""),
                ("Data5", "10.0.26100.2.0.0.256.48"),
                ("Data6", "1033"),
                ("Data7", "d1"),
                ("Data8", "ffffa00012340000"),
                ("Data9", "2"),
            ],
            "",
        );
        let app = ev(
            &day(5, 11),
            "Application",
            "Application Error",
            1000,
            "2",
            &[
                ("Data0", "game.exe"),
                ("Data1", "1.0"),
                ("Data2", ""),
                ("Data3", "badmod.dll"),
                ("Data4", "2.0"),
                ("Data5", ""),
                ("Data6", "0xc0000005"),
            ],
            "",
        );
        let (evs, bad) = parse_events(&format!("{wer}\n{app}"));
        assert_eq!(bad, 0);
        let b = bsod_from_wer(&evs[0]).expect("BlueScreen");
        assert_eq!(b.code, 0xD1);
        assert_eq!(b.params, vec!["ffffa00012340000".to_string(), "2".into()]);
        let c = app_crash_from(&evs[1]);
        assert_eq!(c.module, "badmod.dll");
        assert_eq!(c.exception, "0xc0000005");
        assert!(
            evs[1]
                .data
                .iter()
                .any(|(k, v)| k == "Data2" && v.is_empty())
        );
    }

    const BCD_OK_PLUS_STALE: &str = "Windows Boot Manager\n--------------------\nidentifier              {bootmgr}\ndevice                  partition=\\Device\\HarddiskVolume1\ndisplayorder            {current}\ndefault                 {current}\ntimeout                 30\n\nWindows Boot Loader\n-------------------\nidentifier              {current}\ndevice                  partition=C:\nosdevice                partition=C:\npath                    \\Windows\\system32\\winload.efi\nrecoveryenabled         Yes\n\nWindows Boot Loader\n-------------------\nidentifier              {0a1b2c3d-0000-0000-0000-000000000001}\ndevice                  unknown\nosdevice                unknown\npath                    \\Windows\\system32\\winload.efi\n\n";

    // (8) A stale loader with device=unknown is WARN; the boot entry is BAD.
    #[test]
    fn bcd_stale_loader_is_warn_boot_loader_is_bad() {
        let xml = "<WindowsRE><InstallState state=\"1\"/></WindowsRE>".to_string();
        let run = |bcd: &str| {
            let i = load(
                &[
                    (model::BCDEDIT_ENUM_ALL_TXT, bcd.to_string()),
                    (REAGENT_XML, xml.clone()),
                ],
                false,
            );
            check_winre_bcd(&i, &Facts::default())
        };
        let r = run(BCD_OK_PLUS_STALE);
        assert_eq!(r.status, CheckStatus::Warn, "{r:?}");
        // The stale entry listed in displayorder (continuation line) is a boot menu entry.
        let in_menu = BCD_OK_PLUS_STALE.replace(
            "displayorder            {current}\n",
            "displayorder            {current}\n                        {0a1b2c3d-0000-0000-0000-000000000001}\n",
        );
        assert_eq!(run(&in_menu).status, CheckStatus::Bad);
        // /v output: GUIDs everywhere, bootmgr default points at the broken loader.
        let v = "Windows Boot Manager\n--------------------\nidentifier              {9dea862c-5cdd-4e70-acc1-f32b344d4795}\ndefault                 {aaaaaaaa-0000-0000-0000-000000000001}\n\nWindows Boot Loader\n-------------------\nidentifier              {aaaaaaaa-0000-0000-0000-000000000001}\ndevice                  unknown\nosdevice                partition=C:\n\n";
        let r = run(v);
        assert_eq!(r.status, CheckStatus::Bad, "{r:?}");
        // Healthy: OK.
        let healthy = BCD_OK_PLUS_STALE
            .split("\n\nWindows Boot Loader\n-------------------\nidentifier              {0a1b")
            .next()
            .unwrap_or("")
            .to_string();
        assert_eq!(run(&healthy).status, CheckStatus::Ok, "{:?}", run(&healthy));
    }

    // (9) Localized bcdedit output is unknown, not "[OK] 0 entries".
    #[test]
    fn bcd_localized_output_is_unknown() {
        let de = "Windows-Start-Manager\n---------------------\nBezeichner              {bootmgr}\nGer\u{e4}t                  partition=\\Device\\HarddiskVolume1\n\nWindows-Startladeprogramm\n-------------------------\nBezeichner              {current}\nGer\u{e4}t                  partition=C:\n\n";
        let i = load(
            &[
                (model::BCDEDIT_ENUM_ALL_TXT, de.to_string()),
                (
                    REAGENT_XML,
                    "<WindowsRE><InstallState state=\"1\"/></WindowsRE>".into(),
                ),
            ],
            false,
        );
        let r = check_winre_bcd(&i, &Facts::default());
        assert_eq!(r.status, CheckStatus::Unknown, "{r:?}");
        assert!(
            r.title
                .contains("unrecognized (non-English?) bcdedit output"),
            "{}",
            r.title
        );
    }

    // (11) WER/BugCheck de-dup: parameters first, time only as a fallback.
    #[test]
    fn wer_bugcheck_dedup_by_params() {
        let mk = |h: i64, code: u32, params: &[&str], source: &'static str| Bsod {
            time: Some(add_secs("2026-12-05T00:00:00Z".parse().unwrap(), h * 3600)),
            code,
            params: params.iter().map(|s| s.to_string()).collect(),
            source,
            dump: None,
        };
        let bug = vec![mk(
            0,
            0x9F,
            &["0x0000000000000003", "0xffffc00f5a1c7060", "0x1", "0x2"],
            "BugCheck 1001",
        )];
        // Same params 4 h later (written at a later boot): duplicate.
        let (m, d) = merge_wer_bluescreens(
            bug.clone(),
            vec![mk(
                4,
                0x9F,
                &["3", "ffffc00f5a1c7060", "1", "2"],
                "WER BlueScreen",
            )],
        );
        assert_eq!((m.len(), d), (1, 1));
        // Different params 10 minutes later: a second crash.
        let (m, d) = merge_wer_bluescreens(
            bug.clone(),
            vec![mk(
                0,
                0x9F,
                &["3", "ffff000000000001", "1", "2"],
                "WER BlueScreen",
            )],
        );
        assert_eq!((m.len(), d), (2, 0));
        // No params: time fallback within 6 h, not beyond.
        let (m, d) = merge_wer_bluescreens(bug.clone(), vec![mk(5, 0x9F, &[], "WER BlueScreen")]);
        assert_eq!((m.len(), d), (1, 1));
        let (m, d) = merge_wer_bluescreens(bug.clone(), vec![mk(7, 0x9F, &[], "WER BlueScreen")]);
        assert_eq!((m.len(), d), (2, 0));
        // One BugCheck absorbs at most one WER report.
        let (m, d) = merge_wer_bluescreens(
            bug,
            vec![
                mk(1, 0x9F, &[], "WER BlueScreen"),
                mk(2, 0x9F, &[], "WER BlueScreen"),
            ],
        );
        assert_eq!((m.len(), d), (2, 1));
    }

    /// A Windows 11 WER BlueScreen event (P1 = stop code, P6 = OS version), as in a real
    /// capture where WER re-sent its queue dozens of times.
    fn wer_bluescreen_line(time: &str, p: [&str; 5], dump: &str) -> String {
        let attached = format!(
            "\\\\?\\C:\\WINDOWS\\Minidump\\{dump}\r\n\\\\?\\C:\\WINDOWS\\SystemTemp\\WER-1-0.sysdata.xml"
        );
        ev(
            time,
            "Application",
            "Windows Error Reporting",
            1001,
            "Information",
            &[
                ("EventName", "BlueScreen"),
                ("Bucket", ""),
                ("BucketType", "0"),
                ("P1", p[0]),
                ("P2", p[1]),
                ("P3", p[2]),
                ("P4", p[3]),
                ("P5", p[4]),
                ("P6", "10_0_26200"),
                ("P7", "0_0"),
                ("P8", "768_1"),
                ("P9", ""),
                ("P10", ""),
                ("AttachedFiles", &attached),
                ("ReportStatus", "2051"),
            ],
            "",
        )
    }

    // (11b) Windows 10/11 WER BlueScreen layout: P1 is the stop code, P2..P5 the parameters.
    #[test]
    fn wer_bluescreen_modern_layout() {
        let line = wer_bluescreen_line(
            &day(12, 4),
            ["1a", "41792", "ffffb1bffad8aac0", "4000", "0"],
            "080226-11375-01.dmp",
        );
        let (evs, _) = parse_events(&line);
        let b = bsod_from_wer(&evs[0]).expect("BlueScreen");
        assert_eq!(b.code, 0x1A);
        assert_eq!(b.params, vec!["41792", "ffffb1bffad8aac0", "4000", "0"]);
        assert_eq!(
            b.dump.as_deref(),
            Some("C:\\WINDOWS\\Minidump\\080226-11375-01.dmp")
        );

        // Message-only form of the same report.
        let msg = "Fault bucket , type 0\r\nEvent Name: BlueScreen\r\nResponse: Not available\r\nCab Id: 0\r\n\r\nProblem signature:\r\nP1: 139\r\nP2: 3\r\nP3: ffffcd03530e7850\r\nP4: ffffcd03530e77a8\r\nP5: 0\r\nP6: 10_0_26200\r\nP7: 0_0\r\nP8: 768_1\r\nP9: \r\nP10: \r\n\r\nAttached files:\r\n\\\\?\\C:\\WINDOWS\\Minidump\\112926-9625-01.dmp\r\n\\\\?\\C:\\WINDOWS\\SystemTemp\\WER-9625-0.sysdata.xml\r\n";
        let line = ev(
            &day(12, 4),
            "Application",
            "Windows Error Reporting",
            1001,
            "Information",
            &[],
            msg,
        );
        let (evs, _) = parse_events(&line);
        let b = bsod_from_wer(&evs[0]).expect("BlueScreen");
        assert_eq!(b.code, 0x139);
        assert_eq!(
            b.params,
            vec!["3", "ffffcd03530e7850", "ffffcd03530e77a8", "0"]
        );
        assert_eq!(
            b.dump.as_deref(),
            Some("C:\\WINDOWS\\Minidump\\112926-9625-01.dmp")
        );

        // Legacy layout (P1 = OS version) still reads P3.
        let sig = |p: &[&str]| wer_bluescreen_sig(p).map(|(c, _)| c);
        assert_eq!(
            sig(&["6.1.7601.2.1.0.256.1", "1033", "124", "0"]),
            Some(0x124)
        );
        assert_eq!(
            sig(&["d1", "0", "2", "0", "fffff80000000000", "10_0_19045"]),
            Some(0xD1)
        );
        // Modern layout with the stop code missing: no guess from a parameter.
        assert_eq!(
            sig(&["", "41792", "ffffb1bffad8aac0", "4000", "0", "10_0_26200"]),
            None
        );

        assert_eq!(
            minidump_name_date("C:\\WINDOWS\\Minidump\\112926-9625-01.dmp"),
            Some(jiff::civil::date(2026, 11, 29))
        );
        assert_eq!(minidump_name_date("MEMORY.DMP"), None);
        assert_eq!(minidump_name_date("WATCHDOG-20261123-2237.dmp"), None);
    }

    // (11c) WER re-sends of queued BlueScreen reports are one crash each; crashes whose
    // minidump predates the window are left out; a re-send matches its BugCheck by dump name.
    #[test]
    fn wer_bluescreen_resends_collapse() {
        let mut lines = Vec::new();
        for h in 0..10 {
            // Crash from August (before the window), re-sent in December.
            lines.push(wer_bluescreen_line(
                &day(12, h),
                ["1a", "41792", "ffffb1bffad8aac0", "4000", "0"],
                "080226-11375-01.dmp",
            ));
            // Crash from 2026-11-26 (in the window), re-sent in December.
            lines.push(wer_bluescreen_line(
                &day(12, h),
                ["1a", "41792", "fffff8fa15801998", "8000", "0"],
                "112626-9921-01.dmp",
            ));
        }
        // Its BugCheck 1001, written at the boot after the crash.
        lines.push(ev(
            "2026-11-26T12:14:00Z",
            "System",
            "Microsoft-Windows-WER-SystemErrorReporting",
            1001,
            "Error",
            &[
                (
                    "param1",
                    "0x0000001a (0x0000000000041792, 0xfffff8fa15801998, 0x0000000000008000, 0x0000000000000000)",
                ),
                ("param2", "C:\\WINDOWS\\Minidump\\112626-9921-01.dmp"),
            ],
            "",
        ));
        // A fresh crash known only from WER.
        lines.push(wer_bluescreen_line(
            &day(5, 10),
            ["139", "3", "ffffcd03530e7850", "ffffcd03530e77a8", "0"],
            "120526-9625-01.dmp",
        ));
        let i = load(&[(model::KEY_EVENTS_JSONL, lines.join("\n"))], false);
        let f = Facts::build(&i);
        let codes: Vec<u32> = f.bsods.iter().map(|b| b.code).collect();
        assert_eq!(codes, vec![0x1A, 0x139], "{:?}", f.bsods);
        assert_eq!(f.bsods[0].source, "BugCheck 1001");
        assert_eq!(f.bsods[1].time, Some(day(5, 10).parse().unwrap()));
        assert_eq!(
            (
                f.wer_bluescreen_resent,
                f.wer_bluescreen_old,
                f.wer_bluescreen_dups
            ),
            (18, 1, 1)
        );
        let r = check_bsod(&i, &f);
        assert!(r.title.starts_with("2 BSOD(s)"), "{}", r.title);
    }

    // (12) Memory Diagnostic classified by event id (offline: no message).
    #[test]
    fn memdiag_by_event_id_offline() {
        let line = |id: u32| {
            ev(
                &day(4, 9),
                "System",
                "Microsoft-Windows-MemoryDiagnostics-Results",
                id,
                "4",
                &[],
                "",
            )
        };
        for (id, want) in [
            (1201, CheckStatus::Ok),
            (1101, CheckStatus::Ok),
            (1202, CheckStatus::Bad),
            (1102, CheckStatus::Bad),
        ] {
            let s = analyze(&load(&[(model::KEY_EVENTS_JSONL, line(id))], true));
            assert_eq!(find(&s, "hw.memory_diagnostic").status, want, "id {id}");
        }
    }

    // (13) Huge counters from input must not overflow (debug builds panic on overflow).
    #[test]
    fn huge_counters_do_not_overflow() {
        let max = u64::MAX;
        let files = vec![
            (
                model::KEY_EVENTS_JSONL,
                bugcheck_line(5, "0x0000001a (0x1, 0x2, 0x3, 0x4)"),
            ),
            (
                model::REG_CRASH_CONTROL_JSON,
                r#"{"CrashDumpEnabled": 1}"#.to_string(),
            ),
            (
                model::REG_MEMORY_MANAGEMENT_JSON,
                format!(r#"{{"PagingFiles": ["C:\\pagefile.sys 16 {max}"]}}"#),
            ),
            (
                "system/cim/Win32_PhysicalMemory.json",
                format!(r#"[{{"Capacity": {max}}}, {{"Capacity": {max}}}]"#),
            ),
            (
                "system/cim/MSFT_StorageReliabilityCounter.json",
                format!(
                    r#"[{{"ReadErrorsUncorrected": {max}, "WriteErrorsUncorrected": {max}, "Temperature": 40}}]"#
                ),
            ),
            (
                "system/cim/Win32_Volume.json",
                format!(r#"[{{"DriveLetter":"C:","FreeSpace":{max},"Capacity":{max}}}]"#),
            ),
        ];
        let mut i = load(&files, false);
        i.target_free = Some((max, max));
        let s = analyze(&i);
        for c in s.sections.iter().flat_map(|x| &x.checks) {
            assert!(!c.title.contains("internal error"), "{c:?}");
        }
        assert_eq!(find(&s, "storage.reliability").status, CheckStatus::Bad);
        // check_volumes' fallback path (no Win32_Volume) with huge numbers.
        let mut i = load(&[], false);
        i.target_free = Some((max, max));
        let _ = check_volumes(&i, &Facts::default());
    }

    // (14) Not elevated: admin-only data is [??] "needs admin", and the header says so.
    #[test]
    fn not_elevated_checks_say_needs_admin() {
        let mut e = env(false);
        e.elevated = false;
        e.collectors = vec![
            coll("Key events", "ok", &[], None),
            coll(
                COLL_BOOT_FILES,
                "warn",
                &[
                    "Startup Repair logs: cannot access C:\\Windows\\System32\\LogFiles\\Srt: Access is denied. (os error 5) (not running as admin)",
                ],
                None,
            ),
            coll(
                COLL_CRASH_DUMPS,
                "warn",
                &[
                    "Minidump: access denied to 1 item(s) (not running as administrator), e.g. C:\\Windows\\Minidump",
                    "LiveKernelReports: access denied to 1 item(s) (not running as administrator), e.g. C:\\Windows\\LiveKernelReports",
                ],
                None,
            ),
            coll(
                COLL_WER,
                "warn",
                &[
                    "CrashDumps: access denied to 1 item(s) (not running as administrator), e.g. C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\CrashDumps",
                ],
                None,
            ),
            coll(
                COLL_BOOT_CONFIG,
                "warn",
                &["bcdedit /enum all /v failed (exit 1) (not running as admin): Access is denied."],
                None,
            ),
        ];
        let files = vec![
            (model::KEY_EVENTS_JSONL, String::new()),
            (model::DUMP_INVENTORY_JSON, "[]".to_string()),
            (
                model::BCDEDIT_ENUM_ALL_TXT,
                "The boot configuration data store could not be opened.\nAccess is denied.\n"
                    .to_string(),
            ),
            (
                REAGENT_XML,
                "<WindowsRE><InstallState state=\"1\"/></WindowsRE>".to_string(),
            ),
            (
                "system/cim/MSFT_StorageReliabilityCounter.json",
                "[]".to_string(),
            ),
        ];
        let s = analyze(&load_env(&files, e));
        for id in [
            "boot.startup_repair",
            "boot.winre_bcd",
            "dump.present",
            "storage.reliability",
        ] {
            let c = find(&s, id);
            assert_eq!(c.status, CheckStatus::Unknown, "{id}: {c:?}");
            assert!(c.needs_admin, "{id}");
        }
        assert!(find(&s, "crash.apps").needs_admin);
        assert!(find(&s, "hw.gpu_tdr").needs_admin);
        assert_eq!(s.counts.admin_limited, 6);
        let text = render_text(&s);
        assert!(
            text.contains("not elevated: 6 check(s) limited"),
            "{}",
            text.lines()
                .find(|l| l.contains("At a glance"))
                .unwrap_or("")
        );
        assert!(text.contains("needs admin"));
    }

    // (10) Driver "install" dates: setupapi install time wins; a file date alone is not NEW.
    #[test]
    fn driver_install_time_vs_file_date() {
        let svcs = serde_json::json!([
            {"name": "nvlddmkm", "kind": "kernel_driver", "start": "system",
             "image_path": "\\SystemRoot\\System32\\DriverStore\\FileRepository\\nv.inf_amd64\\nvlddmkm.sys",
             "binary": "C:\\Windows\\System32\\DriverStore\\FileRepository\\nv.inf_amd64\\nvlddmkm.sys",
             "company": "NVIDIA Corporation", "file_version": "32.0", "file_modified": "2026-11-01T00:00:00Z"},
            {"name": "acmefilt", "kind": "kernel_driver", "start": "boot",
             "image_path": "System32\\drivers\\acmefilt.sys", "binary": "C:\\Windows\\System32\\drivers\\acmefilt.sys",
             "company": "Acme", "file_version": "1.0", "file_modified": "2026-12-10T00:00:00Z"}
        ]);
        let setupapi = ">>>  [Device Install (DiInstallDriver) - C:\\Windows\\INF\\oem5.inf]\n>>>  Section start 2026/12/08 10:00:00.000\n     flq: Copying 'C:\\Windows\\System32\\DriverStore\\FileRepository\\nv.inf_amd64\\nvlddmkm.sys' to 'C:\\Windows\\System32\\x'.\n<<<  Section end 2026/12/08 10:01:00.000\n<<<  [Exit status: SUCCESS]\n";
        let i = load(
            &[
                (model::SERVICES_JSON, svcs.to_string()),
                (model::SETUPAPI_DEV_LOG, setupapi.to_string()),
            ],
            false,
        );
        let d = i.device_installs.as_ref().unwrap();
        assert_eq!(d.len(), 1);
        assert!(
            d[0].refs.contains(&"nvlddmkm.sys".to_string()),
            "{:?}",
            d[0].refs
        );
        let r = check_third_party_drivers(&i, &Facts::default());
        let nv = r
            .evidence
            .iter()
            .find(|e| e.starts_with("nvlddmkm"))
            .unwrap();
        assert!(nv.contains("INSTALLED in window"), "{nv}");
        assert!(nv.contains("file date 2026-11-01"), "{nv}");
        let acme = r
            .evidence
            .iter()
            .find(|e| e.starts_with("acmefilt"))
            .unwrap();
        assert!(
            !acme.contains("NEW") && !acme.contains("INSTALLED"),
            "{acme}"
        );
        assert!(acme.contains("file date in window"), "{acme}");

        // Without any setupapi record, a recent file date alone does not raise the check.
        let i = load(&[(model::SERVICES_JSON, svcs.to_string())], false);
        let r = check_third_party_drivers(&i, &Facts::default());
        assert_eq!(r.status, CheckStatus::Ok, "{r:?}");
        // ...and does not score as a driver install in the suspects.
        let ev_line = bugcheck_line(11, "0x000000d1 (0x1, 0x2, 0x0, 0x3)");
        let s = analyze(&load(
            &[
                (model::SERVICES_JSON, svcs.to_string()),
                (model::KEY_EVENTS_JSONL, ev_line),
            ],
            false,
        ));
        assert!(
            s.top_suspects
                .iter()
                .all(|t| !t.evidence.contains("driver installs")),
            "{:?}",
            s.top_suspects
        );
        let ri = find(&s, "drivers.recent_installs");
        assert_eq!(ri.status, CheckStatus::Ok, "{ri:?}");
        assert!(
            ri.evidence.iter().any(|e| e.contains("file date only")),
            "{ri:?}"
        );
    }

    // ---- stability tests (stress/) ------------------------------------------------------------

    const STRESS_HEAD: &str = "crashlogs stability test\nARCHIVE crashlogs-PC-20261210-080000.tar.zst\nSTARTED 2026-12-10T08:05:00Z\nPLANNED 5 min: memory 135s\nPHASE memory START 2026-12-10T08:05:01Z\n";

    fn stress_inputs(files: &[(&str, String)], events: &[String]) -> Inputs {
        let names: Vec<&str> = files.iter().map(|f| f.0).collect();
        let mut v: Vec<(String, String)> = files
            .iter()
            .map(|(n, t)| (format!("{}/{n}", model::STRESS_DIR), t.clone()))
            .collect();
        v.push((
            model::STRESS_INDEX_JSON.into(),
            serde_json::to_string(&names).unwrap(),
        ));
        v.push((model::KEY_EVENTS_JSONL.into(), events.join("\n")));
        let refs: Vec<(&str, String)> = v.iter().map(|(a, b)| (a.as_str(), b.clone())).collect();
        load(&refs, false)
    }

    #[test]
    fn stress_none_yet() {
        let s = analyze(&stress_inputs(&[], &[]));
        let c = find(&s, "hw.stress");
        assert_eq!(c.status, CheckStatus::Ok, "{c:?}");
        assert!(c.title.contains("No crashlogs stability test"), "{c:?}");
        let s = analyze(&load(&[], false));
        assert_eq!(find(&s, "hw.stress").status, CheckStatus::Unknown);
    }

    #[test]
    fn stress_unfinished_is_bad_and_correlates_crashes() {
        let kp = ev(
            "2026-12-10T08:09:30.000Z",
            "System",
            "Microsoft-Windows-Kernel-Power",
            41,
            "Critical",
            &[("BugcheckCode", "0"), ("PowerButtonTimestamp", "0")],
            "",
        );
        let older = format!(
            "{STRESS_HEAD}PHASE memory END PASS 1.0s, 0 error(s)\nCAUSE none\nVERDICT No errors in 5 min.\nFINISHED 2026-12-10T08:10:00Z RESULT: PASS\n"
        );
        let s = analyze(&stress_inputs(
            &[
                (
                    "crashlogs-PC-20261210-080000-stress.txt",
                    STRESS_HEAD.into(),
                ),
                ("crashlogs-PC-20261201-080000-stress.txt", older),
            ],
            &[kp],
        ));
        let c = find(&s, "hw.stress");
        assert_eq!(c.status, CheckStatus::Bad, "{c:?}");
        assert!(c.title.contains("did not finish"), "{c:?}");
        assert!(c.title.contains("2026-12-10T08:05:00Z"), "{c:?}");
        assert!(
            c.evidence.iter().any(|e| e.contains("memory phase")),
            "{c:?}"
        );
        assert!(
            c.evidence
                .iter()
                .any(|e| e.starts_with("after it started: Kernel-Power 41")),
            "{c:?}"
        );
        assert!(c.evidence.iter().any(|e| e.contains("passed")), "{c:?}");
        assert!(
            s.top_suspects
                .iter()
                .any(|t| t.evidence.contains("did not finish")),
            "{:?}",
            s.top_suspects
        );
        assert_ascii_and_sections(&render_text(&s));
    }

    #[test]
    fn stress_fail_and_pass() {
        let fail = format!(
            "{STRESS_HEAD}ERROR memory: thread 1, CPU 2, x\nPHASE memory END FAIL 1.0s, 1 error(s)\nCAUSE memory\nVERDICT {}\nFINISHED 2026-12-10T08:10:00Z RESULT: FAIL\n",
            crate::formats::stress::MEMORY_VERDICT
        );
        let s = analyze(&stress_inputs(&[("crashlogs-a-stress.txt", fail)], &[]));
        let c = find(&s, "hw.stress");
        assert_eq!(c.status, CheckStatus::Bad, "{c:?}");
        assert!(
            c.evidence.iter().any(|e| e.contains("disable EXPO/XMP")),
            "{c:?}"
        );
        let top = s.top_suspects.first().expect("a suspect");
        assert!(top.title.starts_with("RAM instability"), "{top:?}");

        // The same result with fault injection: reported, but never a suspect.
        let injected = format!(
            "{STRESS_HEAD}NOTE fault injection active (CRASHLOGS_STRESS_INJECT=Mem)\nERROR memory: x\nPHASE memory END FAIL 1.0s, 1 error(s)\nCAUSE memory\nVERDICT v\nFINISHED 2026-12-10T08:10:00Z RESULT: FAIL\n"
        );
        let s = analyze(&stress_inputs(&[("crashlogs-c-stress.txt", injected)], &[]));
        let c = find(&s, "hw.stress");
        assert!(
            c.evidence.iter().any(|e| e.contains("fault injection")),
            "{c:?}"
        );
        assert!(s.top_suspects.is_empty(), "{:?}", s.top_suspects);

        let pass = format!(
            "{STRESS_HEAD}PHASE memory END PASS 1.0s, 0 error(s)\nCAUSE none\nVERDICT No errors in 5 min. This does NOT prove the PC is stable\nFINISHED 2026-12-10T08:10:00Z RESULT: PASS\n"
        );
        let s = analyze(&stress_inputs(&[("crashlogs-b-stress.txt", pass)], &[]));
        let c = find(&s, "hw.stress");
        assert_eq!(c.status, CheckStatus::Ok, "{c:?}");
        assert!(c.title.contains("passed"), "{c:?}");
    }
}
