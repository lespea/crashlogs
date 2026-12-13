//! System state → `system/`, `system/cim/`, `registry/` (see the `model` consts).
//!
//! Split into several collectors so the slow parts run in parallel:
//! - `System commands` (live): systeminfo, driverquery, pnputil, tasklist, ipconfig, verifier,
//!   powercfg, `env.txt`.
//! - `msinfo32`, `dxdiag` (live, slow; both wait for their output file to settle).
//! - `CIM/WMI` (live): every `model::CIM_CLASSES` + `hotfixes.json` via `ctx.powershell_json`.
//! - `Registry exports` (live): raw `reg export` dumps into `registry/*.reg`.
//! - `Registry and services` (both modes): typed `registry/*.json`, `services.json`,
//!   `installed_programs.json`, `pending_reboot.json`. Offline the target's SYSTEM/SOFTWARE
//!   hives (+ `.LOG1/.LOG2`) are copied to a temp dir inside staging, loaded privately with
//!   `RegLoadAppKeyW`, and the copies are deleted afterwards. No PowerShell offline.
//! - `DISM offline image` (offline): `dism /image:<root> /get-packages|/get-drivers`, plus
//!   `hotfixes.json` parsed from the package list.
//! - `Power diagnostics` (live, `--deep`): `powercfg /energy`, `powercfg /sleepstudy`.
//!
//! Conventions beyond `model.rs`:
//! - CIM JSON: `Cim*` properties dropped; DateTime properties are RFC3339 UTC strings
//!   (`2026-12-01T08:15:30Z`) instead of Windows PowerShell's `/Date(ms)/`.
//! - `MSFT_StorageReliabilityCounter.json` rows carry `PhysicalDiskDeviceId`, `FriendlyName`
//!   and `SerialNumber` of the `Get-PhysicalDisk` they belong to.
//! - `MSAcpi_ThermalZoneTemperature.json` rows get `CurrentTemperatureCelsius`.
//! - `services.json` rows are [`ServiceEntry`] plus `group` and (live) `exit_code`.
//! - `hotfixes.json`: `{HotFixID, Description, InstalledOn (yyyy-MM-dd), InstalledBy, Caption}`
//!   live; offline the same keys (InstalledBy/Caption empty) plus `PackageIdentity`, `State`,
//!   `ReleaseType`, `InstallTime` (raw DISM text).
//! - Extra registry JSON: `registry/WER.json` and `registry/Run.json` (key path →
//!   [`RegistryValues`]), `registry/ComputerName.json`, `registry/SessionManager.json`
//!   ([`RegistryValues`]).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value as Json, json};
use windows_registry::{Key, Type};

use crate::ctx::{self, CmdOutput, Ctx};
use crate::model::{
    CIM_CLASSES, DISM_PACKAGES_TXT, DRIVERQUERY_CSV, DXDIAG_TXT, ENV_TXT, HOTFIXES_JSON,
    INSTALLED_PROGRAMS_JSON, IPCONFIG_TXT, InstalledProgram, MSINFO32_NFO, PENDING_REBOOT_JSON,
    PNPUTIL_DRIVERS_TXT, PNPUTIL_PROBLEM_DEVICES_TXT, POWERCFG_A_TXT, REG_BIOS_JSON,
    REG_CRASH_CONTROL_JSON, REG_GRAPHICS_DRIVERS_JSON, REG_MEMORY_MANAGEMENT_JSON,
    REG_OS_VERSION_JSON, REGISTRY_DIR, RegistryValues, SERVICES_JSON, SYSTEMINFO_TXT, ServiceEntry,
    TASKLIST_TXT, VERIFIER_TXT, cim_path,
};
use crate::runner::{Applicability, Collector, CollectorReport};

// Files of this module that have no const in model.rs (free-form, not read by analysis).
const TASKLIST_SVC_TXT: &str = "system/tasklist_svc.txt";
const POWERCFG_LASTWAKE_TXT: &str = "system/powercfg_lastwake.txt";
const POWERCFG_WAKE_ARMED_TXT: &str = "system/powercfg_wake_armed.txt";
const POWERCFG_BATTERY_HTML: &str = "system/powercfg_batteryreport.html";
const POWERCFG_ENERGY_HTML: &str = "system/powercfg_energy.html";
const POWERCFG_SLEEPSTUDY_HTML: &str = "system/powercfg_sleepstudy.html";
const DISM_DRIVERS_TXT: &str = "system/dism_drivers.txt";
const REG_WER_JSON: &str = "registry/WER.json";
const REG_RUN_JSON: &str = "registry/Run.json";
const REG_COMPUTER_NAME_JSON: &str = "registry/ComputerName.json";
const REG_SESSION_MANAGER_JSON: &str = "registry/SessionManager.json";
/// Temp dir (inside staging) for the offline hive copies; removed before the collector ends.
const HIVE_TMP_DIR: &str = "_sysinfo_hive_tmp";

pub fn collectors() -> Vec<Box<dyn Collector>> {
    vec![
        Box::new(Commands),
        Box::new(Msinfo32),
        Box::new(Dxdiag),
        Box::new(Cim),
        Box::new(RegExports),
        Box::new(Registry),
        Box::new(DismOffline),
        Box::new(PowerDeep),
    ]
}

// =============================================================================================
// Small shared helpers
// =============================================================================================

/// A `CollectorReport` that worker threads can add to.
#[derive(Default)]
struct Shared(Mutex<CollectorReport>);

impl Shared {
    fn note(&self, s: impl Into<String>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .note(s);
    }
    fn warn(&self, s: impl Into<String>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .warn(s);
    }
    fn into_report(self) -> CollectorReport {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Run `f` for every item on up to `workers` threads (named like collector threads so a
/// panic is reported through the runner, not printed).
fn par_for_each<T: Sync>(items: &[T], workers: usize, f: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let work = || {
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else { break };
            f(item);
        }
    };
    thread::scope(|s| {
        let mut spawned = 0;
        for n in 0..workers.clamp(1, items.len().max(1)) {
            if thread::Builder::new()
                .name(format!("collector:sysinfo-worker-{n}"))
                .spawn_scoped(s, work)
                .is_ok()
            {
                spawned += 1;
            }
        }
        if spawned == 0 {
            work();
        }
    });
}

/// One line explaining a failed command: an "error" line (plus the line after it), else the
/// first stderr line, else the last stdout line. At most 300 chars.
fn summary_line(out: &CmdOutput) -> String {
    let lines = |s: &str| -> Vec<String> {
        s.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect()
    };
    let (err, std) = (lines(&decode_clixml(&out.stderr)), lines(&out.stdout));
    let all: Vec<&String> = err.iter().chain(std.iter()).collect();
    let text = if let Some(i) = all
        .iter()
        .position(|l| l.to_ascii_lowercase().contains("error"))
    {
        match all.get(i + 1) {
            Some(next) => format!("{} {}", all[i], next),
            None => all[i].clone(),
        }
    } else {
        err.first().or(std.last()).cloned().unwrap_or_default()
    };
    text.chars().take(300).collect()
}

/// PowerShell writes errors to a redirected stderr as CLIXML (`#< CLIXML <Objs ...><S
/// S="Error">text_x000D__x000A_</S>...`): return the plain text, or `s` unchanged.
fn decode_clixml(s: &str) -> String {
    if !s.contains("<Objs") {
        return s.to_string();
    }
    let mut raw = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("<S S=\"Error\">") {
        rest = &rest[i + "<S S=\"Error\">".len()..];
        let end = rest.find("</S>").unwrap_or(rest.len());
        raw.push_str(&rest[..end]);
        rest = &rest[end..];
    }
    // `_xHHHH_` escapes, then XML entities.
    let mut out = String::new();
    let mut rest = raw.as_str();
    while let Some(i) = rest.find("_x") {
        out.push_str(&rest[..i]);
        let code = rest
            .get(i + 2..i + 6)
            .filter(|_| rest.get(i + 6..i + 7) == Some("_"));
        match code
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .and_then(char::from_u32)
        {
            Some(c) => {
                if c != '\r' {
                    out.push(c);
                }
                rest = &rest[i + 7..];
            }
            None => {
                out.push_str("_x");
                rest = &rest[i + 2..];
            }
        }
    }
    out.push_str(rest);
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Wait until `path` exists, is non-empty and its size has stopped changing (two equal
/// readings 1s apart), at most `max_wait`. Returns the final size if the file exists.
fn wait_for_file(ctx: &Ctx, path: &Path, max_wait: Duration) -> Option<u64> {
    let deadline = Instant::now() + max_wait;
    let mut last: Option<u64> = None;
    loop {
        let len = fs::metadata(path).ok().map(|m| m.len()).filter(|&n| n > 0);
        if len.is_some() && len == last {
            return len;
        }
        last = len;
        if Instant::now() >= deadline || ctx.is_cancelled() {
            return len;
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn staged(ctx: &Ctx, rel: &str) -> PathBuf {
    ctx.staging.join(rel.replace('/', "\\"))
}

// =============================================================================================
// Commands (live)
// =============================================================================================

/// A command run by [`run_spec`]: stdout to `stdout_rel` (via `run_cmd_to_file`), or, for
/// tools that write a report themselves, only logged and `out_file` checked afterwards.
struct CmdSpec {
    name: String,
    program: &'static str,
    args: Vec<OsString>,
    timeout: Duration,
    stdout_rel: Option<&'static str>,
    out_file: Option<PathBuf>,
}

fn to_file(rel: &'static str, program: &'static str, args: &[&str], secs: u64) -> CmdSpec {
    CmdSpec {
        name: format!("{program} {}", args.join(" ")).trim().to_string(),
        program,
        args: args.iter().map(OsString::from).collect(),
        timeout: Duration::from_secs(secs),
        stdout_rel: Some(rel),
        out_file: None,
    }
}

/// `powercfg /<what> /output <staging file> [extra]`.
fn powercfg_report(ctx: &Ctx, what: &str, rel: &str, extra: &[&str], secs: u64) -> Result<CmdSpec> {
    let out = ctx.path(rel)?;
    let _ = fs::remove_file(&out);
    let mut args: Vec<OsString> = vec![format!("/{what}").into(), "/output".into()];
    args.push(out.clone().into_os_string());
    args.extend(extra.iter().map(OsString::from));
    Ok(CmdSpec {
        name: format!("powercfg /{what}"),
        program: "powercfg",
        args,
        timeout: Duration::from_secs(secs),
        stdout_rel: None,
        out_file: Some(out),
    })
}

fn run_spec(ctx: &Ctx, s: &CmdSpec, rep: &Shared) {
    let res = match s.stdout_rel {
        Some(rel) => ctx.run_cmd_to_file(rel, s.program, &s.args, s.timeout),
        None => ctx.run_cmd(&s.name, s.program, &s.args, s.timeout),
    };
    let out = match res {
        Ok(o) => o,
        Err(e) => {
            rep.note(format!("{}: could not run: {e:#}", s.name));
            return;
        }
    };
    if out.timed_out {
        rep.warn(format!(
            "{}: timed out after {}s (output partial)",
            s.name,
            s.timeout.as_secs()
        ));
    } else if !out.success() {
        rep.note(format!(
            "{}: exit code {:?}: {}",
            s.name,
            out.status,
            summary_line(&out)
        ));
    }
    if let Some(f) = &s.out_file
        && !out.timed_out
        && wait_for_file(ctx, f, Duration::from_secs(15)).is_none()
    {
        rep.note(format!("{}: no report written", s.name));
    }
}

struct Commands;

impl Collector for Commands {
    fn name(&self) -> &'static str {
        "System commands"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        Applicability::live_only(ctx)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let rep = Shared::default();
        let mut vars: Vec<(String, String)> = std::env::vars_os()
            .map(|(k, v)| (k.to_string_lossy().into(), v.to_string_lossy().into()))
            .collect();
        vars.sort_by_key(|(k, _)| k.to_ascii_lowercase());
        let env: String = vars.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
        if let Err(e) = ctx.write_text(ENV_TXT, &env) {
            rep.warn(format!("env.txt: {e:#}"));
        }

        let mut specs = vec![
            // Slowest first so they start right away.
            to_file(SYSTEMINFO_TXT, "systeminfo", &[], 180),
            to_file(DRIVERQUERY_CSV, "driverquery", &["/v", "/fo", "csv"], 180),
            to_file(TASKLIST_TXT, "tasklist", &["/v"], 120),
            to_file(
                PNPUTIL_PROBLEM_DEVICES_TXT,
                "pnputil",
                &["/enum-devices", "/problem"],
                90,
            ),
            to_file(PNPUTIL_DRIVERS_TXT, "pnputil", &["/enum-drivers"], 90),
            to_file(TASKLIST_SVC_TXT, "tasklist", &["/svc"], 90),
            to_file(IPCONFIG_TXT, "ipconfig", &["/all"], 60),
            to_file(VERIFIER_TXT, "verifier", &["/querysettings"], 60),
            to_file(POWERCFG_A_TXT, "powercfg", &["/a"], 60),
            to_file(POWERCFG_LASTWAKE_TXT, "powercfg", &["/lastwake"], 60),
            to_file(
                POWERCFG_WAKE_ARMED_TXT,
                "powercfg",
                &["/devicequery", "wake_armed"],
                60,
            ),
        ];
        match powercfg_report(ctx, "batteryreport", POWERCFG_BATTERY_HTML, &[], 90) {
            Ok(s) => specs.push(s),
            Err(e) => rep.note(format!("powercfg /batteryreport: {e:#}")),
        }
        par_for_each(&specs, 3, |s| run_spec(ctx, s, &rep));
        let mut r = rep.into_report();
        r.note(format!("{} commands run", specs.len()));
        Ok(r)
    }
}

struct PowerDeep;

impl Collector for PowerDeep {
    fn name(&self) -> &'static str {
        "Power diagnostics (--deep)"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        match Applicability::live_only(ctx) {
            Applicability::Yes if !ctx.flags.deep => Applicability::Skip("needs --deep".into()),
            a => a,
        }
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(200)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let specs = vec![
            powercfg_report(
                ctx,
                "energy",
                POWERCFG_ENERGY_HTML,
                &["/duration", "60"],
                150,
            )?,
            powercfg_report(ctx, "sleepstudy", POWERCFG_SLEEPSTUDY_HTML, &[], 120)?,
        ];
        let rep = Shared::default();
        par_for_each(&specs, 2, |s| run_spec(ctx, s, &rep));
        Ok(rep.into_report())
    }
}

/// msinfo32 / dxdiag: GUI tools that write a report file; wait for it to settle.
fn run_report_tool(
    ctx: &Ctx,
    program: &str,
    switch: &str,
    rel: &str,
    timeout: Duration,
) -> Result<CollectorReport> {
    let mut r = CollectorReport::default();
    let path = ctx.path(rel)?;
    let _ = fs::remove_file(&path);
    let t0 = Instant::now();
    let args = [OsStr::new(switch), path.as_os_str()];
    match ctx.run_cmd(program, program, &args, timeout) {
        Err(e) => {
            r.note(format!("{program} not available: {e:#}"));
            return Ok(r);
        }
        Ok(out) if out.timed_out => {
            r.warn(format!("{program}: timed out after {}s", timeout.as_secs()))
        }
        Ok(out) if !out.success() => r.note(format!(
            "{program}: exit code {:?}: {}",
            out.status,
            summary_line(&out)
        )),
        Ok(_) => {}
    }
    // The tool may return before the file is complete: wait for it, within the time left.
    let left = timeout
        .saturating_sub(t0.elapsed())
        .max(Duration::from_secs(5));
    match wait_for_file(ctx, &path, left) {
        Some(n) => r.note(format!(
            "{rel}: {n} bytes after {:.1}s",
            t0.elapsed().as_secs_f64()
        )),
        None => r.warn(format!("{program} wrote no {rel}")),
    }
    Ok(r)
}

struct Msinfo32;

impl Collector for Msinfo32 {
    fn name(&self) -> &'static str {
        "msinfo32"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        Applicability::live_only(ctx)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(330)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        run_report_tool(
            ctx,
            "msinfo32",
            "/nfo",
            MSINFO32_NFO,
            Duration::from_secs(300),
        )
    }
}

struct Dxdiag;

impl Collector for Dxdiag {
    fn name(&self) -> &'static str {
        "dxdiag"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        Applicability::live_only(ctx)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(180)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        run_report_tool(ctx, "dxdiag", "/t", DXDIAG_TXT, Duration::from_secs(150))
    }
}

// =============================================================================================
// CIM (live)
// =============================================================================================

/// PowerShell filter: CIM object → plain object without `Cim*` properties, DateTime as RFC3339.
const NORM_PS: &str = r#"function Norm {
  process {
    $o = $_
    if ($null -eq $o) { return }
    $h = [ordered]@{}
    foreach ($p in $o.PSObject.Properties) {
      if ($p.Name -like 'Cim*') { continue }
      $v = $null
      try { $v = $p.Value } catch { }
      if ($v -is [datetime]) {
        $v = $v.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
      }
      $h[$p.Name] = $v
    }
    [pscustomobject]$h
  }
}"#;

const RELIABILITY_COUNTER_PS: &str = r#"foreach ($d in @(Get-PhysicalDisk)) {
  $d | Get-StorageReliabilityCounter | Norm | ForEach-Object {
    $_ | Add-Member -NotePropertyName PhysicalDiskDeviceId -NotePropertyValue $d.DeviceId -Force
    $_ | Add-Member -NotePropertyName FriendlyName -NotePropertyValue $d.FriendlyName -Force
    $_ | Add-Member -NotePropertyName SerialNumber -NotePropertyValue $d.SerialNumber -Force
    $_
  }
}"#;

const THERMAL_PS: &str = r#"Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Norm | ForEach-Object {
  if ($null -ne $_.CurrentTemperature) {
    $_ | Add-Member -NotePropertyName CurrentTemperatureCelsius -NotePropertyValue ([math]::Round($_.CurrentTemperature / 10.0 - 273.15, 1)) -Force
  }
  $_
}"#;

const HOTFIX_PS: &str = r#"Get-HotFix | ForEach-Object {
  $d = $null
  try { if ($_.InstalledOn) { $d = ([datetime]$_.InstalledOn).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } } catch { }
  [pscustomobject][ordered]@{ HotFixID = $_.HotFixID; Description = $_.Description; InstalledOn = $d; InstalledBy = $_.InstalledBy; Caption = $_.Caption }
}"#;

struct CimQuery {
    what: String,
    rel: String,
    script: String,
    timeout: Duration,
    /// Failure is a note, not a warning (needs admin / hardware support / Defender).
    best_effort: bool,
}

fn cim_query(class: &str, days: u32) -> CimQuery {
    let (body, secs, best_effort) = match class {
        "MSFT_PhysicalDisk" => (
            format!("Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName {class} | Norm"),
            90,
            false,
        ),
        "MSFT_StorageReliabilityCounter" => (RELIABILITY_COUNTER_PS.to_string(), 120, true),
        "Win32_PnPEntity" => (
            "Get-CimInstance -ClassName Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' | Norm"
                .to_string(),
            90,
            false,
        ),
        "Win32_ReliabilityRecords" => (
            format!(
                "$since = (Get-Date).ToUniversalTime().AddDays(-{days}).ToString('yyyyMMddHHmmss', \
                 [Globalization.CultureInfo]::InvariantCulture) + '.000000+000'\n\
                 Get-CimInstance -ClassName Win32_ReliabilityRecords -Filter \"TimeGenerated >= '$since'\" | Norm"
            ),
            240,
            false,
        ),
        "MSFT_MpComputerStatus" => (
            format!("Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName {class} | Norm"),
            90,
            true,
        ),
        "MSAcpi_ThermalZoneTemperature" => (THERMAL_PS.to_string(), 60, true),
        _ => (format!("Get-CimInstance -ClassName {class} | Norm"), 90, false),
    };
    CimQuery {
        what: class.to_string(),
        rel: cim_path(class),
        script: format!("{NORM_PS}\n{body}"),
        timeout: Duration::from_secs(secs),
        best_effort,
    }
}

fn cim_queries(days: u32) -> Vec<CimQuery> {
    let mut v: Vec<CimQuery> = Vec::new();
    // The slow one first.
    v.push(cim_query("Win32_ReliabilityRecords", days));
    v.extend(
        CIM_CLASSES
            .iter()
            .filter(|c| **c != "Win32_ReliabilityRecords")
            .map(|c| cim_query(c, days)),
    );
    v.push(CimQuery {
        what: "Get-HotFix".into(),
        rel: HOTFIXES_JSON.into(),
        script: HOTFIX_PS.into(),
        timeout: Duration::from_secs(120),
        best_effort: false,
    });
    v
}

/// Number of rows in a staged JSON array file (None if unreadable).
fn json_rows(ctx: &Ctx, rel: &str) -> Option<usize> {
    let text = fs::read_to_string(staged(ctx, rel)).ok()?;
    match serde_json::from_str::<Json>(&text).ok()? {
        Json::Array(a) => Some(a.len()),
        _ => Some(1),
    }
}

struct Cim;

impl Collector for Cim {
    fn name(&self) -> &'static str {
        "CIM/WMI"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        Applicability::live_only(ctx)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(330)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let queries = cim_queries(ctx.days);
        let rep = Shared::default();
        let ok = AtomicUsize::new(0);
        par_for_each(&queries, 4, |q| {
            match ctx.powershell_json(&q.rel, &q.script, q.timeout) {
                Ok(out) => {
                    ok.fetch_add(1, Ordering::Relaxed);
                    let rows = json_rows(ctx, &q.rel).unwrap_or(0);
                    ctx.log(format!("{}: {rows} rows", q.what));
                    if rows == 0 && !out.stderr.trim().is_empty() {
                        rep.note(format!("{}: no data: {}", q.what, summary_line(&out)));
                    }
                }
                Err(e) if q.best_effort => rep.note(format!("{}: {e:#}", q.what)),
                Err(e) => rep.warn(format!("{}: {e:#}", q.what)),
            }
        });
        let mut r = rep.into_report();
        r.note(format!(
            "{}/{} CIM queries succeeded",
            ok.load(Ordering::Relaxed),
            queries.len()
        ));
        Ok(r)
    }
}

// =============================================================================================
// reg export (live)
// =============================================================================================

/// `registry/<name>.reg` ← `reg export <key>`.
const REG_EXPORTS: &[(&str, &str)] = &[
    (
        "CrashControl",
        r"HKLM\SYSTEM\CurrentControlSet\Control\CrashControl",
    ),
    (
        "MemoryManagement",
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
    ),
    (
        "GraphicsDrivers",
        r"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
    ),
    (
        "WER",
        r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting",
    ),
    (
        "WER_Policies",
        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting",
    ),
    (
        "Uninstall",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "Uninstall_WOW6432Node",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    (
        "Uninstall_HKCU",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
    ),
    ("Run", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    (
        "RunOnce",
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    (
        "Run_WOW6432Node",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        "Run_HKCU",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    ),
    (
        "RunOnce_HKCU",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    ),
    ("BIOS", r"HKLM\HARDWARE\DESCRIPTION\System\BIOS"),
];

struct RegExports;

impl Collector for RegExports {
    fn name(&self) -> &'static str {
        "Registry exports"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        Applicability::live_only(ctx)
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(120)
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let mut ok = 0;
        for (name, key) in REG_EXPORTS {
            if ctx.is_cancelled() {
                break;
            }
            let rel = format!("{REGISTRY_DIR}/{name}.reg");
            let path = ctx.path(&rel)?;
            let args = [
                OsStr::new("export"),
                OsStr::new(key),
                path.as_os_str(),
                OsStr::new("/y"),
            ];
            match ctx.run_cmd(&rel, "reg", &args, Duration::from_secs(60)) {
                Ok(o) if o.success() => ok += 1,
                Ok(o) => r.note(format!("{key}: not exported: {}", summary_line(&o))),
                Err(e) => r.warn(format!("reg export {key}: {e:#}")),
            }
        }
        r.note(format!("{ok}/{} keys exported", REG_EXPORTS.len()));
        Ok(r)
    }
}

// =============================================================================================
// Registry access: live HKLM or offline hive copies
// =============================================================================================

/// Root keys to read from: live `HKLM\SYSTEM`/`HKLM\SOFTWARE`, or the roots of privately
/// loaded hive copies (then `tmp` holds the copies and is deleted when this is dropped).
struct Roots {
    system: Option<Key>,
    software: Option<Key>,
    /// Control set subkey: `CurrentControlSet` live, `ControlSet00N` offline.
    cs: String,
    live: bool,
    tmp: Option<PathBuf>,
}

impl Roots {
    fn live() -> Result<Roots> {
        let hklm = windows_registry::LOCAL_MACHINE;
        let system = hklm
            .options()
            .read()
            .wow64_64()
            .open("SYSTEM")
            .context(r"opening HKLM\SYSTEM")?;
        let software = hklm.options().read().wow64_64().open("SOFTWARE").ok();
        Ok(Roots {
            system: Some(system),
            software,
            cs: "CurrentControlSet".into(),
            live: true,
            tmp: None,
        })
    }

    /// Copy `<config_dir>\SYSTEM` and `SOFTWARE` (with their logs) to `tmp` and load them.
    /// SYSTEM is required; a SOFTWARE failure is returned as a warning.
    fn offline(config_dir: &Path, tmp: &Path) -> Result<(Roots, Vec<String>)> {
        let _ = fs::remove_dir_all(tmp);
        fs::create_dir_all(tmp).with_context(|| format!("creating {}", tmp.display()))?;
        // From here on, Drop removes `tmp` again (also on error).
        let mut roots = Roots {
            system: None,
            software: None,
            cs: String::new(),
            live: false,
            tmp: Some(tmp.to_path_buf()),
        };
        let mut warnings = Vec::new();
        let system = load_hive_copy(config_dir, "SYSTEM", tmp)?;
        roots.cs = resolve_control_set(&system);
        roots.system = Some(system);
        match load_hive_copy(config_dir, "SOFTWARE", tmp) {
            Ok(k) => roots.software = Some(k),
            Err(e) => warnings.push(format!("SOFTWARE hive not read: {e:#}")),
        }
        Ok((roots, warnings))
    }

    fn sys(&self, path: &str) -> Option<Key> {
        self.system.as_ref()?.open(path).ok()
    }

    fn sw(&self, path: &str) -> Option<Key> {
        self.software.as_ref()?.open(path).ok()
    }

    /// `<ControlSet>\<rel>` under SYSTEM.
    fn cs_key(&self, rel: &str) -> Option<Key> {
        self.sys(&format!(r"{}\{rel}", self.cs))
    }

    /// Close the hives and delete the temp copies.
    fn release(&mut self) -> io::Result<()> {
        self.system.take();
        self.software.take();
        match self.tmp.take() {
            Some(t) => remove_dir_retry(&t),
            None => Ok(()),
        }
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// The kernel unloads an app hive asynchronously after its last handle closes: retry.
fn remove_dir_retry(dir: &Path) -> io::Result<()> {
    let mut last = None;
    for _ in 0..40 {
        match fs::remove_dir_all(dir) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => last = Some(e),
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(last.unwrap_or_else(|| io::Error::other("remove failed")))
}

/// Copy with full sharing + backup semantics (SeBackupPrivilege when elevated).
fn copy_shared(src: &Path, dst: &Path) -> io::Result<u64> {
    let mut from = ctx::open_shared(src)?;
    let mut to = File::create(dst)?;
    io::copy(&mut from, &mut to)
}

/// Copy hive `name` (and `name.LOG1/.LOG2`, so the kernel can replay pending changes) from
/// `config_dir` into `tmp` and load the copy read-only.
fn load_hive_copy(config_dir: &Path, name: &str, tmp: &Path) -> Result<Key> {
    let src = config_dir.join(name);
    let dst = tmp.join(name);
    copy_shared(&src, &dst).with_context(|| format!("copying {}", src.display()))?;
    let mut logs = Vec::new();
    for ext in ["LOG1", "LOG2"] {
        let (s, d) = (
            config_dir.join(format!("{name}.{ext}")),
            tmp.join(format!("{name}.{ext}")),
        );
        if copy_shared(&s, &d).is_ok() {
            logs.push(d);
        }
    }
    match load_app_key(&dst, false) {
        Ok(k) => Ok(k),
        Err(e) if !logs.is_empty() => {
            // A log that doesn't match the hive can make the load fail: try the bare hive.
            for l in &logs {
                let _ = fs::remove_file(l);
            }
            copy_shared(&src, &dst).with_context(|| format!("copying {}", src.display()))?;
            load_app_key(&dst, false)
                .with_context(|| format!("also failed with the .LOG files: {e:#}"))
        }
        Err(e) => Err(e),
    }
}

/// `RegLoadAppKeyW`: load a hive file privately (no privileges needed). A missing file is
/// created as an empty hive (used by the tests).
fn load_app_key(path: &Path, writable: bool) -> Result<Key> {
    use windows::Win32::System::Registry::{HKEY, KEY_ALL_ACCESS, KEY_READ, RegLoadAppKeyW};
    use windows::core::PCWSTR;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut h = HKEY(std::ptr::null_mut());
    let access = if writable { KEY_ALL_ACCESS } else { KEY_READ };
    // SAFETY: `wide` is NUL-terminated and outlives the call; `h` is a valid out-pointer.
    let rc = unsafe { RegLoadAppKeyW(PCWSTR(wide.as_ptr()), &mut h, access.0, 0, None) };
    rc.ok()
        .with_context(|| format!("RegLoadAppKeyW({})", path.display()))?;
    // SAFETY: on success `h` is an open key handle we own; Key closes it on drop.
    Ok(unsafe { Key::from_raw(h.0) })
}

/// `ControlSet00N` from `Select\Current` (fallback `Default`, then `ControlSet001`).
fn resolve_control_set(system: &Key) -> String {
    let select = system.open("Select").ok();
    let get = |n: &str| select.as_ref().and_then(|k| k.get_u32(n).ok());
    control_set_name(get("Current"), get("Default"))
}

fn control_set_name(current: Option<u32>, default: Option<u32>) -> String {
    let n = current
        .filter(|&n| n > 0)
        .or(default.filter(|&n| n > 0))
        .unwrap_or(1);
    format!("ControlSet{n:03}")
}

// ---- value conversion ----------------------------------------------------------------------

fn utf16_units(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

/// REG_SZ: up to the first NUL.
fn reg_sz(data: &[u8]) -> String {
    let u = utf16_units(data);
    let end = u.iter().position(|&c| c == 0).unwrap_or(u.len());
    String::from_utf16_lossy(&u[..end])
}

/// REG_MULTI_SZ: split on NUL, dropping only the trailing terminators, so empty entries in
/// the middle survive (PendingFileRenameOperations uses `src\0\0` for "delete src").
fn parse_multi_sz(data: &[u8]) -> Vec<String> {
    let u = utf16_units(data);
    let mut parts: Vec<String> = u.split(|&c| c == 0).map(String::from_utf16_lossy).collect();
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    parts
}

fn hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Registry value → JSON per the `RegistryValues` contract.
fn reg_value_json(ty: Type, data: &[u8]) -> Json {
    match ty {
        Type::U32 if data.len() == 4 => {
            json!(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        }
        Type::U64 if data.len() == 8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(data);
            json!(u64::from_le_bytes(b))
        }
        Type::String | Type::ExpandString => json!(reg_sz(data)),
        Type::MultiString => json!(parse_multi_sz(data)),
        _ => json!(hex(data)),
    }
}

fn read_values(key: &Key) -> RegistryValues {
    let mut m = RegistryValues::new();
    if let Ok(it) = key.values() {
        for (name, v) in it {
            let name = if name.is_empty() {
                "(Default)".to_string()
            } else {
                name
            };
            m.insert(name, reg_value_json(v.ty(), &v));
        }
    }
    m
}

fn subkeys(key: &Key) -> Vec<String> {
    key.keys().map(|it| it.collect()).unwrap_or_default()
}

/// Value as text: strings as is, numbers in decimal, arrays joined with spaces.
fn text(v: &RegistryValues, name: &str) -> Option<String> {
    match v.get(name)? {
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        Json::Array(a) => Some(
            a.iter()
                .filter_map(Json::as_str)
                .collect::<Vec<_>>()
                .join(" "),
        ),
        _ => None,
    }
}

fn num(v: &RegistryValues, name: &str) -> Option<u64> {
    v.get(name)?.as_u64()
}

/// Values of every key below `key` (itself included), up to `depth` levels, keyed by
/// `label\sub\...`; at most `*budget` keys.
fn dump_tree(
    key: &Key,
    label: &str,
    depth: usize,
    out: &mut BTreeMap<String, RegistryValues>,
    budget: &mut usize,
) {
    if *budget == 0 {
        return;
    }
    *budget -= 1;
    out.insert(label.to_string(), read_values(key));
    if depth == 0 {
        return;
    }
    for name in subkeys(key) {
        if let Ok(sub) = key.open(&name) {
            dump_tree(&sub, &format!(r"{label}\{name}"), depth - 1, out, budget);
        }
    }
}

fn user_sids() -> Vec<String> {
    subkeys(windows_registry::USERS)
        .into_iter()
        .filter(|s| !s.ends_with("_Classes"))
        .collect()
}

// ---- the typed registry files -----------------------------------------------------------------

const UNINSTALL: &str = r"Microsoft\Windows\CurrentVersion\Uninstall";
const UNINSTALL_32: &str = r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
const CURRENT_VERSION: &str = r"Microsoft\Windows NT\CurrentVersion";
/// Values never written to CurrentVersion.json (encoded product key).
const CURRENT_VERSION_EXCLUDED: &[&str] = &["DigitalProductId", "DigitalProductId4"];
const RUN_KEYS_HKLM: &[&str] = &[
    r"Microsoft\Windows\CurrentVersion\Run",
    r"Microsoft\Windows\CurrentVersion\RunOnce",
    r"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
];
const RUN_KEYS_USER: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
];

fn write_values(
    ctx: &Ctx,
    r: &mut CollectorReport,
    rel: &str,
    what: &str,
    values: Option<RegistryValues>,
) {
    match values {
        None => r.note(format!("{what}: key not found, {rel} not written")),
        Some(v) => {
            if let Err(e) = ctx.write_json(rel, &v) {
                r.warn(format!("{rel}: {e:#}"));
            }
        }
    }
}

/// BIOS: live `HARDWARE\DESCRIPTION\System\BIOS`; offline `SYSTEM\HardwareConfig\<LastConfig>`;
/// both topped up from `<ControlSet>\Control\SystemInformation`.
fn bios_values(roots: &Roots) -> Option<RegistryValues> {
    let mut v = RegistryValues::new();
    if roots.live
        && let Ok(k) = windows_registry::LOCAL_MACHINE.open(r"HARDWARE\DESCRIPTION\System\BIOS")
    {
        v.extend(read_values(&k));
    }
    if v.is_empty()
        && let Some(hc) = roots.sys("HardwareConfig")
    {
        let last = hc.get_string("LastConfig").ok();
        let cfg = last
            .and_then(|id| hc.open(&id).ok())
            .or_else(|| hc.open("Current").ok());
        if let Some(cfg) = cfg {
            v.extend(read_values(&cfg));
        }
    }
    if let Some(si) = roots.cs_key(r"Control\SystemInformation") {
        for (k, val) in read_values(&si) {
            v.entry(k).or_insert(val);
        }
    }
    (!v.is_empty()).then_some(v)
}

fn os_version(roots: &Roots) -> Option<RegistryValues> {
    let mut v = read_values(&roots.sw(CURRENT_VERSION)?);
    for x in CURRENT_VERSION_EXCLUDED {
        v.remove(*x);
    }
    Some(v)
}

fn computer_name(roots: &Roots) -> Option<RegistryValues> {
    let mut v = RegistryValues::new();
    let mut take = |key: Option<Key>, names: &[(&str, &str)]| {
        if let Some(k) = key {
            let vals = read_values(&k);
            for (from, to) in names {
                if let Some(x) = vals.get(*from) {
                    v.insert((*to).to_string(), x.clone());
                }
            }
        }
    };
    take(
        roots.cs_key(r"Control\ComputerName\ComputerName"),
        &[("ComputerName", "ComputerName")],
    );
    if roots.live {
        take(
            roots.cs_key(r"Control\ComputerName\ActiveComputerName"),
            &[("ComputerName", "ActiveComputerName")],
        );
    }
    take(
        roots.cs_key(r"Services\Tcpip\Parameters"),
        &[
            ("Hostname", "Hostname"),
            ("Domain", "Domain"),
            ("NV Hostname", "NV Hostname"),
            ("NV Domain", "NV Domain"),
        ],
    );
    (!v.is_empty()).then_some(v)
}

fn wer_tree(roots: &Roots) -> BTreeMap<String, RegistryValues> {
    let mut out = BTreeMap::new();
    let mut budget = 300;
    for (path, depth) in [
        (r"Microsoft\Windows\Windows Error Reporting", 3),
        (r"Policies\Microsoft\Windows\Windows Error Reporting", 3),
        (r"Microsoft\Windows NT\CurrentVersion\AeDebug", 0),
    ] {
        if let Some(k) = roots.sw(path) {
            dump_tree(
                &k,
                &format!(r"HKLM\SOFTWARE\{path}"),
                depth,
                &mut out,
                &mut budget,
            );
        }
    }
    out
}

fn run_keys(roots: &Roots) -> BTreeMap<String, RegistryValues> {
    let mut out = BTreeMap::new();
    for path in RUN_KEYS_HKLM {
        if let Some(k) = roots.sw(path) {
            out.insert(format!(r"HKLM\SOFTWARE\{path}"), read_values(&k));
        }
    }
    if roots.live {
        for sid in user_sids() {
            for path in RUN_KEYS_USER {
                if let Ok(k) = windows_registry::USERS.open(format!(r"{sid}\{path}")) {
                    out.insert(format!(r"HKU\{sid}\{path}"), read_values(&k));
                }
            }
        }
    }
    out
}

/// Pending-reboot indicators that are present (absent ones are not listed).
fn pending_reboot(roots: &Roots) -> Map<String, Json> {
    let mut m = Map::new();
    for (path, name) in [
        (
            r"Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            "RebootPending",
        ),
        (
            r"Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress",
            "RebootInProgress",
        ),
        (
            r"Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
            "PackagesPending",
        ),
        (
            r"Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
            "WindowsUpdateRebootRequired",
        ),
    ] {
        if roots.sw(path).is_some() {
            m.insert(name.into(), json!(true));
        }
    }
    if let Some(k) = roots.sw(r"Microsoft\Windows\CurrentVersion\WindowsUpdate\Services\Pending")
        && !subkeys(&k).is_empty()
    {
        m.insert("WindowsUpdateServicesPending".into(), json!(true));
    }
    if let Some(k) = roots.sw(r"Microsoft\Updates")
        && let Some(n) = num(&read_values(&k), "UpdateExeVolatile").filter(|&n| n != 0)
    {
        m.insert("UpdateExeVolatile".into(), json!(n));
    }
    if let Some(k) = roots.sw(r"Microsoft\ServerManager")
        && let Some(n) = num(&read_values(&k), "CurrentRebootAttempts")
    {
        m.insert("CurrentRebootAttempts".into(), json!(n));
    }
    if let Some(k) = roots.cs_key(r"Control\Session Manager") {
        let v = read_values(&k);
        for name in [
            "PendingFileRenameOperations",
            "PendingFileRenameOperations2",
        ] {
            if let Some(Json::Array(a)) = v.get(name)
                && !a.is_empty()
            {
                m.insert(name.into(), Json::Array(a.clone()));
            }
        }
    }
    if let Some(k) = roots.cs_key(r"Services\Netlogon") {
        let v = read_values(&k);
        for name in ["JoinDomain", "AvoidSpnSet"] {
            if v.contains_key(name) {
                m.insert(name.into(), json!(true));
            }
        }
    }
    if roots.live
        && let Some(names) = computer_name(roots)
        && let (Some(a), Some(p)) = (names.get("ActiveComputerName"), names.get("ComputerName"))
        && a != p
    {
        m.insert(
            "ComputerNameChange".into(),
            json!({ "active": a, "pending": p }),
        );
    }
    m
}

// ---- installed programs ------------------------------------------------------------------------

/// One Uninstall subkey → [`InstalledProgram`]; `None` without a DisplayName.
fn shape_program(v: &RegistryValues, scope: &str) -> Option<InstalledProgram> {
    let name = text(v, "DisplayName")?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let field = |n: &str| text(v, n).map(|s| s.trim().to_string()).unwrap_or_default();
    Some(InstalledProgram {
        name,
        version: field("DisplayVersion"),
        publisher: field("Publisher"),
        install_date: field("InstallDate"),
        scope: scope.to_string(),
    })
}

fn collect_uninstall(key: &Key, scope: &str, out: &mut Vec<InstalledProgram>) {
    for name in subkeys(key) {
        if let Ok(k) = key.open(&name)
            && let Some(p) = shape_program(&read_values(&k), scope)
        {
            out.push(p);
        }
    }
}

fn installed_programs(roots: &Roots) -> Vec<InstalledProgram> {
    let mut out = Vec::new();
    for (path, scope) in [(UNINSTALL, "HKLM64"), (UNINSTALL_32, "HKLM32")] {
        if let Some(k) = roots.sw(path) {
            collect_uninstall(&k, scope, &mut out);
        }
    }
    if roots.live {
        for sid in user_sids() {
            if let Ok(k) = windows_registry::USERS.open(format!(r"{sid}\Software\{UNINSTALL}")) {
                collect_uninstall(&k, &format!(r"HKU\{sid}"), &mut out);
            }
        }
    }
    out.sort_by(|a, b| {
        (a.name.to_lowercase(), &a.scope, &a.version).cmp(&(
            b.name.to_lowercase(),
            &b.scope,
            &b.version,
        ))
    });
    out.dedup();
    out
}

// ---- services ----------------------------------------------------------------------------------

/// A row of services.json: [`ServiceEntry`] plus extras (ignored by readers of the contract).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ServiceRecord {
    #[serde(flatten)]
    entry: ServiceEntry,
    /// `Group` (load order group), empty if none.
    #[serde(default)]
    group: String,
    /// Win32 exit code from the SCM (live only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<u32>,
}

fn kind_name(ty: u64) -> String {
    match ty {
        1 => "kernel_driver".into(),
        2 => "fs_driver".into(),
        t if t & 0x10 != 0 => "own_process".into(),
        t if t & 0x20 != 0 => "share_process".into(),
        t => format!("other:{t}"),
    }
}

fn start_name(start: Option<u64>) -> String {
    match start {
        Some(0) => "boot".into(),
        Some(1) => "system".into(),
        Some(2) => "auto".into(),
        Some(3) => "manual".into(),
        Some(4) => "disabled".into(),
        Some(n) => format!("other:{n}"),
        None => "other:none".into(),
    }
}

/// A `Services\<name>` key → record (no binary/state yet); `None` if it has no `Type`
/// (not a service, e.g. a leftover parameters key).
fn shape_service(name: &str, v: &RegistryValues) -> Option<ServiceRecord> {
    let ty = num(v, "Type")?;
    Some(ServiceRecord {
        entry: ServiceEntry {
            name: name.to_string(),
            display_name: text(v, "DisplayName").unwrap_or_default(),
            kind: kind_name(ty),
            start: start_name(num(v, "Start")),
            state: None,
            image_path: text(v, "ImagePath").unwrap_or_default(),
            binary: None,
            company: String::new(),
            file_version: String::new(),
            file_modified: String::new(),
        },
        group: text(v, "Group").unwrap_or_default(),
        exit_code: None,
    })
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

fn has_drive(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

/// `"C:\x y\a.exe" -k` / `C:\x\svchost.exe -k netsvcs` → the executable part.
fn strip_args(s: &str) -> String {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('"') {
        return rest.split('"').next().unwrap_or("").trim().to_string();
    }
    let lower = s.to_ascii_lowercase();
    let mut cut = None;
    for ext in [".exe", ".sys", ".dll"] {
        let mut from = 0;
        while let Some(i) = lower[from..].find(ext) {
            let end = from + i + ext.len();
            if lower[end..].chars().next().is_none_or(char::is_whitespace) {
                cut = Some(cut.map_or(end, |c: usize| c.min(end)));
                break;
            }
            from = end;
        }
    }
    match cut {
        Some(end) => s[..end].to_string(),
        None => s.to_string(),
    }
}

/// Expand the `%VAR%`s that appear in ImagePaths, relative to the target.
fn expand_vars(s: &str, windows_dir: &Path, root: &Path) -> String {
    let root_s = root.to_string_lossy();
    let root_s = root_s.trim_end_matches('\\');
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(j) = after.find('%') else {
            out.push_str(&rest[i..]);
            rest = "";
            break;
        };
        let var = &after[..j];
        let rep = match var.to_ascii_lowercase().as_str() {
            "systemroot" | "windir" => Some(windows_dir.to_string_lossy().into_owned()),
            "systemdrive" => Some(root_s.to_string()),
            "programfiles" | "programw6432" => Some(format!(r"{root_s}\Program Files")),
            "programfiles(x86)" => Some(format!(r"{root_s}\Program Files (x86)")),
            "programdata" => Some(format!(r"{root_s}\ProgramData")),
            "commonprogramfiles" => Some(format!(r"{root_s}\Program Files\Common Files")),
            _ => None,
        };
        match rep {
            Some(r) => out.push_str(&r),
            None => {
                out.push('%');
                out.push_str(var);
                out.push('%');
            }
        }
        rest = &after[j + 1..];
    }
    out.push_str(rest);
    out
}

/// Where the binary of a service/driver may be on the target, best guess first.
fn image_path_candidates(
    image: &str,
    name: &str,
    ty: u64,
    windows_dir: &Path,
    root: &Path,
    offline: bool,
) -> Vec<PathBuf> {
    let p = strip_args(image);
    if p.is_empty() {
        // Drivers without ImagePath load from System32\drivers\<name>.sys.
        return if ty == 1 || ty == 2 {
            vec![
                windows_dir
                    .join(r"System32\drivers")
                    .join(format!("{name}.sys")),
            ]
        } else {
            Vec::new()
        };
    }
    let p = expand_vars(&p, windows_dir, root);
    if let Some(rest) = strip_prefix_ci(&p, r"\SystemRoot\") {
        return vec![windows_dir.join(rest)];
    }
    let p = strip_prefix_ci(&p, r"\??\")
        .or_else(|| strip_prefix_ci(&p, r"\\?\"))
        .unwrap_or(&p);
    if has_drive(p) {
        let mut v = Vec::new();
        // Offline the install's own drive letter is unknown (WinRE re-letters drives):
        // try the path below the target root first.
        if offline && p.as_bytes().get(2) == Some(&b'\\') && p.len() > 3 {
            v.push(root.join(&p[3..]));
        }
        v.push(PathBuf::from(p));
        v
    } else if let Some(rest) = p.strip_prefix('\\') {
        vec![root.join(rest)]
    } else {
        vec![windows_dir.join(p)]
    }
}

/// CompanyName and the fixed FileVersion (`a.b.c.d`) from the version resource.
fn file_version_info(path: &Path) -> (String, String) {
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
    };
    use windows::core::PCWSTR;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut company, mut version) = (String::new(), String::new());
    // SAFETY: all pointers come from live buffers; VerQueryValueW returns pointers into `buf`
    // with the length it reports, which we read (unaligned-safe) while `buf` is alive.
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None);
        if size == 0 {
            return (company, version);
        }
        let mut buf = vec![0u32; (size as usize).div_ceil(4)];
        if GetFileVersionInfoW(PCWSTR(wide.as_ptr()), None, size, buf.as_mut_ptr().cast()).is_err()
        {
            return (company, version);
        }
        let block = buf.as_ptr().cast::<core::ffi::c_void>();
        let query = |sub: &str| -> Option<(*const u8, usize)> {
            let w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
            let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut len = 0u32;
            let ok = VerQueryValueW(block, PCWSTR(w.as_ptr()), &mut p, &mut len).as_bool();
            (ok && !p.is_null() && len > 0).then_some((p as *const u8, len as usize))
        };
        if let Some((p, len)) = query("\\")
            && len >= size_of::<VS_FIXEDFILEINFO>()
        {
            let fi = std::ptr::read_unaligned(p.cast::<VS_FIXEDFILEINFO>());
            version = format!(
                "{}.{}.{}.{}",
                fi.dwFileVersionMS >> 16,
                fi.dwFileVersionMS & 0xffff,
                fi.dwFileVersionLS >> 16,
                fi.dwFileVersionLS & 0xffff
            );
        }
        let mut langs: Vec<(u16, u16)> = Vec::new();
        if let Some((p, len)) = query("\\VarFileInfo\\Translation") {
            let bytes = std::slice::from_raw_parts(p, len);
            for c in bytes.as_chunks::<4>().0 {
                langs.push((
                    u16::from_le_bytes([c[0], c[1]]),
                    u16::from_le_bytes([c[2], c[3]]),
                ));
            }
        }
        langs.extend([(0x0409, 0x04b0), (0x0409, 0x04e4), (0x0000, 0x04b0)]);
        for (lang, cp) in langs {
            // Length is in characters for string values.
            if let Some((p, chars)) = query(&format!(
                "\\StringFileInfo\\{lang:04x}{cp:04x}\\CompanyName"
            )) {
                let bytes = std::slice::from_raw_parts(p, chars * 2);
                let s = reg_sz(bytes).trim().to_string();
                if !s.is_empty() {
                    company = s;
                    break;
                }
            }
        }
    }
    (company, version)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ScmInfo {
    display_name: String,
    state: Option<String>,
    exit_code: Option<u32>,
}

/// lower-case service name → SCM info.
type ScmMap = HashMap<String, ScmInfo>;

/// Rows of the `Win32_Service`/`Win32_SystemDriver` JSON arrays → [`ScmMap`] entries.
fn parse_scm(rows: &Json, into: &mut ScmMap) {
    for row in rows.as_array().into_iter().flatten() {
        let Some(name) = row.get("Name").and_then(Json::as_str) else {
            continue;
        };
        let state = row
            .get("State")
            .and_then(Json::as_str)
            .map(|s| s.trim().to_ascii_lowercase().replace(' ', "_"));
        into.insert(
            name.to_ascii_lowercase(),
            ScmInfo {
                display_name: row
                    .get("DisplayName")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .to_string(),
                state,
                exit_code: row
                    .get("ExitCode")
                    .and_then(Json::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
            },
        );
    }
}

/// Live only: services and drivers from the SCM (via CIM) → `system/cim/Win32_Service.json`,
/// `system/cim/Win32_SystemDriver.json`, and the state map for services.json.
fn query_scm(ctx: &Ctx) -> (ScmMap, Vec<String>) {
    let classes = ["Win32_Service", "Win32_SystemDriver"];
    let notes = Mutex::new(Vec::new());
    par_for_each(&classes, 2, |class| {
        let script = format!(
            "Get-CimInstance -ClassName {class} | Select-Object Name, DisplayName, State, \
             StartMode, PathName, ExitCode, ServiceSpecificExitCode, ProcessId, StartName, Status"
        );
        if let Err(e) = ctx.powershell_json(&cim_path(class), &script, Duration::from_secs(120)) {
            notes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{class}: {e:#} (services.json has no state)"));
        }
    });
    let mut map = ScmMap::new();
    for class in classes {
        if let Ok(text) = fs::read_to_string(staged(ctx, &cim_path(class)))
            && let Ok(rows) = serde_json::from_str::<Json>(&text)
        {
            parse_scm(&rows, &mut map);
        }
    }
    (
        map,
        notes.into_inner().unwrap_or_else(PoisonError::into_inner),
    )
}

fn services(
    ctx: &Ctx,
    roots: &Roots,
    scm: &ScmMap,
    windows_dir: &Path,
    root: &Path,
) -> Vec<ServiceRecord> {
    let Some(svcs) = roots.cs_key("Services") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in subkeys(&svcs) {
        if ctx.is_cancelled() {
            break;
        }
        let Ok(k) = svcs.open(&name) else { continue };
        let values = read_values(&k);
        let Some(mut rec) = shape_service(&name, &values) else {
            continue;
        };
        let ty = num(&values, "Type").unwrap_or(0);
        let found = image_path_candidates(
            &rec.entry.image_path,
            &name,
            ty,
            windows_dir,
            root,
            !roots.live,
        )
        .into_iter()
        .find(|p| p.is_file());
        if let Some(bin) = found {
            let (company, version) = file_version_info(&bin);
            rec.entry.company = company;
            rec.entry.file_version = version;
            rec.entry.file_modified = fs::metadata(&bin)
                .and_then(|m| m.modified())
                .map(ctx::rfc3339)
                .unwrap_or_default();
            rec.entry.binary = Some(bin.to_string_lossy().into_owned());
        }
        if let Some(s) = scm.get(&name.to_ascii_lowercase()) {
            rec.entry.state = s.state.clone();
            rec.exit_code = s.exit_code;
            if !s.display_name.is_empty()
                && (rec.entry.display_name.is_empty() || rec.entry.display_name.starts_with('@'))
            {
                rec.entry.display_name = s.display_name.clone();
            }
        }
        out.push(rec);
    }
    out
}

/// Everything read through `roots`: the typed registry JSON, services.json,
/// installed_programs.json and pending_reboot.json.
fn write_registry_files(
    ctx: &Ctx,
    roots: &Roots,
    scm: &ScmMap,
    windows_dir: &Path,
    root: &Path,
    r: &mut CollectorReport,
) {
    let cs_values = |rel: &str| roots.cs_key(rel).map(|k| read_values(&k));
    write_values(
        ctx,
        r,
        REG_CRASH_CONTROL_JSON,
        "CrashControl",
        cs_values(r"Control\CrashControl"),
    );
    write_values(
        ctx,
        r,
        REG_MEMORY_MANAGEMENT_JSON,
        "Memory Management",
        cs_values(r"Control\Session Manager\Memory Management"),
    );
    write_values(
        ctx,
        r,
        REG_GRAPHICS_DRIVERS_JSON,
        "GraphicsDrivers",
        cs_values(r"Control\GraphicsDrivers"),
    );
    write_values(
        ctx,
        r,
        REG_SESSION_MANAGER_JSON,
        "Session Manager",
        cs_values(r"Control\Session Manager"),
    );
    write_values(ctx, r, REG_BIOS_JSON, "BIOS", bios_values(roots));
    write_values(
        ctx,
        r,
        REG_COMPUTER_NAME_JSON,
        "ComputerName",
        computer_name(roots),
    );
    if roots.software.is_some() {
        write_values(
            ctx,
            r,
            REG_OS_VERSION_JSON,
            "CurrentVersion",
            os_version(roots),
        );
        for (rel, tree) in [
            (REG_WER_JSON, wer_tree(roots)),
            (REG_RUN_JSON, run_keys(roots)),
        ] {
            if let Err(e) = ctx.write_json(rel, &tree) {
                r.warn(format!("{rel}: {e:#}"));
            }
        }
        let programs = installed_programs(roots);
        r.note(format!("{} installed programs", programs.len()));
        if let Err(e) = ctx.write_json(INSTALLED_PROGRAMS_JSON, &programs) {
            r.warn(format!("{INSTALLED_PROGRAMS_JSON}: {e:#}"));
        }
    }
    if let Err(e) = ctx.write_json(PENDING_REBOOT_JSON, &pending_reboot(roots)) {
        r.warn(format!("{PENDING_REBOOT_JSON}: {e:#}"));
    }
    let svcs = services(ctx, roots, scm, windows_dir, root);
    if svcs.is_empty() {
        r.warn("no services found in the registry");
    } else {
        r.note(format!(
            "{} services/drivers ({} with a binary found)",
            svcs.len(),
            svcs.iter().filter(|s| s.entry.binary.is_some()).count()
        ));
        if let Err(e) = ctx.write_json(SERVICES_JSON, &svcs) {
            r.warn(format!("{SERVICES_JSON}: {e:#}"));
        }
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    norm(a) == norm(b)
}

/// Live roots, or the offline hive copies. Offline failures are warnings; if the "offline"
/// target is actually the running Windows (`--offline C:` on a live system, whose hives are
/// locked), the live registry is read instead.
fn open_roots(ctx: &Ctx, r: &mut CollectorReport) -> Option<Roots> {
    if !ctx.target.is_offline() {
        return match Roots::live() {
            Ok(x) => Some(x),
            Err(e) => {
                r.warn(format!("{e:#}"));
                None
            }
        };
    }
    let config = ctx.target.system32().join("config");
    match Roots::offline(&config, &staged(ctx, HIVE_TMP_DIR)) {
        Ok((roots, warnings)) => {
            for w in warnings {
                r.warn(w);
            }
            r.note(format!("offline hives loaded, control set {}", roots.cs));
            Some(roots)
        }
        Err(e) => {
            r.warn(format!("offline registry hives not read: {e:#}"));
            if same_dir(&ctx.target.windows_dir(), &ctx.host_windows_dir) {
                r.note("the offline target is the running Windows: read the live registry instead");
                Roots::live().ok()
            } else {
                None
            }
        }
    }
}

struct Registry;

impl Collector for Registry {
    fn name(&self) -> &'static str {
        "Registry and services"
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(300)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let windows_dir = ctx.target.windows_dir();
        let root = ctx.target.root();
        thread::scope(|s| {
            // SCM states via PowerShell (live only) while the registry is read.
            let scm_thread = if ctx.target.is_offline() {
                None
            } else {
                thread::Builder::new()
                    .name("collector:sysinfo-scm".into())
                    .spawn_scoped(s, || query_scm(ctx))
                    .ok()
            };
            let Some(mut roots) = open_roots(ctx, &mut r) else {
                return;
            };
            let (scm, notes) = scm_thread.and_then(|h| h.join().ok()).unwrap_or_default();
            for n in notes {
                r.note(n);
            }
            write_registry_files(ctx, &roots, &scm, &windows_dir, &root, &mut r);
            if let Err(e) = roots.release() {
                r.warn(format!("could not delete the temp hive copies: {e}"));
            }
        });
        Ok(r)
    }
}

// =============================================================================================
// DISM (offline)
// =============================================================================================

/// `M/D/YYYY ...` (DISM `/English`) → `YYYY-MM-DD`.
fn us_date_to_iso(s: &str) -> Option<String> {
    let date = s.split_whitespace().next()?;
    let mut it = date.split('/');
    let (m, d, y) = (it.next()?, it.next()?, it.next()?);
    let (m, d, y): (u32, u32, u32) = (m.parse().ok()?, d.parse().ok()?, y.parse().ok()?);
    ((1..=12).contains(&m) && (1..=31).contains(&d) && y >= 1990)
        .then(|| format!("{y:04}-{m:02}-{d:02}"))
}

fn kb_of(identity: &str) -> String {
    let upper = identity.to_ascii_uppercase();
    let mut from = 0;
    while let Some(i) = upper[from..].find("KB") {
        let start = from + i + 2;
        let digits: String = upper[start..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if digits.len() >= 6 {
            return format!("KB{digits}");
        }
        from = start;
    }
    String::new()
}

/// `dism /English /get-packages` list output → hotfixes.json rows.
fn parse_dism_packages(text: &str) -> Vec<Json> {
    let mut rows: Vec<Map<String, Json>> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" : ") else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        match k {
            "Package Identity" => {
                let mut m = Map::new();
                m.insert("HotFixID".into(), json!(kb_of(v)));
                m.insert("Description".into(), json!(""));
                m.insert("InstalledOn".into(), json!(""));
                m.insert("InstalledBy".into(), json!(""));
                m.insert("Caption".into(), json!(""));
                m.insert("PackageIdentity".into(), json!(v));
                rows.push(m);
            }
            "State" => {
                if let Some(m) = rows.last_mut() {
                    m.insert("State".into(), json!(v));
                }
            }
            "Release Type" => {
                if let Some(m) = rows.last_mut() {
                    m.insert("ReleaseType".into(), json!(v));
                    m.insert("Description".into(), json!(v));
                }
            }
            "Install Time" => {
                if let Some(m) = rows.last_mut() {
                    m.insert("InstallTime".into(), json!(v));
                    m.insert(
                        "InstalledOn".into(),
                        json!(us_date_to_iso(v).unwrap_or_else(|| v.to_string())),
                    );
                }
            }
            _ => {}
        }
    }
    rows.into_iter().map(Json::Object).collect()
}

struct DismOffline;

impl Collector for DismOffline {
    fn name(&self) -> &'static str {
        "DISM offline image"
    }
    fn applies(&self, ctx: &Ctx) -> Applicability {
        if ctx.target.is_offline() {
            Applicability::Yes
        } else {
            Applicability::Skip("offline only (live uses Get-HotFix)".into())
        }
    }
    fn budget(&self) -> Duration {
        Duration::from_secs(16 * 60)
    }
    fn slow(&self) -> bool {
        true
    }
    fn run(&self, ctx: &Ctx) -> Result<CollectorReport> {
        let mut r = CollectorReport::default();
        let image = format!("/image:{}", ctx.target.root().display());
        let pk = ctx.run_cmd_to_file(
            DISM_PACKAGES_TXT,
            "dism",
            &["/English", &image, "/get-packages"],
            Duration::from_secs(600),
        );
        match pk {
            Ok(o) if o.success() => {
                let rows = parse_dism_packages(&o.stdout);
                r.note(format!("dism: {} packages", rows.len()));
                ctx.write_json(HOTFIXES_JSON, &rows)?;
            }
            Ok(o) if o.timed_out => r.warn("dism /get-packages timed out after 600s"),
            Ok(o) => r.warn(format!(
                "dism /get-packages: exit {:?}: {}",
                o.status,
                summary_line(&o)
            )),
            Err(e) => r.warn(format!("dism not available: {e:#}")),
        }
        if ctx.is_cancelled() {
            return Ok(r);
        }
        match ctx.run_cmd_to_file(
            DISM_DRIVERS_TXT,
            "dism",
            &["/English", &image, "/get-drivers"],
            Duration::from_secs(300),
        ) {
            Ok(o) if o.success() => {}
            Ok(o) => r.warn(format!(
                "dism /get-drivers: exit {:?}{}: {}",
                o.status,
                if o.timed_out { " (timed out)" } else { "" },
                summary_line(&o)
            )),
            Err(e) => r.warn(format!("dism not available: {e:#}")),
        }
        Ok(r)
    }
}

// =============================================================================================
// Tests
// =============================================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::tests::test_ctx;

    fn utf16z(parts: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        for p in parts {
            for u in p.encode_utf16() {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v.extend_from_slice(&[0, 0]);
        }
        v
    }

    #[test]
    fn value_conversion() {
        assert_eq!(reg_value_json(Type::U32, &7u32.to_le_bytes()), json!(7));
        assert_eq!(
            reg_value_json(Type::U64, &(1u64 << 40).to_le_bytes()),
            json!(1u64 << 40)
        );
        assert_eq!(
            reg_value_json(Type::String, &utf16z(&[r"%SystemRoot%\MEMORY.DMP"])),
            json!(r"%SystemRoot%\MEMORY.DMP")
        );
        assert_eq!(
            reg_value_json(Type::ExpandString, &utf16z(&["a"])),
            json!("a")
        );
        // Garbage after the terminator is ignored.
        let mut sz = utf16z(&["abc"]);
        sz.extend_from_slice(&[b'x', 0]);
        assert_eq!(reg_value_json(Type::String, &sz), json!("abc"));
        assert_eq!(
            reg_value_json(Type::Bytes, &[0xde, 0xad, 0x01]),
            json!("dead01")
        );
        assert_eq!(reg_value_json(Type::Other(0), &[]), json!(""));
        // Wrong-length DWORD → hex, not a bogus number.
        assert_eq!(reg_value_json(Type::U32, &[1, 2]), json!("0102"));
    }

    #[test]
    fn multi_sz_paging_files_and_pfro() {
        // PagingFiles: one entry, double-NUL terminated.
        let mut pf = utf16z(&[r"C:\pagefile.sys 0 0"]);
        pf.extend_from_slice(&[0, 0]);
        assert_eq!(parse_multi_sz(&pf), vec![r"C:\pagefile.sys 0 0"]);
        assert_eq!(
            reg_value_json(Type::MultiString, &pf),
            json!([r"C:\pagefile.sys 0 0"])
        );
        let mut two = utf16z(&[r"?:\pagefile.sys", r"D:\pagefile.sys 1024 4096"]);
        two.extend_from_slice(&[0, 0]);
        assert_eq!(parse_multi_sz(&two).len(), 2);
        // Missing final terminator is tolerated.
        assert_eq!(parse_multi_sz(&utf16z(&["x"])[..2]), vec!["x"]);
        // Empty list.
        assert!(parse_multi_sz(&[0, 0]).is_empty());
        assert!(parse_multi_sz(&[]).is_empty());
        // PendingFileRenameOperations keeps the empty "delete" targets between pairs.
        let mut pfro = utf16z(&[r"\??\C:\a.tmp", "", r"\??\C:\b.new", r"!\??\C:\b.sys"]);
        pfro.extend_from_slice(&[0, 0]);
        assert_eq!(
            parse_multi_sz(&pfro),
            vec![r"\??\C:\a.tmp", "", r"\??\C:\b.new", r"!\??\C:\b.sys"]
        );
    }

    #[test]
    fn control_set_resolution() {
        assert_eq!(control_set_name(Some(2), Some(1)), "ControlSet002");
        assert_eq!(control_set_name(None, Some(3)), "ControlSet003");
        assert_eq!(control_set_name(Some(0), None), "ControlSet001");
        assert_eq!(control_set_name(None, None), "ControlSet001");
    }

    #[test]
    fn program_shaping() {
        let mut v = RegistryValues::new();
        assert!(shape_program(&v, "HKLM64").is_none());
        v.insert("DisplayName".into(), json!("  "));
        assert!(shape_program(&v, "HKLM64").is_none());
        v.insert(
            "DisplayName".into(),
            json!("NVIDIA Graphics Driver 560.94 "),
        );
        v.insert("DisplayVersion".into(), json!("560.94"));
        v.insert("Publisher".into(), json!("NVIDIA Corporation"));
        v.insert("InstallDate".into(), json!(20261201u32));
        let p = shape_program(&v, "HKLM32").unwrap();
        assert_eq!(
            p,
            InstalledProgram {
                name: "NVIDIA Graphics Driver 560.94".into(),
                version: "560.94".into(),
                publisher: "NVIDIA Corporation".into(),
                install_date: "20261201".into(),
                scope: "HKLM32".into(),
            }
        );
    }

    #[test]
    fn service_shaping_and_contract() {
        let mut v = RegistryValues::new();
        assert!(shape_service("x", &v).is_none(), "no Type ⇒ not a service");
        v.insert("Type".into(), json!(1));
        v.insert("Start".into(), json!(0));
        v.insert(
            "ImagePath".into(),
            json!(r"\SystemRoot\System32\drivers\disk.sys"),
        );
        v.insert("Group".into(), json!("SCSI Class"));
        let mut s = shape_service("disk", &v).unwrap();
        assert_eq!(
            (s.entry.kind.as_str(), s.entry.start.as_str()),
            ("kernel_driver", "boot")
        );
        assert_eq!(s.group, "SCSI Class");
        assert_eq!(kind_name(2), "fs_driver");
        assert_eq!(kind_name(0x110), "own_process");
        assert_eq!(kind_name(0x60), "share_process");
        assert_eq!(kind_name(4), "other:4");
        assert_eq!(start_name(Some(4)), "disabled");
        assert_eq!(start_name(Some(9)), "other:9");
        // services.json rows (with extras) must deserialize as the contract's ServiceEntry.
        s.exit_code = Some(1077);
        let text = serde_json::to_string(&vec![s.clone()]).unwrap();
        let back: Vec<ServiceEntry> = serde_json::from_str(&text).unwrap();
        assert_eq!(back[0], s.entry);
        let full: Vec<ServiceRecord> = serde_json::from_str(&text).unwrap();
        assert_eq!(full[0], s);
    }

    #[test]
    fn image_paths() {
        let win = Path::new(r"E:\Windows");
        let root = Path::new(r"E:\");
        let c =
            |img: &str, ty: u64, off: bool| image_path_candidates(img, "svc", ty, win, root, off);
        assert_eq!(
            c(r"\SystemRoot\System32\drivers\disk.sys", 1, true),
            vec![PathBuf::from(r"E:\Windows\System32\drivers\disk.sys")]
        );
        assert_eq!(
            c(r"System32\DRIVERS\nvlddmkm.sys", 1, true),
            vec![PathBuf::from(r"E:\Windows\System32\DRIVERS\nvlddmkm.sys")]
        );
        assert_eq!(
            c("", 1, true),
            vec![PathBuf::from(r"E:\Windows\System32\drivers\svc.sys")]
        );
        assert!(c("", 0x10, true).is_empty());
        assert_eq!(
            c(
                r"%SystemRoot%\system32\svchost.exe -k netsvcs -p",
                0x20,
                false
            ),
            vec![PathBuf::from(r"E:\Windows\system32\svchost.exe")]
        );
        assert_eq!(
            c(r#""C:\Program Files\Vendor App\svc.exe" --run"#, 0x10, true),
            vec![
                PathBuf::from(r"E:\Program Files\Vendor App\svc.exe"),
                PathBuf::from(r"C:\Program Files\Vendor App\svc.exe")
            ]
        );
        assert_eq!(
            c(r"\??\C:\Drivers\x.sys", 1, false),
            vec![PathBuf::from(r"C:\Drivers\x.sys")]
        );
        assert_eq!(
            c(r"C:\Program Files\x y\a.exe /arg", 0x10, false),
            vec![PathBuf::from(r"C:\Program Files\x y\a.exe")]
        );
        assert_eq!(strip_args(r"C:\a.sysfoo\b.sys"), r"C:\a.sysfoo\b.sys");
        assert_eq!(
            expand_vars("%ProgramFiles%\\x %unknown%", win, root),
            r"E:\Program Files\x %unknown%"
        );
        assert_eq!(expand_vars("50%", win, root), "50%");
    }

    #[test]
    fn version_info_of_a_system_file() {
        let k32 = crate::target::host_system32().join("kernel32.dll");
        let (company, version) = file_version_info(&k32);
        assert!(company.contains("Microsoft"), "{company}");
        assert!(
            version.starts_with("10.") || version.starts_with("6."),
            "{version}"
        );
        assert_eq!(
            file_version_info(Path::new(r"C:\does\not\exist.sys")),
            (String::new(), String::new())
        );
    }

    #[test]
    fn scm_parsing() {
        let rows = json!([
            {"Name": "WinDefend", "DisplayName": "Microsoft Defender Antivirus Service", "State": "Running", "ExitCode": 0},
            {"Name": "Foo", "DisplayName": "Foo", "State": "Stop Pending", "ExitCode": 1077},
            {"DisplayName": "no name"}
        ]);
        let mut m = ScmMap::new();
        parse_scm(&rows, &mut m);
        assert_eq!(m.len(), 2);
        assert_eq!(m["windefend"].state.as_deref(), Some("running"));
        assert_eq!(m["foo"].state.as_deref(), Some("stop_pending"));
        assert_eq!(m["foo"].exit_code, Some(1077));
    }

    #[test]
    fn dism_packages() {
        let text = "Deployment Image Servicing and Management tool\nVersion: 10.0.26100.1\n\n\
            Image Version: 10.0.26100.2033\n\nPackages listing:\n\n\
            Package Identity : Package_for_KB5043080~31bf3856ad364e35~amd64~~26100.1742.1.10\n\
            State : Installed\nRelease Type : Security Update\nInstall Time : 9/26/2024 11:43 PM\n\n\
            Package Identity : Microsoft-Windows-FodMetadata-Package~31bf3856ad364e35~amd64~~10.0.26100.1\n\
            State : Installed\nRelease Type : Feature Pack\nInstall Time : 4/1/2024 9:04 AM\n\n\
            The operation completed successfully.\n";
        let rows = parse_dism_packages(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["HotFixID"], "KB5043080");
        assert_eq!(rows[0]["InstalledOn"], "2024-09-26");
        assert_eq!(rows[0]["Description"], "Security Update");
        assert_eq!(rows[0]["State"], "Installed");
        assert_eq!(rows[1]["HotFixID"], "");
        assert_eq!(rows[1]["InstallTime"], "4/1/2024 9:04 AM");
        assert_eq!(us_date_to_iso("26.09.2024"), None);
    }

    #[test]
    fn summary_line_prefers_errors() {
        let out = CmdOutput {
            status: Some(740),
            stdout: "Deployment Image Servicing and Management tool\nVersion: 10\n\nError: 740\n\nElevated permissions are required.\n".into(),
            stderr: String::new(),
            timed_out: false,
            duration: Duration::ZERO,
        };
        assert_eq!(
            summary_line(&out),
            "Error: 740 Elevated permissions are required."
        );
        let ps = CmdOutput {
            status: Some(0),
            stdout: String::new(),
            stderr: "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">\
                <S S=\"Error\">Get-CimInstance : Not supported _x000D__x000A_</S>\
                <S S=\"Error\">At line:19 char:1 &amp; more_x000D__x000A_</S></Objs>"
                .into(),
            timed_out: false,
            duration: Duration::ZERO,
        };
        assert_eq!(summary_line(&ps), "Get-CimInstance : Not supported");
        assert_eq!(
            decode_clixml(&ps.stderr),
            "Get-CimInstance : Not supported \nAt line:19 char:1 & more\n"
        );
        assert_eq!(decode_clixml("plain _x text"), "plain _x text");
    }

    /// Build a hive file with `RegLoadAppKeyW` (creates it when missing; no privileges needed).
    fn make_hive(path: &Path, build: impl FnOnce(&Key) -> windows_registry::Result<()>) {
        use windows::Win32::System::Registry::{HKEY, RegFlushKey};
        let k = load_app_key(path, true).expect("create app hive");
        build(&k).expect("populate hive");
        // SAFETY: valid open key handle.
        unsafe {
            let _ = RegFlushKey(HKEY(k.as_raw()));
        }
    }

    /// Wait until the kernel has unloaded the hive (its file can be opened again).
    fn wait_unloaded(path: &Path) {
        for _ in 0..40 {
            if File::open(path).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(250));
        }
    }

    #[test]
    fn offline_hives_end_to_end() {
        let ctx = test_ctx("sysinfo-hive").scoped("reg");
        let config = ctx.staging.join("fake_config");
        fs::create_dir_all(&config).unwrap();
        let system_hive = config.join("SYSTEM");
        let software_hive = config.join("SOFTWARE");
        make_hive(&system_hive, |k| {
            k.create("Select")?.set_u32("Current", 2)?;
            k.create(r"ControlSet001\Control\CrashControl")?
                .set_u32("CrashDumpEnabled", 0)?;
            let cc = k.create(r"ControlSet002\Control\CrashControl")?;
            cc.set_u32("CrashDumpEnabled", 7)?;
            cc.set_u32("AutoReboot", 1)?;
            cc.set_expand_string("DumpFile", r"%SystemRoot%\MEMORY.DMP")?;
            let mm = k.create(r"ControlSet002\Control\Session Manager\Memory Management")?;
            mm.set_multi_string("PagingFiles", &[r"C:\pagefile.sys 0 0"])?;
            let sm = k.create(r"ControlSet002\Control\Session Manager")?;
            let mut pfro = utf16z(&[r"\??\C:\a.tmp", ""]);
            pfro.extend_from_slice(&[0, 0]);
            sm.set_bytes("PendingFileRenameOperations", Type::MultiString, &pfro)?;
            k.create(r"ControlSet002\Control\GraphicsDrivers")?
                .set_u32("TdrDelay", 10)?;
            k.create(r"ControlSet002\Control\ComputerName\ComputerName")?
                .set_string("ComputerName", "OFFLINEPC")?;
            let drv = k.create(r"ControlSet002\Services\testdrv")?;
            drv.set_u32("Type", 1)?;
            drv.set_u32("Start", 0)?;
            drv.set_expand_string("ImagePath", r"System32\drivers\testdrv.sys")?;
            drv.set_string("Group", "Boot Bus Extender")?;
            let svc = k.create(r"ControlSet002\Services\TestSvc")?;
            svc.set_u32("Type", 0x10)?;
            svc.set_u32("Start", 2)?;
            svc.set_expand_string("ImagePath", r#""C:\Program Files\T\t.exe" -x"#)?;
            k.create(r"ControlSet002\Services\NotAService\Parameters")?
                .set_u32("x", 1)?;
            let hc = k.create("HardwareConfig")?;
            hc.set_string("LastConfig", "{abc}")?;
            k.create(r"HardwareConfig\{abc}")?
                .set_string("BIOSVersion", "F12")?;
            k.create(r"ControlSet002\Control\SystemInformation")?
                .set_string("SystemManufacturer", "ACME")?;
            Ok(())
        });
        make_hive(&software_hive, |k| {
            let a = k.create(r"Microsoft\Windows\CurrentVersion\Uninstall\App1")?;
            a.set_string("DisplayName", "App One")?;
            a.set_string("DisplayVersion", "1.0")?;
            a.set_string("InstallDate", "20261201")?;
            k.create(r"Microsoft\Windows\CurrentVersion\Uninstall\NoName")?
                .set_string("x", "y")?;
            k.create(r"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\App2")?
                .set_string("DisplayName", "App Two")?;
            let cv = k.create(r"Microsoft\Windows NT\CurrentVersion")?;
            cv.set_string("ProductName", "Windows 10 Pro")?;
            cv.set_string("CurrentBuild", "26100")?;
            cv.set_u32("UBR", 2033)?;
            cv.set_bytes("DigitalProductId", Type::Bytes, &[1, 2, 3])?;
            k.create(r"Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")?;
            k.create(r"Microsoft\Windows\CurrentVersion\Run")?
                .set_string("Tool", r"C:\tool.exe")?;
            k.create(r"Microsoft\Windows\Windows Error Reporting\LocalDumps")?
                .set_u32("DumpType", 2)?;
            Ok(())
        });
        wait_unloaded(&system_hive);
        wait_unloaded(&software_hive);

        let tmp = ctx.staging.join(HIVE_TMP_DIR);
        let (mut roots, warnings) = Roots::offline(&config, &tmp).expect("load hive copies");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(roots.cs, "ControlSet002");
        let mut r = CollectorReport::default();
        let win = ctx.staging.join(r"fake_root\Windows");
        write_registry_files(
            &ctx,
            &roots,
            &ScmMap::new(),
            &win,
            &ctx.staging.join("fake_root"),
            &mut r,
        );
        roots.release().expect("temp hive copies deleted");
        assert!(!tmp.exists(), "temp dir left behind");

        let read = |rel: &str| -> Json {
            serde_json::from_str(
                &fs::read_to_string(staged(&ctx, rel)).unwrap_or_else(|e| panic!("{rel}: {e}")),
            )
            .unwrap()
        };
        let cc = read(REG_CRASH_CONTROL_JSON);
        assert_eq!(cc["CrashDumpEnabled"], 7, "{cc}");
        assert_eq!(cc["DumpFile"], r"%SystemRoot%\MEMORY.DMP");
        assert_eq!(
            read(REG_MEMORY_MANAGEMENT_JSON)["PagingFiles"],
            json!([r"C:\pagefile.sys 0 0"])
        );
        assert_eq!(read(REG_GRAPHICS_DRIVERS_JSON)["TdrDelay"], 10);
        let bios = read(REG_BIOS_JSON);
        assert_eq!(
            (
                bios["BIOSVersion"].as_str(),
                bios["SystemManufacturer"].as_str()
            ),
            (Some("F12"), Some("ACME"))
        );
        let cv = read(REG_OS_VERSION_JSON);
        assert_eq!(cv["UBR"], 2033);
        assert!(cv.get("DigitalProductId").is_none());
        assert_eq!(read(REG_COMPUTER_NAME_JSON)["ComputerName"], "OFFLINEPC");
        let pr = read(PENDING_REBOOT_JSON);
        assert_eq!(pr["RebootPending"], true);
        assert_eq!(pr["PendingFileRenameOperations"], json!([r"\??\C:\a.tmp"]));
        assert!(
            read(REG_RUN_JSON)[r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"]["Tool"]
                .is_string()
        );
        assert_eq!(
            read(REG_WER_JSON)[r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps"]
                ["DumpType"],
            2
        );
        let progs: Vec<InstalledProgram> =
            serde_json::from_value(read(INSTALLED_PROGRAMS_JSON)).unwrap();
        assert_eq!(progs.len(), 2, "{progs:?}");
        assert_eq!(
            (progs[0].name.as_str(), progs[0].scope.as_str()),
            ("App One", "HKLM64")
        );
        assert_eq!(progs[1].scope, "HKLM32");
        let svcs: Vec<ServiceEntry> = serde_json::from_value(read(SERVICES_JSON)).unwrap();
        assert_eq!(svcs.len(), 2, "{svcs:?}");
        let drv = svcs.iter().find(|s| s.name == "testdrv").unwrap();
        assert_eq!(
            (drv.kind.as_str(), drv.start.as_str(), drv.state.as_ref()),
            ("kernel_driver", "boot", None)
        );
        let svc = svcs.iter().find(|s| s.name == "TestSvc").unwrap();
        assert_eq!(svc.start, "auto");
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn offline_missing_hive_is_an_error_and_cleans_up() {
        let ctx = test_ctx("sysinfo-nohive");
        let tmp = ctx.staging.join(HIVE_TMP_DIR);
        assert!(Roots::offline(&ctx.staging.join("nothing"), &tmp).is_err());
        assert!(!tmp.exists());
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn live_registry() {
        let ctx = test_ctx("sysinfo-live").scoped("reg");
        let mut roots = Roots::live().unwrap();
        let mut r = CollectorReport::default();
        let win = crate::target::host_windows_dir();
        let root = crate::target::Target::Live.root();
        write_registry_files(&ctx, &roots, &ScmMap::new(), &win, &root, &mut r);
        roots.release().unwrap();
        let cc: Json = serde_json::from_str(
            &fs::read_to_string(staged(&ctx, REG_CRASH_CONTROL_JSON)).unwrap(),
        )
        .unwrap();
        assert!(cc["CrashDumpEnabled"].is_u64(), "{cc}");
        let svcs: Vec<ServiceEntry> =
            serde_json::from_str(&fs::read_to_string(staged(&ctx, SERVICES_JSON)).unwrap())
                .unwrap();
        let disk = svcs
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case("disk"))
            .expect("disk driver");
        assert_eq!(disk.kind, "kernel_driver");
        assert!(
            disk.binary.is_some() && disk.company.contains("Microsoft"),
            "{disk:?}"
        );
        let cv: Json =
            serde_json::from_str(&fs::read_to_string(staged(&ctx, REG_OS_VERSION_JSON)).unwrap())
                .unwrap();
        assert!(cv["CurrentBuild"].is_string());
        let _ = fs::remove_dir_all(&ctx.staging);
    }

    #[test]
    fn cim_queries_cover_every_class() {
        let q = cim_queries(30);
        for class in CIM_CLASSES {
            assert!(q.iter().any(|x| x.rel == cim_path(class)), "{class}");
        }
        assert!(q.iter().any(|x| x.rel == HOTFIXES_JSON));
        assert!(
            q.iter()
                .all(|x| x.script.contains("function Norm") || x.what == "Get-HotFix")
        );
    }
}
