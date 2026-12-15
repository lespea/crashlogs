//! The background sensor sampler's data (`system/sensors.csv` rows and
//! `system/sensors_summary.json`). The sampler itself is the collector's (`crashlogs::sensors`).

use serde::{Deserialize, Serialize};

/// One reading of every source. `None` / empty = that source is unavailable.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample {
    /// Milliseconds since `Sampler::start`.
    pub t_ms: u64,
    /// `% Processor Utility` (may exceed 100 when boosting, like Task Manager's raw value).
    pub cpu_util_pct: Option<f64>,
    /// `% Processor Performance` (100 = nominal clock; > 100 = boost, < 100 = throttled/idle).
    pub cpu_perf_pct: Option<f64>,
    /// `Processor Frequency` x `% Processor Performance` / 100.
    pub effective_mhz: Option<f64>,
    /// Highest `MaxMhz` of `CallNtPowerInformation(ProcessorInformation)` (rated clock).
    pub max_mhz: Option<u32>,
    /// Lowest / highest per-processor `CurrentMhz` of the same call.
    pub min_core_mhz: Option<u32>,
    pub max_core_mhz: Option<u32>,
    /// ACPI thermal zones (instance name, degrees C), as reported (may be implausible).
    pub thermal_zones_c: Vec<(String, f64)>,
    pub avail_mem_mb: u64,
    /// Commit charge as % of the commit limit.
    pub commit_pct: f64,
    /// Wall clock time of the sample, RFC3339 UTC.
    pub time: String,
}

/// One ACPI thermal zone over the whole run.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ZoneSummary {
    pub name: String,
    pub min_c: f64,
    pub max_c: f64,
    pub samples: usize,
    /// False for readings that can't be real (constant 27.8 C placeholder, < 5 C or > 125 C).
    pub plausible: bool,
    /// Why it is implausible, or "constant" when it never changed over >= 10 samples.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What `Sampler::stop` returns; written as `system/sensors_summary.json` by main.rs.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SamplerSummary {
    pub samples: usize,
    pub interval_ms: u64,
    pub duration_ms: u64,
    /// Highest reading of the plausible thermal zones only.
    pub max_thermal_c: Option<f64>,
    pub min_effective_mhz: Option<f64>,
    pub max_effective_mhz: Option<f64>,
    pub avg_effective_mhz: Option<f64>,
    /// Rated clock (`MaxMhz`), for comparing with the effective clock.
    pub rated_mhz: Option<u32>,
    pub min_core_mhz: Option<u32>,
    pub max_core_mhz: Option<u32>,
    pub max_cpu_util_pct: Option<f64>,
    pub avg_cpu_util_pct: Option<f64>,
    pub min_cpu_perf_pct: Option<f64>,
    pub max_cpu_perf_pct: Option<f64>,
    pub min_avail_mem_mb: Option<u64>,
    pub max_commit_pct: Option<f64>,
    pub thermal_zones: Vec<ZoneSummary>,
    /// Sources that worked (`pdh`, `pdh-thermal`, `power`, `memory`).
    pub sources: Vec<String>,
    /// Sources that failed or anything else that went wrong (never fatal).
    pub errors: Vec<String>,
}
