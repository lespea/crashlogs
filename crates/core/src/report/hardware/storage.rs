//! Storage health: SMART (`system/smart.json`: NVMe health log / ATA attributes), CIM
//! physical-disk health and reliability counters as fallback, nearly full volumes, disk
//! error events.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::Out;
use super::events::Ev;
use super::util::{cut, gf, gs, gu, human_bytes, json_rows, table};
use crate::model::{SMART_JSON, cim_path};
use crate::report::{Archive, Finding, Severity};

/// Lenient mirror of `collectors::smart::SmartDisk`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Disk {
    pub disk: String,
    pub model: String,
    pub firmware: String,
    pub bus: String,
    pub size_bytes: Option<u64>,
    pub method: Option<String>,
    pub error: Option<String>,
    pub nvme: Option<Nvme>,
    pub ata: Option<Vec<Ata>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Nvme {
    pub critical_warning: u64,
    pub critical_warning_bits: Vec<String>,
    pub temperature_c: Option<i64>,
    pub available_spare: u64,
    pub available_spare_threshold: u64,
    pub percentage_used: u64,
    pub data_units_written: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
    pub warning_temp_time_min: u64,
    pub critical_temp_time_min: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Ata {
    pub id: u64,
    pub name: String,
    pub value: u64,
    pub worst: u64,
    pub threshold: u64,
    pub raw: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct StorageFacts {
    pub disks: usize,
    pub failing: usize,
    /// Highest unsafe-shutdown share of power cycles over the NVMe disks (0..1).
    pub unsafe_ratio: Option<f64>,
}

fn ata_raw(a: &[Ata], id: u64) -> Option<u64> {
    a.iter().find(|x| x.id == id).map(|x| x.raw)
}

/// Verdict lines for one disk: (severity, score, text).
fn judge(d: &Disk) -> Vec<(Severity, u32, String)> {
    let mut v = Vec::new();
    if let Some(n) = &d.nvme {
        if n.critical_warning != 0 {
            v.push((
                Severity::Bad,
                8,
                format!(
                    "NVMe critical warning 0x{:x}: {}",
                    n.critical_warning,
                    if n.critical_warning_bits.is_empty() {
                        "?".into()
                    } else {
                        n.critical_warning_bits.join(", ")
                    }
                ),
            ));
        }
        if n.available_spare_threshold > 0 && n.available_spare < n.available_spare_threshold {
            v.push((
                Severity::Bad,
                8,
                format!(
                    "available spare {}% below the threshold {}%: the drive is wearing out",
                    n.available_spare, n.available_spare_threshold
                ),
            ));
        }
        if n.percentage_used >= 100 {
            v.push((
                Severity::Warn,
                4,
                format!("{}% of rated endurance used", n.percentage_used),
            ));
        } else if n.percentage_used >= 90 {
            v.push((
                Severity::Note,
                2,
                format!("{}% of rated endurance used", n.percentage_used),
            ));
        }
        if n.media_errors > 0 {
            v.push((
                Severity::Warn,
                6,
                format!(
                    "{} media/data integrity errors (unrecovered reads/writes)",
                    n.media_errors
                ),
            ));
        }
        // A few minutes over a lifetime are normal for fast NVMe drives without a heatsink
        // (the counts stay in the table).
        if n.critical_temp_time_min >= 60 || n.warning_temp_time_min >= 24 * 60 {
            v.push((
                Severity::Note,
                2,
                format!(
                    "{} min above the critical and {} min above the warning temperature (lifetime): the drive runs hot",
                    n.critical_temp_time_min, n.warning_temp_time_min
                ),
            ));
        }
        if let Some(t) = n.temperature_c.filter(|t| *t >= 70) {
            v.push((
                Severity::Warn,
                3,
                format!("{t} C right now: the drive throttles; add a heatsink/airflow"),
            ));
        }
    }
    if let Some(a) = &d.ata {
        for (id, what, sev, score) in [
            (5, "reallocated sectors", Severity::Warn, 6),
            (197, "pending (unreadable) sectors", Severity::Bad, 8),
            (198, "offline uncorrectable sectors", Severity::Bad, 8),
            (187, "reported uncorrectable errors", Severity::Warn, 6),
            (
                199,
                "UltraDMA CRC errors (cable/port problem)",
                Severity::Note,
                2,
            ),
        ] {
            if let Some(r) = ata_raw(a, id).filter(|r| *r > 0 && *r < (1 << 40)) {
                v.push((sev, score, format!("{r} {what} (attribute {id})")));
            }
        }
        for x in a {
            if x.threshold > 0 && x.value > 0 && x.value <= x.threshold {
                v.push((
                    Severity::Bad,
                    8,
                    format!(
                        "attribute {} {} at/below its failure threshold ({} <= {})",
                        x.id, x.name, x.value, x.threshold
                    ),
                ));
            }
        }
        if let Some(life) = a
            .iter()
            .find(|x| x.id == 231 || x.id == 233 || x.id == 177)
            .map(|x| x.value)
            .filter(|v| *v > 0 && *v <= 10)
        {
            v.push((Severity::Warn, 4, format!("SSD life indicator at {life}")));
        }
    }
    v
}

pub fn run(a: &Archive, events: &[Ev], out: &mut Out) -> (StorageFacts, String) {
    let mut md = String::new();
    let mut facts = StorageFacts::default();
    let _ = writeln!(md, "### Storage\n");
    let disks: Vec<Disk> = a
        .json::<Vec<Value>>(SMART_JSON)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    facts.disks = disks.len();
    if disks.is_empty() {
        let _ = writeln!(md, "_system/smart.json missing or empty._\n");
    }
    let mut rows = Vec::new();
    let mut denied = 0;
    let mut ratios: Vec<(String, u64, u64)> = Vec::new();
    for d in &disks {
        let name = format!("{} {}", d.disk, d.model).trim().to_string();
        let health = judge(d);
        let worst = health.iter().map(|h| h.0).max();
        let (temp, wear, hours, unsafe_sd, extra) = match (&d.nvme, &d.ata) {
            (Some(n), _) => {
                if n.power_cycles > 0 {
                    ratios.push((name.clone(), n.unsafe_shutdowns, n.power_cycles));
                }
                (
                    n.temperature_c.map_or("?".into(), |t| format!("{t} C")),
                    format!("{}% used, spare {}%", n.percentage_used, n.available_spare),
                    n.power_on_hours.to_string(),
                    format!("{} / {} cycles", n.unsafe_shutdowns, n.power_cycles),
                    format!(
                        "media errors {}, error log {}, warn/crit temp {}/{} min",
                        n.media_errors,
                        n.error_log_entries,
                        n.warning_temp_time_min,
                        n.critical_temp_time_min
                    ),
                )
            }
            (None, Some(at)) => (
                ata_raw(at, 194)
                    .or_else(|| ata_raw(at, 190))
                    .map_or("?".into(), |t| format!("{} C", t & 0xFF)),
                at.iter()
                    .find(|x| matches!(x.id, 231 | 233 | 177 | 202))
                    .map_or("-".into(), |x| format!("life {}", x.value)),
                ata_raw(at, 9).map_or("?".into(), |h| (h & 0xFFFF_FFFF).to_string()),
                ata_raw(at, 192)
                    .or_else(|| ata_raw(at, 174))
                    .map_or("-".into(), |u| format!("{u} unsafe")),
                [5u64, 197, 198, 187, 199]
                    .iter()
                    .filter_map(|id| ata_raw(at, *id).map(|r| format!("#{id}={r}")))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => {
                if d.error
                    .as_deref()
                    .is_some_and(|e| e.starts_with("access denied"))
                {
                    denied += 1;
                }
                (
                    "-".into(),
                    "-".into(),
                    "-".into(),
                    "-".into(),
                    d.error.clone().map_or("-".into(), |e| cut(&e, 100)),
                )
            }
        };
        rows.push(vec![
            name.clone(),
            d.bus.clone(),
            d.size_bytes.map_or("?".into(), human_bytes),
            d.firmware.clone(),
            match worst {
                None if d.nvme.is_some() || d.ata.is_some() => "OK".into(),
                None => "not read".into(),
                Some(s) => s.label().into(),
            },
            temp,
            wear,
            hours,
            unsafe_sd,
            extra,
        ]);
        for (sev, score, text) in health {
            if sev >= Severity::Warn {
                facts.failing += 1;
            }
            out.findings.push(
                Finding::new(sev, format!("Disk {name}: {text}"))
                    .score(score)
                    .detail(format!("bus {}, firmware {}", d.bus, d.firmware)),
            );
        }
    }
    table(
        &mut md,
        &[
            "disk",
            "bus",
            "size",
            "firmware",
            "SMART",
            "temp",
            "wear",
            "power-on h",
            "unsafe shutdowns",
            "details",
        ],
        &rows,
    );
    if denied > 0 {
        let _ = writeln!(
            md,
            "_{denied} disk(s) without SMART: the collector ran without admin rights._\n"
        );
    }
    // Unsafe shutdowns: every hard reset / power loss counts on every drive.
    let ratio = ratios
        .iter()
        .filter(|(_, u, c)| *c >= 20 && *u >= 5)
        .map(|(n, u, c)| (n, *u, *c, *u as f64 / *c as f64))
        .max_by(|a, b| a.3.total_cmp(&b.3));
    if let Some((n, u, c, r)) = ratio {
        facts.unsafe_ratio = Some(r);
        if r >= 0.05 {
            let mut f = Finding::new(
                Severity::Note,
                format!(
                    "{:.0}% of disk power cycles were unsafe shutdowns ({u} of {c} on {n}): the PC often loses power without shutting down",
                    r * 100.0
                ),
            )
            .score(if r >= 0.1 { 3 } else { 1 })
            .detail("counted over the drive's whole life: crashes that end in a hard reset, power cuts, holding the power button");
            for (n2, u2, c2) in ratios.iter().filter(|x| &x.0 != n) {
                f = f.detail(format!("{n2}: {u2} of {c2}"));
            }
            out.findings.push(f);
        }
    }

    cim_fallback(a, disks.is_empty() || denied > 0, out, &mut md);
    volumes(a, out, &mut md);
    disk_events(events, out, &mut md);
    out.data
        .insert("storage".into(), json!({ "disks": disks, "facts": facts }));
    (facts, md)
}

fn cim_fallback(a: &Archive, need: bool, out: &mut Out, md: &mut String) {
    let pd = json_rows(a, &cim_path("MSFT_PhysicalDisk"));
    let rc = json_rows(a, &cim_path("MSFT_StorageReliabilityCounter"));
    let mut rows = Vec::new();
    for d in &pd {
        let name = gs(d, "FriendlyName")
            .or_else(|| gs(d, "Model"))
            .unwrap_or("?".into());
        let health = match gu(d, "HealthStatus") {
            Some(0) => "Healthy",
            Some(1) => "Warning",
            Some(2) => "Unhealthy",
            _ => "?",
        };
        let id = gs(d, "DeviceId");
        let c = rc.iter().find(|r| gs(r, "DeviceId") == id && id.is_some());
        let rel = c.map_or("-".into(), |c| {
            [
                ("Temperature", "temp"),
                ("TemperatureMax", "max temp"),
                ("Wear", "wear %"),
                ("ReadErrorsUncorrected", "uncorrected reads"),
                ("WriteErrorsUncorrected", "uncorrected writes"),
                ("PowerOnHours", "hours"),
            ]
            .iter()
            .filter_map(|(k, l)| gf(c, k).map(|v| format!("{l} {v}")))
            .collect::<Vec<_>>()
            .join(", ")
        });
        if health != "Healthy" && health != "?" {
            out.findings.push(
                Finding::new(
                    if health == "Unhealthy" {
                        Severity::Bad
                    } else {
                        Severity::Warn
                    },
                    format!("Windows reports disk {name} as {health}"),
                )
                .score(if health == "Unhealthy" { 7 } else { 4 }),
            );
        }
        if let Some(c) = c {
            let unc = gu(c, "ReadErrorsUncorrected").unwrap_or(0)
                + gu(c, "WriteErrorsUncorrected").unwrap_or(0);
            if unc > 0 {
                out.findings.push(
                    Finding::new(
                        Severity::Warn,
                        format!("Disk {name}: {unc} uncorrected read/write errors (reliability counters)"),
                    )
                    .score(6),
                );
            }
        }
        rows.push(vec![name, health.into(), rel]);
    }
    if need || rows.iter().any(|r| r[1] != "Healthy") {
        if !rows.is_empty() {
            let _ = writeln!(
                md,
                "Windows storage view (MSFT_PhysicalDisk / reliability counters):\n"
            );
            table(md, &["disk", "health", "reliability counters"], &rows);
        }
        if rc.is_empty() && need {
            let _ = writeln!(
                md,
                "_Reliability counters empty (they need admin rights)._\n"
            );
        }
    }
}

fn volumes(a: &Archive, out: &mut Out, md: &mut String) {
    let vols = json_rows(a, &cim_path("Win32_Volume"));
    let mut rows = Vec::new();
    for v in &vols {
        if gu(v, "DriveType") != Some(3) {
            continue;
        }
        let (Some(cap), Some(free)) = (gu(v, "Capacity"), gu(v, "FreeSpace")) else {
            continue;
        };
        if cap < 4 << 30 {
            continue; // EFI / recovery partitions
        }
        let letter = gs(v, "DriveLetter").unwrap_or_default();
        let label = gs(v, "Label").unwrap_or_default();
        let name = format!("{letter} {label}").trim().to_string();
        let pct = free as f64 * 100.0 / cap as f64;
        let boot = v
            .get("BootVolume")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        rows.push(vec![
            name.clone(),
            gs(v, "FileSystem").unwrap_or_default(),
            human_bytes(cap),
            format!("{} ({pct:.0}%)", human_bytes(free)),
        ]);
        let low = pct < 5.0 || free < (if boot { 15u64 << 30 } else { 2 << 30 });
        if low {
            out.findings.push(
                Finding::new(
                    if boot { Severity::Warn } else { Severity::Note },
                    format!(
                        "Volume {name} nearly full: {} free ({pct:.1}%)",
                        human_bytes(free)
                    ),
                )
                .score(if boot { 3 } else { 1 })
                .detail(if boot {
                    "a full system drive breaks updates, the page file and crash dump writing"
                } else {
                    "nearly full SSDs slow down and wear faster"
                }),
            );
        }
    }
    if !rows.is_empty() {
        let _ = writeln!(md, "Volumes:\n");
        table(md, &["volume", "fs", "size", "free"], &rows);
    }
}

fn disk_events(events: &[Ev], out: &mut Out, md: &mut String) {
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for e in events
        .iter()
        .filter(|e| matches!(e.prov.as_str(), "disk" | "stornvme" | "storahci" | "nvme"))
    {
        *by.entry(format!("{} {}", e.prov, e.id)).or_default() += 1;
    }
    if by.is_empty() {
        return;
    }
    let total: usize = by.values().sum();
    let list: Vec<String> = by.iter().map(|(k, n)| format!("{k} x{n}")).collect();
    let _ = writeln!(md, "Disk driver events: {}.\n", list.join(", "));
    let bad = by
        .iter()
        .filter(|(k, _)| k.starts_with("disk 7") || k.starts_with("disk 51"))
        .map(|(_, n)| n)
        .sum::<usize>();
    out.findings.push(
        Finding::new(
            if bad > 0 { Severity::Warn } else { Severity::Note },
            format!("{total} disk driver error event(s): {}", list.join(", ")),
        )
        .score(if bad > 0 { 5 } else { 2 })
        .detail("disk 7 = bad block, 51 = paging I/O error, 153 = I/O retried; check SMART and cables/slots"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::test_util::TempArchive;

    #[test]
    fn smart_rules() {
        let t = TempArchive::new("hw-storage");
        t.put(
            SMART_JSON,
            r#"[{"disk":"PhysicalDrive0","model":"Example NVMe 1TB","serial":"X","firmware":"1.0","bus":"NVMe","size_bytes":1000000000000,"method":"nvme-log",
                "nvme":{"critical_warning":1,"critical_warning_bits":["available_spare_low"],"temperature_c":45,"available_spare":5,"available_spare_threshold":10,"percentage_used":20,
                "data_units_read":1,"data_units_written":1,"power_cycles":100,"power_on_hours":500,"unsafe_shutdowns":30,"media_errors":2,"error_log_entries":3,"warning_temp_time_min":0,"critical_temp_time_min":0}},
               {"disk":"PhysicalDrive1","model":"Example HDD","serial":"Y","firmware":"2","bus":"SATA","method":"ata-smart",
                "ata":[{"id":5,"name":"Reallocated Sectors Count","value":100,"worst":100,"threshold":10,"raw":8},{"id":197,"name":"Current Pending Sector Count","value":200,"worst":200,"threshold":0,"raw":1}]},
               {"disk":"PhysicalDrive2","model":"","serial":"","firmware":"","bus":"?","method":null,"error":"access denied: reading SMART needs administrator rights"}]"#,
        );
        t.put(
            &cim_path("Win32_Volume"),
            r#"[{"DriveLetter":"C:","Label":"OS","FileSystem":"NTFS","Capacity":500000000000,"FreeSpace":5000000000,"DriveType":3,"BootVolume":true}]"#,
        );
        let mut out = Out::default();
        let (f, md) = run(&t.archive(), &[], &mut out);
        assert_eq!(f.disks, 3);
        assert!(f.unsafe_ratio.unwrap() > 0.29);
        let titles: Vec<&str> = out.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.contains("critical warning")),
            "{titles:?}"
        );
        assert!(
            titles
                .iter()
                .any(|t| t.contains("spare 5%") || t.contains("available spare 5%")),
            "{titles:?}"
        );
        assert!(titles.iter().any(|t| t.contains("2 media")), "{titles:?}");
        assert!(titles.iter().any(|t| t.contains("pending")), "{titles:?}");
        assert!(
            titles.iter().any(|t| t.contains("unsafe shutdowns")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("nearly full")),
            "{titles:?}"
        );
        assert!(md.contains("admin rights"));
    }
}
