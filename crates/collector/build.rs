//! Embeds the application manifest of `crashlogs.exe` (MSVC linker): `requireAdministrator`
//! so a double-click triggers the UAC prompt, supportedOS Windows 10/11 (one GUID covers
//! both), long path aware, UTF-8 active code page. (`crashlogs-report.exe` has its own.)
//!
//! The XML is written here and linked with `cargo:rustc-link-arg-bin`, so the test harness
//! (`cargo test`) does not get the admin manifest.
//!
//! Set `CRASHLOGS_NO_MANIFEST=1` at build time to skip the admin manifest of `crashlogs`.
//! Such a build runs as invoker (no UAC prompt), which is only meant for testing from a
//! non-elevated shell; never ship it. The script re-runs whenever the variable changes, so no
//! `cargo clean` is needed when switching between test and normal builds.

use std::path::PathBuf;

use embed_manifest::manifest::{ActiveCodePage, ExecutionLevel, Setting, SupportedOS};
use embed_manifest::new_manifest;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CRASHLOGS_NO_MANIFEST");

    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
        || std::env::var_os("CARGO_CFG_WINDOWS").is_none()
    {
        return;
    }
    let no_admin = std::env::var("CRASHLOGS_NO_MANIFEST").is_ok_and(|v| v == "1");
    if no_admin {
        println!(
            "cargo:warning=CRASHLOGS_NO_MANIFEST=1: building crashlogs WITHOUT the requireAdministrator manifest (test build)"
        );
    }
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let bin = "crashlogs";
    let level = if no_admin {
        ExecutionLevel::AsInvoker
    } else {
        ExecutionLevel::RequireAdministrator
    };
    let manifest = new_manifest(bin)
        // No comctl32 v6: a side-by-side dependency is one more thing that could stop the
        // exe from starting on a stripped-down WinPE.
        .remove_dependency("Microsoft.Windows.Common-Controls")
        .supported_os(SupportedOS::Windows10..=SupportedOS::Windows10)
        .long_path_aware(Setting::Enabled)
        .active_code_page(ActiveCodePage::Utf8)
        .requested_execution_level(level);
    let path = out.join(format!("{bin}.manifest.xml"));
    // A build script has no better way to report a fatal error than panicking.
    std::fs::write(&path, manifest.to_string()).expect("writing the manifest");
    println!("cargo:rustc-link-arg-bin={bin}=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bin={bin}=/MANIFESTINPUT:{}",
        path.display()
    );
    println!("cargo:rustc-link-arg-bin={bin}=/MANIFESTUAC:NO");
}
