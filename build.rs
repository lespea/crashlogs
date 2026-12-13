//! Embeds the application manifest:
//! - `requireAdministrator` so a double-click triggers the UAC prompt,
//! - supportedOS Windows 10/11 (one GUID covers both),
//! - long path aware, UTF-8 active code page.
//!
//! Set `CRASHLOGS_NO_MANIFEST=1` at build time to skip embedding the manifest. Such a build
//! runs as invoker (no UAC prompt), which is only meant for testing from a non-elevated shell;
//! never ship it. The script re-runs whenever the variable changes, so no `cargo clean` is
//! needed when switching between test and normal builds.

use embed_manifest::manifest::{ActiveCodePage, ExecutionLevel, Setting, SupportedOS};
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CRASHLOGS_NO_MANIFEST");

    if std::env::var_os("CARGO_CFG_WINDOWS").is_none() {
        return;
    }
    if std::env::var("CRASHLOGS_NO_MANIFEST").is_ok_and(|v| v == "1") {
        println!(
            "cargo:warning=CRASHLOGS_NO_MANIFEST=1: building WITHOUT the requireAdministrator manifest (test build)"
        );
        return;
    }

    let manifest = new_manifest("crashlogs")
        // Console app: no comctl32 v6 needed, and a side-by-side dependency is one more thing
        // that could stop the exe from starting on a stripped-down WinPE.
        .remove_dependency("Microsoft.Windows.Common-Controls")
        .supported_os(SupportedOS::Windows10..=SupportedOS::Windows10)
        .long_path_aware(Setting::Enabled)
        .active_code_page(ActiveCodePage::Utf8)
        .requested_execution_level(ExecutionLevel::RequireAdministrator);
    if let Err(e) = embed_manifest(manifest) {
        // A build script has no better way to report a fatal error than panicking.
        panic!("unable to embed manifest: {e}");
    }
}
