//! Embeds the application manifest of `crashlogs-report.exe` (MSVC linker): `asInvoker`
//! (analysing an archive needs no admin rights), supportedOS Windows 10/11, long path aware,
//! UTF-8 active code page. Nothing to do on other targets.

use std::path::PathBuf;

use embed_manifest::manifest::{ActiveCodePage, ExecutionLevel, Setting, SupportedOS};
use embed_manifest::new_manifest;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
        || std::env::var_os("CARGO_CFG_WINDOWS").is_none()
    {
        return;
    }
    let bin = "crashlogs-report";
    let manifest = new_manifest(bin)
        .remove_dependency("Microsoft.Windows.Common-Controls")
        .supported_os(SupportedOS::Windows10..=SupportedOS::Windows10)
        .long_path_aware(Setting::Enabled)
        .active_code_page(ActiveCodePage::Utf8)
        .requested_execution_level(ExecutionLevel::AsInvoker);
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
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
