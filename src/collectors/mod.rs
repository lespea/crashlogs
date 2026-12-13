//! Collector modules. Each exposes `pub fn collectors() -> Vec<Box<dyn Collector>>`.
//! Owned by the scaffold: module agents edit only their own file.

pub mod boot;
pub mod eventlog;
pub mod files;
pub mod hwinfo;
pub mod smart;
pub mod smbios;
pub mod stress_prev;
pub mod sysinfo;

use crate::runner::Collector;

/// Every collector, in the order fast ones run (slow ones start first, in parallel).
pub fn all() -> Vec<Box<dyn Collector>> {
    let mut v = Vec::new();
    v.extend(boot::collectors());
    v.extend(eventlog::collectors());
    v.extend(files::collectors());
    v.extend(smart::collectors());
    v.extend(sysinfo::collectors());
    v.extend(smbios::collectors());
    v.extend(hwinfo::collectors());
    v.extend(stress_prev::collectors());
    v
}
