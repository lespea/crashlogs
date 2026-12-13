//! crashlogs: collects Windows crash evidence into one `.tar.zst`. See PLAN.md.
//!
//! The binary (`main.rs`) is a thin CLI over this library; making the modules a library
//! keeps the shared API "used" (no dead-code noise while modules are stubs) and testable.

pub mod analysis;
pub mod archive;
pub mod cli;
pub mod collectors;
pub mod ctx;
pub mod model;
pub mod runner;
pub mod target;

// Used by collectors/eventlog.rs (offline .evtx parsing) once implemented; keeps cargo's
// unused-dependency lint quiet while that module is a stub. Remove when eventlog.rs uses it.
use evtx as _;
