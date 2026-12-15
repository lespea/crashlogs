//! crashlogs-core: the cross-platform part of crashlogs. The archive format and data model,
//! parsers for the files the collector writes, the collection-time analysis (SUMMARY.txt) and
//! the deep analysis behind `crashlogs-report` (REPORT.md). Builds and tests on any platform;
//! the Windows-only collector is the `crashlogs` crate. See PLAN.md.

pub mod analysis;
pub mod archive;
pub mod formats;
pub mod model;
pub mod report;
pub mod target;
pub mod text;
