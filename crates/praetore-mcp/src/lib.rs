//! `praetore-mcp`: a local stdio MCP proxy that evaluates every
//! client→server `tools/call` with the PRÆTORE HighAssurance engine and
//! journals the attested evidence. See the crate README for the trust model.

pub mod approvals;
pub mod cli;
pub mod commands;
pub mod config;
pub mod coverage;
pub mod dashboard;
pub mod detect;
pub mod doctor;
pub mod fsutil;
pub mod gate;
pub mod hook;
pub mod install;
pub mod journal;
pub(crate) mod journal_io;
pub mod json;
pub mod keypath;
pub mod policy;
pub mod proxy;
pub mod receipts;
pub mod relay;
pub mod report;
pub mod report_pdf;
pub mod responses;
pub mod service;
pub mod shown;
pub mod store;
pub mod suggest;
pub mod unparsed;
pub mod when;
