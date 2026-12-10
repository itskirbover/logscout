//! `logscout` — Zero-dependency, offline security log analyzer.
//!
//! Combines multi-format log parsing, a Drain fixed-depth log template miner,
//! MITRE ATT&CK stateful detection rules, and a from-scratch explainable
//! Isolation Forest behavioral anomaly detector.

pub mod cli;
pub mod drain;
pub mod engine;
pub mod ml;
pub mod model;
pub mod parser;
pub mod report;
pub mod rules;
pub mod synth;
