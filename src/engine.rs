use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::drain::{DrainConfig, DrainMiner};
use crate::ml::{MlConfig, detect_ml_anomalies};
use crate::model::{AnalysisReport, AnalysisSummary, LogEvent, LogFormat, Severity};
use crate::parser::parse_file;
use crate::rules::{RuleConfig, evaluate_rules};

/// End-to-end configuration for an analysis run.
#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    pub format: LogFormat,
    pub min_severity: Severity,
    pub enable_ml: bool,
    pub drain: DrainConfig,
    pub rules: RuleConfig,
    pub ml: MlConfig,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            format: LogFormat::Auto,
            min_severity: Severity::Low,
            enable_ml: true,
            drain: DrainConfig::default(),
            rules: RuleConfig::default(),
            ml: MlConfig::default(),
        }
    }
}

/// Expand input paths (files or directories) into a sorted list of concrete files.
pub fn collect_log_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for path in paths {
        if !path.exists() {
            return Err(format!("path does not exist: '{}'", path.display()));
        }
        if path.is_file() {
            files.push(path.clone());
        } else if path.is_dir() {
            collect_dir_recursive(path, &mut files)?;
        }
    }
    files.sort();
    files.dedup();
    if files.is_empty() {
        return Err("no log files found in provided path(s)".to_string());
    }
    Ok(files)
}

fn collect_dir_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading dir entry: {e}"))?;
        let p = entry.path();
        if p.is_dir() {
            collect_dir_recursive(&p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

/// Parse log files and execute the full Drain + MITRE ATT&CK + Isolation Forest pipeline.
pub fn analyze_paths(paths: &[PathBuf], opts: &AnalyzeOptions) -> Result<AnalysisReport, String> {
    let files = collect_log_files(paths)?;
    let mut events = Vec::new();
    for file in &files {
        let parsed = parse_file(file, opts.format)?;
        events.extend(parsed);
    }
    Ok(analyze_events(&events, files.len(), opts))
}

/// Run the full analysis pipeline over already-parsed [`LogEvent`] records.
pub fn analyze_events(
    events: &[LogEvent],
    files_scanned: usize,
    opts: &AnalyzeOptions,
) -> AnalysisReport {
    let mut miner = DrainMiner::new(opts.drain.clone());
    let cluster_ids: Vec<usize> = events.iter().map(|e| miner.ingest(&e.message)).collect();
    let surprisals: Vec<f64> = cluster_ids
        .iter()
        .map(|&cid| miner.surprisal_bits(cid))
        .collect();

    let mut findings = evaluate_rules(events, &opts.rules);
    if opts.enable_ml {
        let ml_findings = detect_ml_anomalies(events, &surprisals, &opts.ml);
        findings.extend(ml_findings);
    }

    findings.retain(|f| f.severity >= opts.min_severity);
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.score.total_cmp(&a.score))
            .then_with(|| a.id.cmp(&b.id))
    });

    let unique_ips: BTreeSet<&str> = events
        .iter()
        .filter_map(|e| e.source_ip.as_deref())
        .collect();
    let unique_users: BTreeSet<&str> = events.iter().filter_map(|e| e.user.as_deref()).collect();

    let rule_findings = findings.iter().filter(|f| f.source == "rule").count();
    let ml_findings = findings.iter().filter(|f| f.source != "rule").count();
    let (risk_score, risk_grade) = AnalysisReport::compute_risk(&findings);

    let templates = miner.templates();
    let summary = AnalysisSummary {
        files_scanned,
        total_events: events.len(),
        unique_templates: templates.len(),
        unique_ips: unique_ips.len(),
        unique_users: unique_users.len(),
        rule_findings,
        ml_findings,
        risk_score,
        risk_grade,
    };

    AnalysisReport {
        summary,
        findings,
        templates,
    }
}
