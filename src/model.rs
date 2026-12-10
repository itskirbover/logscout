use std::collections::BTreeMap;
use std::fmt;

/// Supported input log formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Auto,
    SyslogAuth,
    HttpAccess,
    JsonAudit,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "auth" | "syslog" | "ssh" => Ok(Self::SyslogAuth),
            "http" | "access" | "nginx" | "apache" => Ok(Self::HttpAccess),
            "json" | "jsonl" | "audit" => Ok(Self::JsonAudit),
            other => Err(format!(
                "unknown log format '{other}' (expected: auto, auth, http, json)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::SyslogAuth => "syslog-auth",
            Self::HttpAccess => "http-access",
            Self::JsonAudit => "json-audit",
        }
    }
}

/// Normalized severity level for security findings and anomalies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" | "crit" => Ok(Self::Critical),
            other => Err(format!(
                "unknown severity '{other}' (expected: low, medium, high, critical)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    pub fn weight(&self) -> u32 {
        match self {
            Self::Low => 6,
            Self::Medium => 15,
            Self::High => 28,
            Self::Critical => 42,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// High-level normalized category of a parsed log event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    AuthSuccess,
    AuthFailure,
    SudoCommand,
    SudoFailure,
    HttpRequest,
    AuditAction,
    Unknown,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthSuccess => "auth_success",
            Self::AuthFailure => "auth_failure",
            Self::SudoCommand => "sudo_command",
            Self::SudoFailure => "sudo_failure",
            Self::HttpRequest => "http_request",
            Self::AuditAction => "audit_action",
            Self::Unknown => "unknown",
        }
    }
}

/// A single normalized event parsed from a raw log line.
#[derive(Debug, Clone)]
pub struct LogEvent {
    pub source_file: String,
    pub line_number: usize,
    pub format: LogFormat,
    pub kind: EventKind,
    /// Unix timestamp in seconds (best-effort; 0 if unparseable).
    pub timestamp: i64,
    pub raw_timestamp: String,
    /// Hour of day in UTC/local log timezone (0..23), if parsed.
    pub hour: Option<u8>,
    pub source_ip: Option<String>,
    pub user: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub status_code: Option<u16>,
    pub bytes: Option<u64>,
    pub user_agent: Option<String>,
    pub geo: Option<String>,
    pub message: String,
    pub raw_line: String,
    pub extra: BTreeMap<String, String>,
}

/// A Drain-mined log template cluster.
#[derive(Debug, Clone)]
pub struct TemplateCluster {
    pub id: usize,
    pub pattern: String,
    pub count: usize,
    /// Shannon surprisal in bits: `-log2(count / total_events)`.
    pub surprisal_bits: f64,
    pub sample_line: String,
}

/// A human-readable feature attribution explaining why an ML anomaly scored high.
#[derive(Debug, Clone)]
pub struct FeatureAttribution {
    pub feature: String,
    pub value: f64,
    pub baseline_median: f64,
    pub z_score: f64,
}

/// A security finding produced either by a MITRE ATT&CK rule or the Isolation Forest engine.
#[derive(Debug, Clone)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub source: String, // "rule" or "ml-isolation-forest"
    pub severity: Severity,
    pub mitre_tactic: String,
    pub mitre_technique: String,
    /// Confidence or anomaly score in [0.0, 1.0].
    pub score: f64,
    pub entity: String,
    pub source_file: String,
    pub line_numbers: Vec<usize>,
    pub description: String,
    pub evidence: Vec<String>,
    pub attributions: Vec<FeatureAttribution>,
}

/// Summary metrics for an entire analysis run.
#[derive(Debug, Clone)]
pub struct AnalysisSummary {
    pub files_scanned: usize,
    pub total_events: usize,
    pub unique_templates: usize,
    pub unique_ips: usize,
    pub unique_users: usize,
    pub rule_findings: usize,
    pub ml_findings: usize,
    pub risk_score: u32,
    pub risk_grade: String,
}

/// Complete output report produced by `logscout`.
#[derive(Debug, Clone)]
pub struct AnalysisReport {
    pub summary: AnalysisSummary,
    pub findings: Vec<Finding>,
    pub templates: Vec<TemplateCluster>,
}

impl AnalysisReport {
    /// Compute an overall 0-100 risk score and grade from findings.
    pub fn compute_risk(findings: &[Finding]) -> (u32, String) {
        if findings.is_empty() {
            return (0, "LOW".to_string());
        }
        let has_critical = findings.iter().any(|f| f.severity == Severity::Critical);
        let raw_sum: u32 = findings.iter().map(|f| f.severity.weight()).sum();
        let mut score = raw_sum.min(100);
        if has_critical && score < 80 {
            score = 80;
        }
        let grade = match score {
            80..=100 => "CRITICAL",
            55..=79 => "HIGH",
            25..=54 => "MEDIUM",
            _ => "LOW",
        };
        (score, grade.to_string())
    }
}
