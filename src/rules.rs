use std::collections::{BTreeMap, BTreeSet};

use crate::model::{EventKind, Finding, LogEvent, Severity};

/// Tunable thresholds for the MITRE ATT&CK security rule engine.
#[derive(Debug, Clone)]
pub struct RuleConfig {
    pub brute_force_threshold: usize,
    pub brute_force_window_secs: i64,
    pub password_spray_users: usize,
    pub compromise_prior_failures: usize,
    pub scanner_error_threshold: usize,
    pub sudo_failure_threshold: usize,
    pub impossible_travel_window_secs: i64,
    pub exfil_min_bytes: u64,
    pub exfil_multiplier: f64,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            brute_force_threshold: 6,
            brute_force_window_secs: 300,
            password_spray_users: 4,
            compromise_prior_failures: 5,
            scanner_error_threshold: 10,
            sudo_failure_threshold: 3,
            impossible_travel_window_secs: 7_200,
            exfil_min_bytes: 5 * 1024 * 1024, // 5 MiB
            exfil_multiplier: 5.0,
        }
    }
}

/// Evaluate all built-in MITRE ATT&CK security detection rules over normalized events.
pub fn evaluate_rules(events: &[LogEvent], cfg: &RuleConfig) -> Vec<Finding> {
    let mut findings = Vec::new();
    detect_auth_attacks(events, cfg, &mut findings);
    detect_web_injections_and_traversal(events, &mut findings);
    detect_web_scanners(events, cfg, &mut findings);
    detect_sudo_abuse(events, cfg, &mut findings);
    detect_impossible_travel(events, cfg, &mut findings);
    detect_bulk_exfiltration(events, cfg, &mut findings);
    findings
}

fn detect_auth_attacks(events: &[LogEvent], cfg: &RuleConfig, out: &mut Vec<Finding>) {
    let mut failures_by_ip: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    let mut successes_by_ip: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();

    for ev in events {
        let Some(ip) = &ev.source_ip else {
            continue;
        };
        match ev.kind {
            EventKind::AuthFailure => failures_by_ip.entry(ip.clone()).or_default().push(ev),
            EventKind::AuthSuccess => successes_by_ip.entry(ip.clone()).or_default().push(ev),
            _ => {}
        }
    }

    for (ip, mut fails) in failures_by_ip {
        fails.sort_by_key(|e| (e.timestamp, e.line_number));

        // LS-001: Sliding-window brute-force burst.
        let mut best_window: (usize, usize) = (0, 0);
        let mut left = 0usize;
        for right in 0..fails.len() {
            while fails[right].timestamp > 0
                && fails[left].timestamp > 0
                && fails[right].timestamp - fails[left].timestamp > cfg.brute_force_window_secs
            {
                left += 1;
            }
            if right - left + 1 > best_window.1 - best_window.0 {
                best_window = (left, right + 1);
            }
        }
        let burst = &fails[best_window.0..best_window.1];
        if burst.len() >= cfg.brute_force_threshold {
            let users: BTreeSet<&str> = burst.iter().filter_map(|e| e.user.as_deref()).collect();
            let severity = if burst.len() >= cfg.brute_force_threshold * 3 {
                Severity::Critical
            } else {
                Severity::High
            };
            out.push(Finding {
                id: "LS-001".to_string(),
                title: "Authentication Brute-Force Burst".to_string(),
                source: "rule".to_string(),
                severity,
                mitre_tactic: "Credential Access".to_string(),
                mitre_technique: "T1110.001".to_string(),
                score: (0.75 + (burst.len() as f64 / 40.0)).min(0.99),
                entity: ip.clone(),
                source_file: burst[0].source_file.clone(),
                line_numbers: burst.iter().map(|e| e.line_number).take(20).collect(),
                description: format!(
                    "Source IP {ip} generated {} authentication failures within {}s targeting {} distinct user(s).",
                    burst.len(),
                    cfg.brute_force_window_secs,
                    users.len().max(1)
                ),
                evidence: burst.iter().take(4).map(|e| e.raw_line.clone()).collect(),
                attributions: Vec::new(),
            });
        }

        // LS-002: Password spraying (single IP probing many distinct usernames).
        let distinct_users: BTreeSet<&str> =
            fails.iter().filter_map(|e| e.user.as_deref()).collect();
        if distinct_users.len() >= cfg.password_spray_users {
            let user_preview: Vec<&str> = distinct_users.iter().copied().take(6).collect();
            out.push(Finding {
                id: "LS-002".to_string(),
                title: "Password Spraying Across Multiple Accounts".to_string(),
                source: "rule".to_string(),
                severity: Severity::High,
                mitre_tactic: "Credential Access".to_string(),
                mitre_technique: "T1110.003".to_string(),
                score: (0.72 + (distinct_users.len() as f64 / 25.0)).min(0.98),
                entity: ip.clone(),
                source_file: fails[0].source_file.clone(),
                line_numbers: fails.iter().map(|e| e.line_number).take(20).collect(),
                description: format!(
                    "Source IP {ip} failed authentication across {} distinct usernames (e.g. {}).",
                    distinct_users.len(),
                    user_preview.join(", ")
                ),
                evidence: fails.iter().take(4).map(|e| e.raw_line.clone()).collect(),
                attributions: Vec::new(),
            });
        }

        // LS-003: Auth success following repeated failures from the same IP.
        if let Some(successes) = successes_by_ip.get(&ip) {
            for ok_ev in successes {
                let prior_fails = fails
                    .iter()
                    .filter(|f| {
                        if ok_ev.timestamp > 0 && f.timestamp > 0 {
                            f.timestamp <= ok_ev.timestamp
                        } else {
                            f.line_number < ok_ev.line_number
                        }
                    })
                    .count();
                if prior_fails >= cfg.compromise_prior_failures {
                    let acct = ok_ev.user.as_deref().unwrap_or("unknown");
                    let mut evidence: Vec<String> =
                        fails.iter().take(2).map(|e| e.raw_line.clone()).collect();
                    evidence.push(ok_ev.raw_line.clone());
                    out.push(Finding {
                        id: "LS-003".to_string(),
                        title: "Successful Login Following Brute-Force Failures".to_string(),
                        source: "rule".to_string(),
                        severity: Severity::Critical,
                        mitre_tactic: "Initial Access".to_string(),
                        mitre_technique: "T1078".to_string(),
                        score: 0.97,
                        entity: format!("{ip} ({acct})"),
                        source_file: ok_ev.source_file.clone(),
                        line_numbers: vec![ok_ev.line_number],
                        description: format!(
                            "Source IP {ip} authenticated successfully as '{acct}' after {prior_fails} prior authentication failures."
                        ),
                        evidence,
                        attributions: Vec::new(),
                    });
                    break;
                }
            }
        }
    }
}

fn detect_web_injections_and_traversal(events: &[LogEvent], out: &mut Vec<Finding>) {
    let mut traversal_by_ip: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    let mut injection_by_ip: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();

    for ev in events {
        let Some(target) = &ev.target else {
            continue;
        };
        let decoded = percent_decode_iterative(target, 3).to_ascii_lowercase();
        let entity = ev
            .source_ip
            .clone()
            .or_else(|| ev.user.clone())
            .unwrap_or_else(|| "unknown".to_string());

        if looks_like_traversal(&decoded) {
            traversal_by_ip.entry(entity.clone()).or_default().push(ev);
        }
        if looks_like_sqli_or_cmdi(&decoded) {
            injection_by_ip.entry(entity).or_default().push(ev);
        }
    }

    for (entity, hits) in traversal_by_ip {
        let has_200 = hits.iter().any(|e| e.status_code == Some(200));
        out.push(Finding {
            id: "LS-004".to_string(),
            title: "Path Traversal / Local File Inclusion Probe".to_string(),
            source: "rule".to_string(),
            severity: if has_200 {
                Severity::Critical
            } else {
                Severity::High
            },
            mitre_tactic: "Initial Access".to_string(),
            mitre_technique: "T1190".to_string(),
            score: if has_200 { 0.96 } else { 0.86 },
            entity: entity.clone(),
            source_file: hits[0].source_file.clone(),
            line_numbers: hits.iter().map(|e| e.line_number).take(20).collect(),
            description: format!(
                "Entity {entity} sent {} path-traversal / LFI probe request(s){}.",
                hits.len(),
                if has_200 {
                    " (at least one returned HTTP 200!)"
                } else {
                    ""
                }
            ),
            evidence: hits.iter().take(4).map(|e| e.raw_line.clone()).collect(),
            attributions: Vec::new(),
        });
    }

    for (entity, hits) in injection_by_ip {
        out.push(Finding {
            id: "LS-005".to_string(),
            title: "SQL / Command Injection Probe".to_string(),
            source: "rule".to_string(),
            severity: Severity::High,
            mitre_tactic: "Initial Access".to_string(),
            mitre_technique: "T1190".to_string(),
            score: 0.88,
            entity: entity.clone(),
            source_file: hits[0].source_file.clone(),
            line_numbers: hits.iter().map(|e| e.line_number).take(20).collect(),
            description: format!(
                "Entity {entity} sent {} request(s) containing SQL or OS command injection signatures.",
                hits.len()
            ),
            evidence: hits.iter().take(4).map(|e| e.raw_line.clone()).collect(),
            attributions: Vec::new(),
        });
    }
}

fn detect_web_scanners(events: &[LogEvent], cfg: &RuleConfig, out: &mut Vec<Finding>) {
    const SCANNER_UAS: &[&str] = &[
        "sqlmap",
        "nikto",
        "gobuster",
        "ffuf",
        "nuclei",
        "dirbuster",
        "wpscan",
        "masscan",
        "acunetix",
        "nessus",
    ];

    let mut http_by_ip: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    for ev in events {
        if ev.kind == EventKind::HttpRequest
            && let Some(ip) = &ev.source_ip
        {
            http_by_ip.entry(ip.clone()).or_default().push(ev);
        }
    }

    for (ip, reqs) in http_by_ip {
        let mut scanner_hits: Vec<&LogEvent> = Vec::new();
        let mut error_hits: Vec<&LogEvent> = Vec::new();

        for ev in &reqs {
            if let Some(ua) = &ev.user_agent {
                let lower = ua.to_ascii_lowercase();
                if SCANNER_UAS.iter().any(|sig| lower.contains(sig)) {
                    scanner_hits.push(ev);
                }
            }
            if matches!(ev.status_code, Some(401 | 403 | 404)) {
                error_hits.push(ev);
            }
        }

        let err_ratio = if reqs.is_empty() {
            0.0
        } else {
            error_hits.len() as f64 / reqs.len() as f64
        };

        if !scanner_hits.is_empty()
            || (error_hits.len() >= cfg.scanner_error_threshold && err_ratio >= 0.60)
        {
            let sample = if !scanner_hits.is_empty() {
                &scanner_hits
            } else {
                &error_hits
            };
            let reason = if !scanner_hits.is_empty() {
                format!(
                    "known security scanner User-Agent matched on {} request(s) ({}/{} HTTP 4xx errors)",
                    scanner_hits.len(),
                    error_hits.len(),
                    reqs.len()
                )
            } else {
                format!(
                    "{}/{} requests ({:.0}%) returned HTTP 401/403/404",
                    error_hits.len(),
                    reqs.len(),
                    err_ratio * 100.0
                )
            };
            out.push(Finding {
                id: "LS-006".to_string(),
                title: "Automated Web Scanning / Directory Enumeration".to_string(),
                source: "rule".to_string(),
                severity: Severity::Medium,
                mitre_tactic: "Reconnaissance".to_string(),
                mitre_technique: "T1595.003".to_string(),
                score: if !scanner_hits.is_empty() { 0.85 } else { 0.72 },
                entity: ip.clone(),
                source_file: sample[0].source_file.clone(),
                line_numbers: sample.iter().map(|e| e.line_number).take(20).collect(),
                description: format!(
                    "Source IP {ip} exhibited web enumeration behavior: {reason}."
                ),
                evidence: sample.iter().take(4).map(|e| e.raw_line.clone()).collect(),
                attributions: Vec::new(),
            });
        }
    }
}

fn detect_sudo_abuse(events: &[LogEvent], cfg: &RuleConfig, out: &mut Vec<Finding>) {
    const DANGEROUS_CMDS: &[&str] = &[
        "/bin/sh",
        "/bin/bash",
        "/bin/zsh",
        "su -",
        "/etc/shadow",
        "sudoers",
        "visudo",
        "chmod +s",
        "chmod 4755",
        "nc -e",
        "python3 -c",
    ];

    let mut sudo_fails_by_user: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    let mut risky_sudo_by_user: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();

    for ev in events {
        let actor = ev.user.clone().unwrap_or_else(|| "unknown".to_string());
        match ev.kind {
            EventKind::SudoFailure => {
                sudo_fails_by_user.entry(actor).or_default().push(ev);
            }
            EventKind::SudoCommand => {
                if let Some(cmd) = &ev.target {
                    let lower = cmd.to_ascii_lowercase();
                    if DANGEROUS_CMDS.iter().any(|d| lower.contains(d)) {
                        risky_sudo_by_user.entry(actor).or_default().push(ev);
                    }
                }
            }
            _ => {}
        }
    }

    for (user, hits) in sudo_fails_by_user {
        if hits.len() >= cfg.sudo_failure_threshold {
            out.push(Finding {
                id: "LS-007".to_string(),
                title: "Repeated Sudo Authentication Failures".to_string(),
                source: "rule".to_string(),
                severity: Severity::High,
                mitre_tactic: "Privilege Escalation".to_string(),
                mitre_technique: "T1548.003".to_string(),
                score: 0.84,
                entity: user.clone(),
                source_file: hits[0].source_file.clone(),
                line_numbers: hits.iter().map(|e| e.line_number).take(20).collect(),
                description: format!(
                    "User '{user}' triggered {} sudo authentication/authorization failures.",
                    hits.len()
                ),
                evidence: hits.iter().take(4).map(|e| e.raw_line.clone()).collect(),
                attributions: Vec::new(),
            });
        }
    }

    for (user, hits) in risky_sudo_by_user {
        out.push(Finding {
            id: "LS-007".to_string(),
            title: "High-Risk Privileged Sudo Command Execution".to_string(),
            source: "rule".to_string(),
            severity: Severity::High,
            mitre_tactic: "Privilege Escalation".to_string(),
            mitre_technique: "T1548.003".to_string(),
            score: 0.82,
            entity: user.clone(),
            source_file: hits[0].source_file.clone(),
            line_numbers: hits.iter().map(|e| e.line_number).take(20).collect(),
            description: format!(
                "User '{user}' executed {} high-risk privileged command(s) via sudo (e.g. shell spawn or sensitive file access).",
                hits.len()
            ),
            evidence: hits.iter().take(4).map(|e| e.raw_line.clone()).collect(),
            attributions: Vec::new(),
        });
    }
}

fn detect_impossible_travel(events: &[LogEvent], cfg: &RuleConfig, out: &mut Vec<Finding>) {
    let mut logins_by_user: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    for ev in events {
        if ev.kind == EventKind::AuthSuccess
            && ev.geo.is_some()
            && let Some(user) = &ev.user
        {
            logins_by_user.entry(user.clone()).or_default().push(ev);
        }
    }

    for (user, mut logins) in logins_by_user {
        logins.sort_by_key(|e| (e.timestamp, e.line_number));
        for pair in logins.windows(2) {
            let prev = pair[0];
            let curr = pair[1];
            let (Some(g1), Some(g2)) = (&prev.geo, &curr.geo) else {
                continue;
            };
            if g1 != g2 && prev.timestamp > 0 && curr.timestamp > 0 {
                let delta = (curr.timestamp - prev.timestamp).abs();
                if delta <= cfg.impossible_travel_window_secs {
                    out.push(Finding {
                        id: "LS-008".to_string(),
                        title: "Impossible Travel / Rapid Multi-Geo Authentication".to_string(),
                        source: "rule".to_string(),
                        severity: Severity::High,
                        mitre_tactic: "Defense Evasion".to_string(),
                        mitre_technique: "T1078".to_string(),
                        score: 0.90,
                        entity: user.clone(),
                        source_file: curr.source_file.clone(),
                        line_numbers: vec![prev.line_number, curr.line_number],
                        description: format!(
                            "User '{user}' logged in from '{g1}' and then '{g2}' only {} minute(s) apart.",
                            delta / 60
                        ),
                        evidence: vec![prev.raw_line.clone(), curr.raw_line.clone()],
                        attributions: Vec::new(),
                    });
                    break;
                }
            }
        }
    }
}

fn detect_bulk_exfiltration(events: &[LogEvent], cfg: &RuleConfig, out: &mut Vec<Finding>) {
    let mut bytes_by_entity: BTreeMap<String, (u64, Vec<&LogEvent>)> = BTreeMap::new();
    for ev in events {
        let Some(b) = ev.bytes else {
            continue;
        };
        let entity = ev
            .user
            .clone()
            .or_else(|| ev.source_ip.clone())
            .unwrap_or_else(|| "unknown".to_string());
        let entry = bytes_by_entity
            .entry(entity)
            .or_insert_with(|| (0, Vec::new()));
        entry.0 = entry.0.saturating_add(b);
        entry.1.push(ev);
    }

    if bytes_by_entity.is_empty() {
        return;
    }

    let mut totals: Vec<u64> = bytes_by_entity.values().map(|(total, _)| *total).collect();
    totals.sort_unstable();
    let median = totals[totals.len() / 2].max(1) as f64;

    for (entity, (total, mut evs)) in bytes_by_entity {
        let ratio = (total as f64) / median;
        if total >= cfg.exfil_min_bytes && (totals.len() < 3 || ratio >= cfg.exfil_multiplier) {
            evs.sort_by_key(|a| std::cmp::Reverse(a.bytes.unwrap_or(0)));
            let mib = (total as f64) / (1024.0 * 1024.0);
            out.push(Finding {
                id: "LS-009".to_string(),
                title: "Bulk Data Exfiltration / Unusual Transfer Spike".to_string(),
                source: "rule".to_string(),
                severity: Severity::High,
                mitre_tactic: "Exfiltration".to_string(),
                mitre_technique: "T1048".to_string(),
                score: (0.78 + (ratio / 50.0)).min(0.96),
                entity: entity.clone(),
                source_file: evs[0].source_file.clone(),
                line_numbers: evs.iter().map(|e| e.line_number).take(10).collect(),
                description: format!(
                    "Entity '{entity}' transferred {mib:.2} MiB ({ratio:.1}x median entity volume)."
                ),
                evidence: evs.iter().take(3).map(|e| e.raw_line.clone()).collect(),
                attributions: Vec::new(),
            });
        }
    }
}

pub(crate) fn percent_decode_iterative(input: &str, max_passes: usize) -> String {
    let mut current = input.to_string();
    for _ in 0..max_passes {
        let next = percent_decode_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

pub(crate) fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn looks_like_traversal(lower_path: &str) -> bool {
    lower_path.contains("../")
        || lower_path.contains("..\\")
        || lower_path.contains("/etc/passwd")
        || lower_path.contains("/etc/shadow")
        || lower_path.contains("win.ini")
        || lower_path.contains("boot.ini")
        || lower_path.contains("/proc/self/environ")
}

fn looks_like_sqli_or_cmdi(lower_path: &str) -> bool {
    const SIGNATURES: &[&str] = &[
        "union select",
        "union+select",
        "union%20select",
        "' or 1=1",
        "' or '1'='1",
        "or 1=1--",
        "information_schema",
        "sleep(",
        "benchmark(",
        "waitfor delay",
        "; cat ",
        "| cat ",
        "; id",
        "| whoami",
        "$(",
    ];
    SIGNATURES.iter().any(|sig| lower_path.contains(sig))
}
