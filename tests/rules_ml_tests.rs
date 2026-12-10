use logscout::drain::{DrainConfig, DrainMiner};
use logscout::ml::{IsolationForest, MlConfig, detect_ml_anomalies, harmonic_c, shannon_entropy};
use logscout::model::{LogFormat, Severity};
use logscout::parser::parse_str;
use logscout::rules::{RuleConfig, evaluate_rules};

#[test]
fn test_brute_force_spray_and_compromise_rules() {
    let mut lines = Vec::new();
    let users = ["root", "admin", "ubuntu", "deploy", "postgres", "alice"];
    for (i, u) in users.iter().enumerate() {
        lines.push(format!(
            "Dec 10 03:00:{:02} prod sshd[100]: Failed password for invalid user {u} from 198.51.100.99 port {} ssh2",
            i * 5,
            40000 + i
        ));
    }
    lines.push(
        "Dec 10 03:00:45 prod sshd[101]: Accepted password for alice from 198.51.100.99 port 40100 ssh2"
            .to_string(),
    );

    let events = parse_str(&lines.join("\n"), "auth.log", LogFormat::SyslogAuth);
    let findings = evaluate_rules(&events, &RuleConfig::default());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();

    assert!(ids.contains(&"LS-001"), "expected LS-001 brute force");
    assert!(ids.contains(&"LS-002"), "expected LS-002 password spray");
    assert!(ids.contains(&"LS-003"), "expected LS-003 compromise");

    let compromise = findings.iter().find(|f| f.id == "LS-003").unwrap();
    assert_eq!(compromise.severity, Severity::Critical);
}

#[test]
fn test_web_traversal_sqli_and_scanner_rules() {
    let mut lines = vec![
        r#"203.0.113.50 - - [10/Dec/2026:12:00:01 +0000] "GET /static/../../etc/passwd HTTP/1.1" 200 1024 "-" "curl/8.0""#.to_string(),
        r#"203.0.113.50 - - [10/Dec/2026:12:00:02 +0000] "GET /search?q=1%27%20OR%201=1-- HTTP/1.1" 500 221 "-" "sqlmap/1.8""#.to_string(),
    ];
    for i in 0..12 {
        lines.push(format!(
            r#"192.0.2.88 - - [10/Dec/2026:12:01:{i:02} +0000] "GET /admin-{i} HTTP/1.1" 404 150 "-" "Mozilla/5.0""#
        ));
    }

    let events = parse_str(&lines.join("\n"), "access.log", LogFormat::HttpAccess);
    let findings = evaluate_rules(&events, &RuleConfig::default());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();

    assert!(ids.contains(&"LS-004"), "expected LS-004 path traversal");
    assert!(ids.contains(&"LS-005"), "expected LS-005 SQLi probe");
    assert!(ids.contains(&"LS-006"), "expected LS-006 web scanner");

    let traversal = findings.iter().find(|f| f.id == "LS-004").unwrap();
    assert_eq!(traversal.severity, Severity::Critical);
}

#[test]
fn test_sudo_impossible_travel_and_exfil_rules() {
    let sudo_log = "\
Dec 10 04:01:00 host sudo: mallory : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/sh
Dec 10 04:01:05 host sudo: mallory : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/sh
Dec 10 04:01:10 host sudo: mallory : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/sh
Dec 10 04:02:00 host sudo: mallory : TTY=pts/0 ; PWD=/home/mallory ; USER=root ; COMMAND=/bin/bash";

    let sudo_events = parse_str(sudo_log, "auth.log", LogFormat::SyslogAuth);
    let sudo_findings = evaluate_rules(&sudo_events, &RuleConfig::default());
    assert!(sudo_findings.iter().any(|f| f.id == "LS-007"));

    let audit_log = r#"
{"timestamp":"2026-12-10T10:00:00Z","source_ip":"10.1.0.1","user":"alice","action":"user_login","status":"success","geo":"US","bytes":1024}
{"timestamp":"2026-12-10T10:15:00Z","source_ip":"185.199.10.2","user":"alice","action":"user_login","status":"success","geo":"DE","bytes":1024}
{"timestamp":"2026-12-10T10:20:00Z","source_ip":"10.1.0.2","user":"bob","action":"download","status":"ok","bytes":4096}
{"timestamp":"2026-12-10T10:21:00Z","source_ip":"10.1.0.3","user":"carol","action":"download","status":"ok","bytes":8192}
{"timestamp":"2026-12-10T10:22:00Z","source_ip":"185.199.10.2","user":"alice","action":"export_table","status":"ok","bytes":25000000}
"#;
    let audit_events = parse_str(audit_log, "audit.jsonl", LogFormat::JsonAudit);
    let audit_findings = evaluate_rules(&audit_events, &RuleConfig::default());
    let ids: Vec<&str> = audit_findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"LS-008"), "expected LS-008 impossible travel");
    assert!(ids.contains(&"LS-009"), "expected LS-009 bulk exfil");
}

#[test]
fn test_isolation_forest_separates_outlier() {
    assert!((harmonic_c(2) - 1.0).abs() < 1e-9);
    assert!(shannon_entropy("aaaaaaaaaa") < 1e-9);
    assert!(shannon_entropy("a1B2c3D4e5F6g7H8") > 3.5);

    // 25 normal points tightly clustered around (1.0, 0.1, 2.0) + 1 extreme outlier.
    let mut data: Vec<Vec<f64>> = (0..25)
        .map(|i| {
            let jitter = (i as f64) * 0.02;
            vec![1.0 + jitter, 0.05 + jitter * 0.5, 2.0 + jitter]
        })
        .collect();
    data.push(vec![15.0, 0.99, 25.0]);

    let forest = IsolationForest::fit(&data, 128, 64, 42);
    let normal_score = forest.score(&data[5]);
    let outlier_score = forest.score(data.last().unwrap());

    assert!(
        outlier_score > normal_score + 0.18,
        "expected outlier ({outlier_score:.3}) to score well above normal ({normal_score:.3})"
    );
    assert!(outlier_score > 0.65);
}

#[test]
fn test_ml_entity_anomaly_pipeline_with_attributions() {
    let mut lines = Vec::new();
    // 12 normal daytime users with clean requests.
    for u in 0..12 {
        for r in 0..4 {
            lines.push(format!(
                r#"10.0.1.{u} - user{u} [10/Dec/2026:14:0{r}:00 +0000] "GET /api/v1/items HTTP/1.1" 200 1200 "-" "Mozilla/5.0""#
            ));
        }
    }
    // 1 highly anomalous actor at 02:00 with high failures, high entropy paths, and huge transfer.
    for r in 0..30 {
        lines.push(format!(
            r#"203.0.113.250 - - [10/Dec/2026:02:10:{r:02} +0000] "POST /x9K2pQ7mZ{r}vR8tL4nW0cB6yH3jF5 HTTP/1.1" 403 950000 "-" "custom-bot""#
        ));
    }

    let events = parse_str(&lines.join("\n"), "access.log", LogFormat::HttpAccess);
    let mut miner = DrainMiner::new(DrainConfig::default());
    let cids: Vec<usize> = events.iter().map(|e| miner.ingest(&e.message)).collect();
    let surprisals: Vec<f64> = cids.iter().map(|&c| miner.surprisal_bits(c)).collect();

    let findings = detect_ml_anomalies(&events, &surprisals, &MlConfig::default());
    assert!(
        findings.iter().any(|f| f.entity == "203.0.113.250"),
        "expected Isolation Forest to flag 203.0.113.250, got: {findings:?}"
    );
    let anom = findings
        .iter()
        .find(|f| f.entity == "203.0.113.250")
        .unwrap();
    assert!(!anom.attributions.is_empty());
}

#[test]
fn test_double_encoded_traversal_and_sqli_detected() {
    let log = r#"
198.51.100.61 - - [10/Dec/2026:12:00:01 +0000] "GET /files/%252e%252e/%252e%252e/etc/passwd HTTP/1.1" 403 120 "-" "curl/8.0"
198.51.100.62 - - [10/Dec/2026:12:00:02 +0000] "GET /items?id=1%2527%2520OR%25201%253D1-- HTTP/1.1" 500 120 "-" "curl/8.0"
"#;
    let events = parse_str(log, "access.log", LogFormat::HttpAccess);
    let findings = evaluate_rules(&events, &RuleConfig::default());
    let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
    assert!(ids.contains(&"LS-004"), "double-encoded traversal missed");
    assert!(ids.contains(&"LS-005"), "double-encoded SQLi missed");
}

#[test]
fn test_isolation_forest_handles_constant_and_non_finite_features() {
    let constant = vec![vec![1.0, 2.0, 3.0]; 10];
    let forest = IsolationForest::fit(&constant, 32, 10, 7);
    let s = forest.score(&[1.0, 2.0, 3.0]);
    assert!(s.is_finite() && (0.0..=1.0).contains(&s));

    let dirty = vec![
        vec![f64::NAN, 1.0, f64::INFINITY],
        vec![0.0, 1.0, 2.0],
        vec![0.1, 1.1, 2.1],
        vec![0.2, 1.2, 2.2],
        vec![0.3, 1.3, 2.3],
    ];
    let dirty_forest = IsolationForest::fit(&dirty, 32, 5, 9);
    let dirty_score = dirty_forest.score(&[f64::NAN, f64::NEG_INFINITY, 0.0]);
    assert!(dirty_score.is_finite() && (0.0..=1.0).contains(&dirty_score));
}
