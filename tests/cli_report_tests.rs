use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use logscout::cli::run_cli;
use logscout::engine::{AnalyzeOptions, analyze_paths};
use logscout::parser::{JsonValue, parse_json_value};
use logscout::report::{OutputFormat, render_report};
use logscout::synth::generate_demo_logs;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()))
}

#[test]
fn test_demo_generation_and_all_reporters() {
    let dir = unique_temp_dir("logscout-reporters");
    let files = generate_demo_logs(&dir).unwrap();
    assert_eq!(files.len(), 3);

    let report = analyze_paths(&files, &AnalyzeOptions::default()).unwrap();
    assert_eq!(report.summary.files_scanned, 3);
    assert!(report.summary.total_events > 100);
    assert!(report.summary.rule_findings >= 8);
    assert!(report.summary.ml_findings >= 1);
    assert_eq!(report.summary.risk_grade, "CRITICAL");

    // Text reporter
    let text = render_report(&report, OutputFormat::Text, false);
    assert!(text.contains("logscout Security Log Analysis"));
    assert!(text.contains("LS-003"));
    assert!(text.contains("LS-ML-001"));

    // JSON reporter must produce valid parseable JSON
    let json = render_report(&report, OutputFormat::Json, false);
    let parsed_json = parse_json_value(&json).expect("JSON report must be valid RFC 8259 JSON");
    assert!(matches!(parsed_json, JsonValue::Object(_)));

    // SARIF 2.1.0 reporter must produce valid JSON with SARIF schema
    let sarif = render_report(&report, OutputFormat::Sarif, false);
    let parsed_sarif = parse_json_value(&sarif).expect("SARIF report must be valid JSON");
    assert!(matches!(parsed_sarif, JsonValue::Object(_)));
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("\"ruleId\":\"LS-003\""));

    // Offline HTML reporter must be self-contained
    let html = render_report(&report, OutputFormat::Html, false);
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("logscout Security Analysis Report"));
    assert!(!html.contains("https://cdn."));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_subcommands_and_fail_on_gate() {
    let dir = unique_temp_dir("logscout-cli");
    let html_out = dir.join("report.html");
    let dir_str = dir.display().to_string();
    let html_str = html_out.display().to_string();

    assert_eq!(run_cli(&["version".to_string()]), 0);
    assert_eq!(run_cli(&["help".to_string()]), 0);
    assert_eq!(run_cli(&["unknown-cmd".to_string()]), 1);

    // Demo generates logs and writes HTML report
    let code = run_cli(&[
        "demo".to_string(),
        "--dir".to_string(),
        dir_str.clone(),
        "--output".to_string(),
        "html".to_string(),
        "--out-file".to_string(),
        html_str.clone(),
    ]);
    assert_eq!(code, 0);
    assert!(html_out.exists());

    // Analyze directory with --fail-on critical should exit with code 2
    let gate_code = run_cli(&[
        "analyze".to_string(),
        dir_str.clone(),
        "--output".to_string(),
        "json".to_string(),
        "--fail-on".to_string(),
        "critical".to_string(),
    ]);
    assert_eq!(gate_code, 2);

    // Templates command should succeed
    let tpl_code = run_cli(&[
        "templates".to_string(),
        dir_str,
        "--top".to_string(),
        "5".to_string(),
    ]);
    assert_eq!(tpl_code, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_report_sanitizes_terminal_ansi_and_html_xss() {
    use logscout::engine::analyze_events;
    use logscout::model::LogFormat;
    use logscout::parser::parse_str;

    let hostile = "198.51.100.5 - - [10/Dec/2026:12:00:01 +0000] \"GET /../../etc/passwd?x=\x1b[31m<script>alert(1)</script> HTTP/1.1\" 200 100 \"-\" \"curl/8\"";
    let events = parse_str(hostile, "hostile.log", LogFormat::HttpAccess);
    let report = analyze_events(&events, 1, &AnalyzeOptions::default());

    let text = render_report(&report, OutputFormat::Text, false);
    assert!(
        !text.contains('\x1b'),
        "terminal output must strip raw ESC bytes from untrusted log evidence"
    );

    let html = render_report(&report, OutputFormat::Html, false);
    assert!(
        !html.contains("<script>alert(1)</script>"),
        "HTML output must escape untrusted script tags"
    );
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let json = render_report(&report, OutputFormat::Json, false);
    assert!(parse_json_value(&json).is_ok());
}
