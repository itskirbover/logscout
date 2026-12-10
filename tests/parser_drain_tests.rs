use logscout::drain::{DrainConfig, DrainMiner, tokenize_and_mask};
use logscout::model::{EventKind, LogFormat};
use logscout::parser::{JsonValue, detect_format, parse_json_value, parse_line, parse_str};

#[test]
fn test_detect_formats() {
    assert_eq!(
        detect_format(r#"{"timestamp":"2026-12-10T14:22:01Z","user":"alice","action":"login"}"#),
        LogFormat::JsonAudit
    );
    assert_eq!(
        detect_format(
            r#"10.0.0.5 - - [10/Dec/2026:14:22:01 +0000] "GET /api/v1/users HTTP/1.1" 200 512 "-" "curl/8.5""#
        ),
        LogFormat::HttpAccess
    );
    assert_eq!(
        detect_format(
            "Dec 10 14:22:01 prod-ssh sshd[1042]: Failed password for invalid user admin from 203.0.113.55 port 51234 ssh2"
        ),
        LogFormat::SyslogAuth
    );
}

#[test]
fn test_parse_syslog_ssh_and_sudo() {
    let fail = parse_line(
        "Dec 10 02:14:05 prod-ssh sshd[1042]: Failed password for invalid user root from 198.51.100.42 port 55112 ssh2",
        "auth.log",
        1,
        LogFormat::Auto,
    );
    assert_eq!(fail.kind, EventKind::AuthFailure);
    assert_eq!(fail.user.as_deref(), Some("root"));
    assert_eq!(fail.source_ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(fail.hour, Some(2));
    assert!(fail.timestamp > 0);

    let ok = parse_line(
        "Dec 10 02:15:10 prod-ssh sshd[1049]: Accepted publickey for alice from 10.0.1.5 port 49012 ssh2",
        "auth.log",
        2,
        LogFormat::Auto,
    );
    assert_eq!(ok.kind, EventKind::AuthSuccess);
    assert_eq!(ok.user.as_deref(), Some("alice"));
    assert_eq!(ok.source_ip.as_deref(), Some("10.0.1.5"));

    let sudo = parse_line(
        "Dec 10 02:16:00 prod-ssh sudo: bob : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
        "auth.log",
        3,
        LogFormat::Auto,
    );
    assert_eq!(sudo.kind, EventKind::SudoCommand);
    assert_eq!(sudo.user.as_deref(), Some("bob"));
    assert_eq!(sudo.target.as_deref(), Some("/bin/bash"));
}

#[test]
fn test_parse_http_access_log() {
    let ev = parse_line(
        r#"198.51.100.77 - - [10/Dec/2026:14:22:01 +0000] "GET /../../etc/passwd HTTP/1.1" 403 182 "-" "sqlmap/1.8""#,
        "access.log",
        10,
        LogFormat::Auto,
    );
    assert_eq!(ev.format, LogFormat::HttpAccess);
    assert_eq!(ev.kind, EventKind::HttpRequest);
    assert_eq!(ev.source_ip.as_deref(), Some("198.51.100.77"));
    assert_eq!(ev.action, "GET");
    assert_eq!(ev.target.as_deref(), Some("/../../etc/passwd"));
    assert_eq!(ev.status_code, Some(403));
    assert_eq!(ev.bytes, Some(182));
    assert_eq!(ev.user_agent.as_deref(), Some("sqlmap/1.8"));
    assert_eq!(ev.hour, Some(14));
}

#[test]
fn test_parse_json_audit_log() {
    let line = r#"{"timestamp":"2026-12-10T03:45:12Z","source_ip":"203.0.113.9","user":"carol","action":"user_login","status":"success","geo":"JP","bytes":4096}"#;
    let ev = parse_line(line, "audit.jsonl", 5, LogFormat::Auto);
    assert_eq!(ev.format, LogFormat::JsonAudit);
    assert_eq!(ev.kind, EventKind::AuthSuccess);
    assert_eq!(ev.user.as_deref(), Some("carol"));
    assert_eq!(ev.source_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(ev.geo.as_deref(), Some("JP"));
    assert_eq!(ev.bytes, Some(4096));
    assert_eq!(ev.hour, Some(3));

    let raw = parse_json_value(r#"{"ok":true,"arr":[1,2,"hi"],"nested":{"a":null}}"#).unwrap();
    assert!(matches!(raw, JsonValue::Object(_)));
}

#[test]
fn test_parse_str_skips_blank_lines() {
    let data = "\nDec 10 10:00:00 host sshd[1]: Accepted password for alice from 10.0.0.1 port 1234 ssh2\n\n";
    let events = parse_str(data, "mem.log", LogFormat::Auto);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].line_number, 2);
}

#[test]
fn test_drain_masks_and_clusters_templates() {
    let masked =
        tokenize_and_mask("Failed password for alice from 203.0.113.10 port 51234 req=0xdeadbeef");
    assert!(masked.contains(&"<IP>".to_string()));
    assert!(masked.contains(&"<NUM>".to_string()));
    assert!(masked.contains(&"req=<HEX>".to_string()));

    let mut miner = DrainMiner::new(DrainConfig::default());
    let c1 = miner.ingest("Failed password for alice from 203.0.113.10 port 51234 ssh2");
    let c2 = miner.ingest("Failed password for bob from 198.51.100.7 port 60111 ssh2");
    let c3 = miner.ingest("Failed password for carol from 192.0.2.5 port 44122 ssh2");
    let c4 = miner.ingest("Kernel panic fatal memory corruption at 0x0000deadbeef");

    assert_eq!(c1, c2);
    assert_eq!(c2, c3);
    assert_ne!(c1, c4);
    assert_eq!(miner.cluster_count(), 2);

    // Rare event must have higher Shannon surprisal than frequent template.
    assert!(miner.surprisal_bits(c4) > miner.surprisal_bits(c1));

    let templates = miner.templates();
    assert_eq!(templates[0].count, 3);
    assert!(templates[0].pattern.contains("<*>"));
    assert!(templates[0].pattern.contains("<IP>"));
}

#[test]
fn test_json_depth_limit_and_iso8601_timezone_offset() {
    let deep = format!("{}{}", "[".repeat(128), "]".repeat(128));
    let err = parse_json_value(&deep).unwrap_err();
    assert!(err.contains("depth"), "expected depth error, got: {err}");

    let utc = parse_line(
        r#"{"timestamp":"2026-12-10T10:00:00Z","user":"alice","action":"login","status":"ok"}"#,
        "a.jsonl",
        1,
        LogFormat::JsonAudit,
    );
    let plus4 = parse_line(
        r#"{"timestamp":"2026-12-10T14:00:00+04:00","user":"alice","action":"login","status":"ok"}"#,
        "a.jsonl",
        2,
        LogFormat::JsonAudit,
    );
    assert_eq!(utc.timestamp, plus4.timestamp);
}

#[test]
fn test_drain_caps_tokens_and_handles_empty_messages() {
    let mut miner = DrainMiner::new(DrainConfig::default());
    let empty_id = miner.ingest("   \t  ");
    assert_eq!(miner.templates()[0].pattern, "<EMPTY>");
    assert_eq!(miner.ingest(""), empty_id);

    let flooded = vec!["tok"; 500].join(" ");
    let tokens = tokenize_and_mask(&flooded);
    assert_eq!(tokens.len(), 128);
    let _ = miner.ingest(&flooded);
    assert_eq!(miner.cluster_count(), 2);
}
