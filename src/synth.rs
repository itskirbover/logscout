use std::fs;
use std::path::{Path, PathBuf};

/// Generate a safe, self-contained set of synthetic log files (`auth.log`, `access.log`,
/// `cloud_audit.jsonl`) containing benign baseline traffic plus embedded realistic attack
/// scenarios so anyone can test `logscout` offline in seconds.
pub fn generate_demo_logs(dir: &Path) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create demo directory '{}': {e}", dir.display()))?;

    let auth_path = dir.join("auth.log");
    let http_path = dir.join("access.log");
    let audit_path = dir.join("cloud_audit.jsonl");

    fs::write(&auth_path, build_auth_log())
        .map_err(|e| format!("failed to write '{}': {e}", auth_path.display()))?;
    fs::write(&http_path, build_http_log())
        .map_err(|e| format!("failed to write '{}': {e}", http_path.display()))?;
    fs::write(&audit_path, build_audit_log())
        .map_err(|e| format!("failed to write '{}': {e}", audit_path.display()))?;

    Ok(vec![auth_path, http_path, audit_path])
}

fn build_auth_log() -> String {
    let mut lines = Vec::new();
    let normal_users = [
        "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy",
    ];
    for (i, u) in normal_users.iter().enumerate() {
        for login in 0..3 {
            lines.push(format!(
                "Dec 10 {:02}:{:02}:{:02} prod-bastion sshd[{}]: Accepted publickey for {u} from 10.20.1.{} port {} ssh2",
                9 + (i % 7),
                10 + login * 12,
                15 + i,
                1200 + i * 10 + login,
                10 + i,
                42000 + i * 100 + login
            ));
        }
    }
    lines.push(
        "Dec 10 11:05:12 prod-bastion sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl status nginx"
            .to_string(),
    );
    lines.push(
        "Dec 10 13:20:44 prod-bastion sudo: bob : TTY=pts/1 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/journalctl -u api -n 50"
            .to_string(),
    );

    // Embedded scenario: SSH password spray + brute force -> compromise -> sudo shell spawn.
    let targets = [
        "root", "admin", "ubuntu", "postgres", "git", "backup", "oracle", "deploy",
    ];
    for (i, u) in targets.iter().enumerate() {
        for attempt in 0..2 {
            lines.push(format!(
                "Dec 10 02:14:{:02} prod-bastion sshd[{}]: Failed password for invalid user {u} from 198.51.100.77 port {} ssh2",
                (i * 3 + attempt) % 58,
                5100 + i * 2 + attempt,
                53000 + i * 10 + attempt
            ));
        }
    }
    lines.push(
        "Dec 10 02:15:11 prod-bastion sshd[5199]: Accepted password for deploy from 198.51.100.77 port 53991 ssh2"
            .to_string(),
    );
    for i in 0..3 {
        lines.push(format!(
            "Dec 10 02:16:{:02} prod-bastion sudo: deploy : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash",
            10 + i * 7
        ));
    }
    lines.push(
        "Dec 10 02:17:02 prod-bastion sudo: deploy : TTY=pts/2 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"
            .to_string(),
    );

    lines.join("\n") + "\n"
}

fn build_http_log() -> String {
    let mut lines = Vec::new();
    let paths = [
        "/",
        "/docs/getting-started",
        "/api/v1/projects",
        "/api/v1/health",
        "/assets/app.js",
    ];
    for client in 0..12 {
        for (j, p) in paths.iter().enumerate() {
            lines.push(format!(
                r#"10.30.0.{} - - [10/Dec/2026:{:02}:{:02}:{:02} +0000] "GET {p} HTTP/1.1" 200 {} "-" "Mozilla/5.0 (X11; Linux x86_64)""#,
                10 + client,
                10 + (client % 8),
                10 + j * 8,
                10 + client,
                1200 + j * 350
            ));
        }
    }

    // Embedded scenario: Web scanner + path traversal + SQLi probes.
    lines.push(
        r#"203.0.113.42 - - [10/Dec/2026:03:11:01 +0000] "GET /static/../../etc/passwd HTTP/1.1" 200 2418 "-" "curl/8.5.0""#
            .to_string(),
    );
    lines.push(
        r#"203.0.113.42 - - [10/Dec/2026:03:11:03 +0000] "GET /api/search?q=1%27%20OR%201=1-- HTTP/1.1" 500 412 "-" "sqlmap/1.8.4""#
            .to_string(),
    );
    lines.push(
        r#"203.0.113.42 - - [10/Dec/2026:03:11:05 +0000] "GET /api/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 500 509 "-" "sqlmap/1.8.4""#
            .to_string(),
    );
    for i in 0..14 {
        lines.push(format!(
            r#"203.0.113.42 - - [10/Dec/2026:03:11:{:02} +0000] "GET /admin-backup-{i}.zip HTTP/1.1" 404 189 "-" "gobuster/3.6""#,
            10 + i
        ));
    }

    // Embedded stealth behavioral outlier for Isolation Forest (off-hours, high entropy, 403s).
    for i in 0..22 {
        lines.push(format!(
            r#"192.0.2.211 - - [10/Dec/2026:02:30:{:02} +0000] "POST /v2/sync/a9K3mP{i:02}xQ7rT2wN8zB5vL4cH1jF6 HTTP/1.1" 403 185000 "-" "python-urllib/3.12""#,
            i * 2
        ));
    }

    lines.join("\n") + "\n"
}

fn build_audit_log() -> String {
    let mut lines = Vec::new();
    let users = [
        "alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
    ];
    for (i, u) in users.iter().enumerate() {
        lines.push(format!(
            r#"{{"timestamp":"2026-12-10T14:{:02}:00Z","source_ip":"10.40.0.{}","user":"{u}","action":"user_login","status":"success","geo":"US","resource":"/console","bytes":2048}}"#,
            10 + i * 3,
            10 + i
        ));
        lines.push(format!(
            r#"{{"timestamp":"2026-12-10T14:{:02}:30Z","source_ip":"10.40.0.{}","user":"{u}","action":"read_report","status":"ok","geo":"US","resource":"/reports/q4-summary","bytes":16384}}"#,
            11 + i * 3,
            10 + i
        ));
    }

    // Embedded scenario: Impossible travel (US -> RU in 14 minutes) + 18.5 MiB exfiltration.
    lines.push(
        r#"{"timestamp":"2026-12-10T14:24:00Z","source_ip":"198.51.100.200","user":"alice","action":"user_login","status":"success","geo":"RU","resource":"/console","bytes":2048}"#
            .to_string(),
    );
    lines.push(
        r#"{"timestamp":"2026-12-10T14:26:12Z","source_ip":"198.51.100.200","user":"alice","action":"export_customer_db","status":"ok","geo":"RU","resource":"/db/customers/dump.parquet","bytes":19398656}"#
            .to_string(),
    );

    lines.join("\n") + "\n"
}
