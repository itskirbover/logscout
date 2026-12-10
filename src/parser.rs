use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use crate::model::{EventKind, LogEvent, LogFormat};

/// Parse all non-empty lines from a log file into normalized [`LogEvent`] records.
pub fn parse_file(path: &Path, format: LogFormat) -> Result<Vec<LogEvent>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let source_name = path.display().to_string();
    let mut events = Vec::new();

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res
            .map_err(|e| format!("failed reading '{}' line {}: {e}", source_name, idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        events.push(parse_line(trimmed, &source_name, idx + 1, format));
    }

    Ok(events)
}

/// Parse all non-empty lines from an in-memory string.
pub fn parse_str(content: &str, source_name: &str, format: LogFormat) -> Vec<LogEvent> {
    content
        .lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(parse_line(trimmed, source_name, idx + 1, format))
            }
        })
        .collect()
}

/// Detect the most likely log format for a single line.
pub fn detect_format(line: &str) -> LogFormat {
    let trimmed = line.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return LogFormat::JsonAudit;
    }
    if trimmed.contains("HTTP/") && trimmed.contains('[') && trimmed.contains(']') {
        return LogFormat::HttpAccess;
    }
    if looks_like_syslog_prefix(trimmed)
        || trimmed.contains("sshd[")
        || trimmed.contains("sudo:")
        || trimmed.contains("pam_unix(")
    {
        return LogFormat::SyslogAuth;
    }
    LogFormat::SyslogAuth
}

/// Parse a single raw log line according to the chosen or auto-detected format.
pub fn parse_line(
    line: &str,
    source_file: &str,
    line_number: usize,
    requested_format: LogFormat,
) -> LogEvent {
    let format = match requested_format {
        LogFormat::Auto => detect_format(line),
        explicit => explicit,
    };

    match format {
        LogFormat::JsonAudit => parse_json_line(line, source_file, line_number),
        LogFormat::HttpAccess => parse_http_line(line, source_file, line_number),
        LogFormat::SyslogAuth | LogFormat::Auto => {
            parse_syslog_line(line, source_file, line_number)
        }
    }
}

fn looks_like_syslog_prefix(line: &str) -> bool {
    if line.len() < 15 {
        return false;
    }
    let prefix = &line[..3];
    month_to_num(prefix).is_some()
}

fn parse_syslog_line(line: &str, source_file: &str, line_number: usize) -> LogEvent {
    let mut timestamp = 0i64;
    let mut hour = None;
    let mut raw_timestamp = String::new();
    let mut rest = line;

    // Classic syslog timestamp: "Dec 10 14:22:01 ..."
    if line.len() >= 15 && month_to_num(&line[..3]).is_some() {
        raw_timestamp = line[..15].to_string();
        if let Some((ts, h)) = parse_syslog_timestamp(&raw_timestamp, 2026) {
            timestamp = ts;
            hour = Some(h);
        }
        rest = line[15..].trim_start();
    } else if let Some(space_idx) = line.find(' ') {
        // ISO-8601 syslog prefix: "2026-12-10T14:22:01Z host sshd[...]: ..."
        let candidate = &line[..space_idx];
        if let Some((ts, h)) = parse_iso8601_timestamp(candidate) {
            timestamp = ts;
            hour = Some(h);
            raw_timestamp = candidate.to_string();
            rest = line[space_idx + 1..].trim_start();
        }
    }

    // Extract message body after "<host> <process>: "
    let mut message = rest.to_string();
    let mut process = String::new();
    if let Some(colon_idx) = rest.find(": ") {
        let header = &rest[..colon_idx];
        message = rest[colon_idx + 2..].trim().to_string();
        if let Some(last_tok) = header.split_whitespace().last() {
            process = last_tok
                .split('[')
                .next()
                .unwrap_or(last_tok)
                .to_ascii_lowercase();
        }
    }

    let mut kind = EventKind::Unknown;
    let mut user = None;
    let mut source_ip = None;
    let mut action = if process.is_empty() {
        "syslog".to_string()
    } else {
        process.clone()
    };
    let mut target = None;
    let mut extra = BTreeMap::new();

    if message.contains("Failed password for invalid user ") {
        kind = EventKind::AuthFailure;
        action = "ssh_failed_password".to_string();
        user = extract_token_after(&message, "Failed password for invalid user ");
        source_ip = extract_token_after(&message, " from ");
        extra.insert("invalid_user".to_string(), "true".to_string());
    } else if message.contains("Failed password for ") {
        kind = EventKind::AuthFailure;
        action = "ssh_failed_password".to_string();
        user = extract_token_after(&message, "Failed password for ");
        source_ip = extract_token_after(&message, " from ");
    } else if message.contains("Invalid user ") {
        kind = EventKind::AuthFailure;
        action = "ssh_invalid_user".to_string();
        user = extract_token_after(&message, "Invalid user ");
        source_ip = extract_token_after(&message, " from ");
        extra.insert("invalid_user".to_string(), "true".to_string());
    } else if message.contains("Accepted password for ")
        || message.contains("Accepted publickey for ")
    {
        kind = EventKind::AuthSuccess;
        action = if message.contains("publickey") {
            "ssh_accepted_publickey".to_string()
        } else {
            "ssh_accepted_password".to_string()
        };
        user = extract_token_after(&message, " for ");
        source_ip = extract_token_after(&message, " from ");
    } else if process == "sudo" || line.contains("sudo:") {
        let lower = message.to_ascii_lowercase();
        if lower.contains("incorrect password")
            || lower.contains("authentication failure")
            || lower.contains("not in sudoers")
        {
            kind = EventKind::SudoFailure;
            action = "sudo_failure".to_string();
        } else {
            kind = EventKind::SudoCommand;
            action = "sudo_exec".to_string();
        }
        // Format: "<user> : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
        if let Some(colon) = message.find(" : ") {
            let actor = message[..colon].trim();
            if !actor.is_empty() && !actor.contains(' ') {
                user = Some(actor.to_string());
            }
        }
        if let Some(cmd_idx) = message.find("COMMAND=") {
            target = Some(message[cmd_idx + 8..].trim().to_string());
        }
        if let Some(run_as) = extract_token_after(&message, "USER=") {
            extra.insert(
                "target_user".to_string(),
                run_as.trim_end_matches(';').to_string(),
            );
        }
    } else if message.contains("authentication failure") {
        kind = EventKind::AuthFailure;
        action = "pam_auth_failure".to_string();
        user = extract_kv(&message, "user=");
        source_ip = extract_kv(&message, "rhost=");
    }

    if source_ip.is_none() {
        source_ip = find_first_ipv4(&message);
    }

    LogEvent {
        source_file: source_file.to_string(),
        line_number,
        format: LogFormat::SyslogAuth,
        kind,
        timestamp,
        raw_timestamp,
        hour,
        source_ip,
        user,
        action,
        target,
        status_code: None,
        bytes: None,
        user_agent: None,
        geo: None,
        message,
        raw_line: line.to_string(),
        extra,
    }
}

fn parse_http_line(line: &str, source_file: &str, line_number: usize) -> LogEvent {
    // Combined Log Format:
    // 192.168.1.10 - alice [10/Dec/2026:14:22:01 +0000] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"
    let mut source_ip = None;
    let mut user = None;
    let mut raw_timestamp = String::new();
    let mut timestamp = 0i64;
    let mut hour = None;
    let mut action = "HTTP".to_string();
    let mut target = None;
    let mut status_code = None;
    let mut bytes = None;
    let mut user_agent = None;

    let mut tokens = line.split_whitespace();
    if let Some(ip_tok) = tokens.next()
        && ip_tok != "-"
    {
        source_ip = Some(ip_tok.to_string());
    }
    let _ident = tokens.next();
    if let Some(user_tok) = tokens.next()
        && user_tok != "-"
        && !user_tok.starts_with('[')
    {
        user = Some(user_tok.to_string());
    }

    if let (Some(lb), Some(rb)) = (line.find('['), line.find(']'))
        && rb > lb
    {
        raw_timestamp = line[lb + 1..rb].to_string();
        if let Some((ts, h)) = parse_http_timestamp(&raw_timestamp) {
            timestamp = ts;
            hour = Some(h);
        }

        let after_ts = line[rb + 1..].trim_start();
        if let Some(stripped) = after_ts.strip_prefix('"')
            && let Some(end_req) = stripped.find('"')
        {
            let req = &stripped[..end_req];
            let mut req_parts = req.split_whitespace();
            if let Some(method) = req_parts.next() {
                action = method.to_string();
            }
            if let Some(path) = req_parts.next() {
                target = Some(path.to_string());
            }

            let after_req = stripped[end_req + 1..].trim_start();
            let mut post_parts = after_req.split_whitespace();
            if let Some(sc) = post_parts.next() {
                status_code = sc.parse::<u16>().ok();
            }
            if let Some(b) = post_parts.next()
                && b != "-"
            {
                bytes = b.parse::<u64>().ok();
            }

            // Extract quoted referer and user-agent if present.
            let quoted = extract_quoted_segments(after_req);
            if quoted.len() >= 2 {
                let ua = &quoted[1];
                if !ua.is_empty() && ua != "-" {
                    user_agent = Some(ua.clone());
                }
            } else if quoted.len() == 1 && quoted[0] != "-" {
                user_agent = Some(quoted[0].clone());
            }
        }
    }

    let message = match (&target, status_code) {
        (Some(p), Some(sc)) => format!("{action} {p} -> {sc}"),
        (Some(p), None) => format!("{action} {p}"),
        _ => line.to_string(),
    };

    LogEvent {
        source_file: source_file.to_string(),
        line_number,
        format: LogFormat::HttpAccess,
        kind: EventKind::HttpRequest,
        timestamp,
        raw_timestamp,
        hour,
        source_ip,
        user,
        action,
        target,
        status_code,
        bytes,
        user_agent,
        geo: None,
        message,
        raw_line: line.to_string(),
        extra: BTreeMap::new(),
    }
}

fn parse_json_line(line: &str, source_file: &str, line_number: usize) -> LogEvent {
    let mut event = LogEvent {
        source_file: source_file.to_string(),
        line_number,
        format: LogFormat::JsonAudit,
        kind: EventKind::AuditAction,
        timestamp: 0,
        raw_timestamp: String::new(),
        hour: None,
        source_ip: None,
        user: None,
        action: "audit_event".to_string(),
        target: None,
        status_code: None,
        bytes: None,
        user_agent: None,
        geo: None,
        message: line.to_string(),
        raw_line: line.to_string(),
        extra: BTreeMap::new(),
    };

    let Ok(JsonValue::Object(map)) = parse_json_value(line) else {
        event.kind = EventKind::Unknown;
        return event;
    };

    // Timestamp
    for key in ["timestamp", "ts", "time", "eventTime", "@timestamp"] {
        if let Some(val) = map.get(key) {
            match val {
                JsonValue::String(s) => {
                    event.raw_timestamp = s.clone();
                    if let Some((ts, h)) = parse_iso8601_timestamp(s) {
                        event.timestamp = ts;
                        event.hour = Some(h);
                    }
                    break;
                }
                JsonValue::Number(n) => {
                    let ts = *n as i64;
                    event.timestamp = ts;
                    event.raw_timestamp = ts.to_string();
                    event.hour = Some(((ts.rem_euclid(86_400)) / 3600) as u8);
                    break;
                }
                _ => {}
            }
        }
    }

    event.source_ip = get_json_string(
        &map,
        &["source_ip", "src_ip", "ip", "client_ip", "sourceIPAddress"],
    );
    event.user = get_json_string(&map, &["user", "actor", "username", "principal", "subject"]);
    if let Some(act) = get_json_string(&map, &["action", "event", "eventName", "method", "op"]) {
        event.action = act;
    }
    event.target = get_json_string(&map, &["resource", "target", "path", "object", "uri"]);
    event.geo = get_json_string(&map, &["geo", "country", "region", "location"]);
    event.user_agent = get_json_string(&map, &["user_agent", "userAgent", "ua"]);
    event.bytes = get_json_u64(&map, &["bytes", "bytes_sent", "response_bytes", "size"]);
    event.status_code = get_json_u64(&map, &["status_code", "http_status", "code"])
        .and_then(|v| u16::try_from(v).ok());

    let outcome = get_json_string(&map, &["status", "outcome", "result"])
        .unwrap_or_default()
        .to_ascii_lowercase();
    let action_lower = event.action.to_ascii_lowercase();

    if action_lower.contains("login")
        || action_lower.contains("auth")
        || action_lower.contains("signin")
    {
        if outcome == "failure"
            || outcome == "failed"
            || outcome == "denied"
            || outcome == "error"
            || event.status_code.is_some_and(|c| c == 401 || c == 403)
        {
            event.kind = EventKind::AuthFailure;
        } else {
            event.kind = EventKind::AuthSuccess;
        }
    } else if action_lower.contains("sudo") || action_lower.contains("escalat") {
        if outcome == "failure" || outcome == "denied" {
            event.kind = EventKind::SudoFailure;
        } else {
            event.kind = EventKind::SudoCommand;
        }
    } else if event.status_code.is_some() && event.target.is_some() {
        event.kind = EventKind::HttpRequest;
    }

    if let Some(msg) = get_json_string(&map, &["message", "msg", "detail"]) {
        event.message = msg;
    } else {
        event.message = format!(
            "{} user={} resource={} outcome={}",
            event.action,
            event.user.as_deref().unwrap_or("-"),
            event.target.as_deref().unwrap_or("-"),
            if outcome.is_empty() { "ok" } else { &outcome }
        );
    }

    if !outcome.is_empty() {
        event.extra.insert("outcome".to_string(), outcome);
    }

    event
}

fn get_json_string(map: &BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(JsonValue::String(s)) = map.get(*key)
            && !s.is_empty()
        {
            return Some(s.clone());
        }
    }
    None
}

fn get_json_u64(map: &BTreeMap<String, JsonValue>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        match map.get(*key) {
            Some(JsonValue::Number(n)) if *n >= 0.0 => return Some(*n as u64),
            Some(JsonValue::String(s)) => {
                if let Ok(v) = s.parse::<u64>() {
                    return Some(v);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_token_after(haystack: &str, needle: &str) -> Option<String> {
    let idx = haystack.find(needle)?;
    let rest = &haystack[idx + needle.len()..];
    let tok = rest.split_whitespace().next()?;
    let cleaned =
        tok.trim_matches(|c: char| c == ',' || c == ';' || c == ':' || c == '\'' || c == '"');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn extract_kv(haystack: &str, key_eq: &str) -> Option<String> {
    let idx = haystack.find(key_eq)?;
    let rest = &haystack[idx + key_eq.len()..];
    let tok = rest.split_whitespace().next()?;
    let cleaned = tok.trim_end_matches(';');
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

fn find_first_ipv4(text: &str) -> Option<String> {
    for raw in text.split_whitespace() {
        let tok = raw.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if is_ipv4(tok) {
            return Some(tok.to_string());
        }
    }
    None
}

pub(crate) fn is_ipv4(s: &str) -> bool {
    let mut parts = s.split('.');
    let mut count = 0;
    for part in parts.by_ref() {
        if part.is_empty() || part.len() > 3 || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn extract_quoted_segments(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut buf = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(escaped) = chars.next() {
                        buf.push(escaped);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    buf.push(ch);
                }
            }
            out.push(buf);
        }
    }
    out
}

fn month_to_num(m: &str) -> Option<u32> {
    match m {
        "Jan" => Some(1),
        "Feb" => Some(2),
        "Mar" => Some(3),
        "Apr" => Some(4),
        "May" => Some(5),
        "Jun" => Some(6),
        "Jul" => Some(7),
        "Aug" => Some(8),
        "Sep" => Some(9),
        "Oct" => Some(10),
        "Nov" => Some(11),
        "Dec" => Some(12),
        _ => None,
    }
}

/// Convert Gregorian civil date (year, month 1..12, day 1..31) to Unix epoch seconds.
fn civil_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (public domain).
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    Some(days * 86_400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))
}

fn parse_syslog_timestamp(s: &str, default_year: i64) -> Option<(i64, u8)> {
    // "Dec 10 14:22:01" or "Dec  4 03:11:09"
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 3 {
        return None;
    }
    let month = month_to_num(parts[0])?;
    let day: u32 = parts[1].parse().ok()?;
    let time_parts: Vec<&str> = parts[2].split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let min: u32 = time_parts[1].parse().ok()?;
    let sec: u32 = time_parts[2].parse().ok()?;
    let ts = civil_to_unix(default_year, month, day, hour, min, sec)?;
    Some((ts, hour as u8))
}

fn parse_http_timestamp(s: &str) -> Option<(i64, u8)> {
    // "10/Dec/2026:14:22:01 +0000"
    let mut parts = s.split_whitespace();
    let dt = parts.next()?;
    let tz = parts.next().unwrap_or("+0000");

    let slash1 = dt.find('/')?;
    let day: u32 = dt[..slash1].parse().ok()?;
    let rest1 = &dt[slash1 + 1..];
    let slash2 = rest1.find('/')?;
    let month = month_to_num(&rest1[..slash2])?;
    let rest2 = &rest1[slash2 + 1..];
    let colon1 = rest2.find(':')?;
    let year: i64 = rest2[..colon1].parse().ok()?;
    let time_str = &rest2[colon1 + 1..];
    let time_parts: Vec<&str> = time_str.split(':').collect();
    if time_parts.len() != 3 {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let min: u32 = time_parts[1].parse().ok()?;
    let sec: u32 = time_parts[2].parse().ok()?;

    let mut ts = civil_to_unix(year, month, day, hour, min, sec)?;
    if tz.len() == 5 {
        let sign = match &tz[..1] {
            "+" => 1i64,
            "-" => -1i64,
            _ => 0,
        };
        if sign != 0
            && let (Ok(tzh), Ok(tzm)) = (tz[1..3].parse::<i64>(), tz[3..5].parse::<i64>())
        {
            ts -= sign * (tzh * 3600 + tzm * 60);
        }
    }
    Some((ts, hour as u8))
}

pub(crate) fn parse_iso8601_timestamp(s: &str) -> Option<(i64, u8)> {
    // "2026-12-10T14:22:01Z", "2026-12-10T14:22:01+04:00", or "2026-12-10 14:22:01"
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b' ') {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let min: u32 = s[14..16].parse().ok()?;
    let sec: u32 = s[17..19].parse().ok()?;
    let mut ts = civil_to_unix(year, month, day, hour, min, sec)?;

    // Parse optional trailing timezone offset (+HH:MM, -HH:MM, +HHMM, -HHMM)
    let tail = &s[19..];
    if let Some(tz_pos) = tail.find(['+', '-']) {
        let tz = &tail[tz_pos..];
        let sign = if tz.starts_with('+') { 1i64 } else { -1i64 };
        let digits = &tz[1..];
        let parsed_offset = if digits.len() >= 5 && digits.as_bytes()[2] == b':' {
            digits[0..2]
                .parse::<i64>()
                .ok()
                .zip(digits[3..5].parse::<i64>().ok())
        } else if digits.len() >= 4 {
            digits[0..2]
                .parse::<i64>()
                .ok()
                .zip(digits[2..4].parse::<i64>().ok())
        } else {
            None
        };
        if let Some((tzh, tzm)) = parsed_offset {
            ts -= sign * (tzh * 3600 + tzm * 60);
        }
    }

    Some((ts, hour as u8))
}

const MAX_JSON_DEPTH: usize = 64;

/// Minimal zero-dependency RFC 8259 JSON AST for structured audit logs.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// Parse a JSON value from a string slice.
pub fn parse_json_value(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at position {}", parser.pos));
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.consume_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.consume_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.consume_literal(b"null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("unexpected byte '{}' at {}", c as char, self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded limit ({MAX_JSON_DEPTH})"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected string key at {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded limit ({MAX_JSON_DEPTH})"
            ));
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape sequence".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid utf8 in \\u escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid hex in \\u escape".to_string())?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    _ => return Err(format!("invalid escape '\\{}'", esc as char)),
                }
            } else {
                // Handle UTF-8 multi-byte characters cleanly.
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos] & 0b1100_0000) == 0b1000_0000
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                out.push_str(s);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number utf8".to_string())?;
        let val = s
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number '{s}'"))?;
        Ok(JsonValue::Number(val))
    }
}
