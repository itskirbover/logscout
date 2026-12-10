use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::{AnalysisReport, Finding, Severity};

/// Supported report output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
    Html,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "text" | "terminal" | "txt" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "html" => Ok(Self::Html),
            other => Err(format!(
                "unknown output format '{other}' (expected: text, json, sarif, html)"
            )),
        }
    }
}

/// Render an [`AnalysisReport`] in the selected format.
pub fn render_report(report: &AnalysisReport, format: OutputFormat, use_color: bool) -> String {
    match format {
        OutputFormat::Text => render_text(report, use_color),
        OutputFormat::Json => render_json(report),
        OutputFormat::Sarif => render_sarif(report),
        OutputFormat::Html => render_html(report),
    }
}

fn render_text(report: &AnalysisReport, color: bool) -> String {
    let mut out = String::new();
    let s = &report.summary;

    let (bold, dim, reset) = if color {
        ("\x1b[1m", "\x1b[2m", "\x1b[0m")
    } else {
        ("", "", "")
    };

    let _ = writeln!(out, "{bold}=== logscout Security Log Analysis ==={reset}");
    let _ = writeln!(
        out,
        "Files: {} | Events: {} | Drain Templates: {} | Entities (IPs/Users): {}/{}",
        s.files_scanned, s.total_events, s.unique_templates, s.unique_ips, s.unique_users
    );
    let _ = writeln!(
        out,
        "Findings: {} total ({} rules, {} ML) | Overall Risk: {bold}{}/100 ({}){reset}\n",
        report.findings.len(),
        s.rule_findings,
        s.ml_findings,
        s.risk_score,
        s.risk_grade
    );

    if report.findings.is_empty() {
        let _ = writeln!(out, "No security findings or ML anomalies above threshold.");
    } else {
        let _ = writeln!(out, "{bold}--- Findings ---{reset}");
        for f in &report.findings {
            let sev_tag = color_severity(f.severity, color);
            let _ = writeln!(
                out,
                "[{sev_tag}] {bold}{} — {}{reset} ({} | {} | score {:.2})",
                f.id, f.title, f.mitre_tactic, f.mitre_technique, f.score
            );
            let _ = writeln!(
                out,
                "  Entity: {}  |  File: {} (lines: {})",
                sanitize_terminal(&f.entity),
                sanitize_terminal(&f.source_file),
                format_line_list(&f.line_numbers)
            );
            let _ = writeln!(out, "  {}", sanitize_terminal(&f.description));
            if !f.attributions.is_empty() {
                let parts: Vec<String> = f
                    .attributions
                    .iter()
                    .map(|a| format!("{}={:.2} ({:+.1}σ)", a.feature, a.value, a.z_score))
                    .collect();
                let _ = writeln!(out, "  {dim}ML Drivers: {}{reset}", parts.join(", "));
            }
            for ev in f.evidence.iter().take(2) {
                let clean_ev = sanitize_terminal(ev);
                let _ = writeln!(out, "  {dim}> {}{reset}", truncate_str(&clean_ev, 120));
            }
            let _ = writeln!(out);
        }
    }

    if !report.templates.is_empty() {
        let _ = writeln!(out, "{bold}--- Top Drain Log Templates ---{reset}");
        for t in report.templates.iter().take(8) {
            let clean_pat = sanitize_terminal(&t.pattern);
            let _ = writeln!(
                out,
                "  #{:<3} count={:<5} surprisal={:>4.2} bits  {}",
                t.id,
                t.count,
                t.surprisal_bits,
                truncate_str(&clean_pat, 90)
            );
        }
    }

    out
}

fn color_severity(sev: Severity, color: bool) -> String {
    if !color {
        return sev.as_str().to_string();
    }
    let code = match sev {
        Severity::Critical => "\x1b[1;31m",
        Severity::High => "\x1b[31m",
        Severity::Medium => "\x1b[33m",
        Severity::Low => "\x1b[36m",
    };
    format!("{code}{}\x1b[0m", sev.as_str())
}

fn format_line_list(lines: &[usize]) -> String {
    if lines.is_empty() {
        return "-".to_string();
    }
    let shown: Vec<String> = lines.iter().take(5).map(|n| n.to_string()).collect();
    if lines.len() > 5 {
        format!("{}, +{} more", shown.join(", "), lines.len() - 5)
    } else {
        shown.join(", ")
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

/// Strip ASCII control characters (including ANSI ESC `\x1b`) from untrusted log strings
/// before printing to a terminal so attackers cannot spoof or hijack terminal output.
fn sanitize_terminal(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn render_json(report: &AnalysisReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"tool\": \"logscout\",");
    let _ = writeln!(out, "  \"version\": \"{}\",", env!("CARGO_PKG_VERSION"));
    out.push_str("  \"summary\": {\n");
    let _ = writeln!(out, "    \"files_scanned\": {},", s.files_scanned);
    let _ = writeln!(out, "    \"total_events\": {},", s.total_events);
    let _ = writeln!(out, "    \"unique_templates\": {},", s.unique_templates);
    let _ = writeln!(out, "    \"unique_ips\": {},", s.unique_ips);
    let _ = writeln!(out, "    \"unique_users\": {},", s.unique_users);
    let _ = writeln!(out, "    \"rule_findings\": {},", s.rule_findings);
    let _ = writeln!(out, "    \"ml_findings\": {},", s.ml_findings);
    let _ = writeln!(out, "    \"risk_score\": {},", s.risk_score);
    let _ = writeln!(
        out,
        "    \"risk_grade\": \"{}\"",
        escape_json(&s.risk_grade)
    );
    out.push_str("  },\n");

    out.push_str("  \"findings\": [\n");
    for (i, f) in report.findings.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"id\": \"{}\",", escape_json(&f.id));
        let _ = writeln!(out, "      \"title\": \"{}\",", escape_json(&f.title));
        let _ = writeln!(out, "      \"source\": \"{}\",", escape_json(&f.source));
        let _ = writeln!(out, "      \"severity\": \"{}\",", f.severity.as_str());
        let _ = writeln!(
            out,
            "      \"mitre_tactic\": \"{}\",",
            escape_json(&f.mitre_tactic)
        );
        let _ = writeln!(
            out,
            "      \"mitre_technique\": \"{}\",",
            escape_json(&f.mitre_technique)
        );
        let _ = writeln!(out, "      \"score\": {:.4},", f.score);
        let _ = writeln!(out, "      \"entity\": \"{}\",", escape_json(&f.entity));
        let _ = writeln!(
            out,
            "      \"source_file\": \"{}\",",
            escape_json(&f.source_file)
        );
        let lines_str: Vec<String> = f.line_numbers.iter().map(|n| n.to_string()).collect();
        let _ = writeln!(out, "      \"line_numbers\": [{}],", lines_str.join(", "));
        let _ = writeln!(
            out,
            "      \"description\": \"{}\",",
            escape_json(&f.description)
        );
        let ev_str: Vec<String> = f
            .evidence
            .iter()
            .map(|e| format!("\"{}\"", escape_json(e)))
            .collect();
        let _ = writeln!(out, "      \"evidence\": [{}],", ev_str.join(", "));
        out.push_str("      \"attributions\": [");
        for (j, a) in f.attributions.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{{\"feature\":\"{}\",\"value\":{:.4},\"baseline_median\":{:.4},\"z_score\":{:.4}}}",
                escape_json(&a.feature),
                a.value,
                a.baseline_median,
                a.z_score
            );
        }
        out.push_str("]\n    }");
        if i + 1 < report.findings.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");

    out.push_str("  \"templates\": [\n");
    for (i, t) in report.templates.iter().enumerate() {
        let _ = write!(
            out,
            "    {{\"id\":{},\"count\":{},\"surprisal_bits\":{:.4},\"pattern\":\"{}\"}}",
            t.id,
            t.count,
            t.surprisal_bits,
            escape_json(&t.pattern)
        );
        if i + 1 < report.templates.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n}\n");
    out
}

fn render_sarif(report: &AnalysisReport) -> String {
    // Deduplicate rules by ID for `tool.driver.rules`.
    let mut rules_map: BTreeMap<&str, &Finding> = BTreeMap::new();
    for f in &report.findings {
        rules_map.entry(f.id.as_str()).or_insert(f);
    }

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\",\n");
    out.push_str("  \"version\": \"2.1.0\",\n");
    out.push_str("  \"runs\": [\n    {\n");
    out.push_str("      \"tool\": {\n        \"driver\": {\n");
    out.push_str("          \"name\": \"logscout\",\n");
    let _ = writeln!(
        out,
        "          \"version\": \"{}\",",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str("          \"informationUri\": \"https://github.com/itskirbover/logscout\",\n");
    out.push_str("          \"rules\": [\n");
    for (i, (id, f)) in rules_map.iter().enumerate() {
        let _ = write!(
            out,
            "            {{\"id\":\"{}\",\"name\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"properties\":{{\"mitre_tactic\":\"{}\",\"mitre_technique\":\"{}\"}}}}",
            escape_json(id),
            escape_json(&f.title),
            escape_json(&f.title),
            escape_json(&f.mitre_tactic),
            escape_json(&f.mitre_technique)
        );
        if i + 1 < rules_map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("          ]\n        }\n      },\n");

    out.push_str("      \"results\": [\n");
    for (i, f) in report.findings.iter().enumerate() {
        let start_line = f.line_numbers.first().copied().unwrap_or(1).max(1);
        let _ = write!(
            out,
            "        {{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}],\"properties\":{{\"entity\":\"{}\",\"score\":{:.4},\"severity\":\"{}\"}}}}",
            escape_json(&f.id),
            f.severity.sarif_level(),
            escape_json(&f.description),
            escape_json(&f.source_file),
            start_line,
            escape_json(&f.entity),
            f.score,
            f.severity.as_str()
        );
        if i + 1 < report.findings.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("      ]\n    }\n  ]\n}\n");
    out
}

fn render_html(report: &AnalysisReport) -> String {
    let s = &report.summary;
    let mut findings_html = String::new();
    for f in &report.findings {
        let badge_class = f.severity.as_str().to_ascii_lowercase();
        let mut attrs_html = String::new();
        if !f.attributions.is_empty() {
            attrs_html.push_str("<div class=\"attrs\"><strong>ML Drivers:</strong> ");
            for a in &f.attributions {
                let _ = write!(
                    attrs_html,
                    "<span class=\"chip\">{}={:.2} ({:+.1}&sigma;)</span> ",
                    escape_html(&a.feature),
                    a.value,
                    a.z_score
                );
            }
            attrs_html.push_str("</div>");
        }
        let mut ev_html = String::new();
        for ev in f.evidence.iter().take(3) {
            let _ = write!(ev_html, "<code>{}</code>", escape_html(ev));
        }

        let _ = writeln!(
            findings_html,
            "<div class=\"card finding-{badge_class}\">\
             <div class=\"card-head\"><span class=\"badge {badge_class}\">{}</span>\
             <strong>{} — {}</strong>\
             <span class=\"meta\">{} &middot; {} &middot; score {:.2}</span></div>\
             <p>{}</p>\
             <div class=\"meta\">Entity: <strong>{}</strong> &middot; File: {} (lines: {})</div>\
             {attrs_html}\
             <div class=\"evidence\">{ev_html}</div>\
             </div>",
            f.severity.as_str(),
            escape_html(&f.id),
            escape_html(&f.title),
            escape_html(&f.mitre_tactic),
            escape_html(&f.mitre_technique),
            f.score,
            escape_html(&f.description),
            escape_html(&f.entity),
            escape_html(&f.source_file),
            escape_html(&format_line_list(&f.line_numbers)),
        );
    }

    if findings_html.is_empty() {
        findings_html.push_str("<p class=\"ok\">No findings detected above threshold.</p>");
    }

    let mut templates_html = String::new();
    for t in report.templates.iter().take(20) {
        let _ = writeln!(
            templates_html,
            "<tr><td>#{}</td><td>{}</td><td>{:.2} bits</td><td><code>{}</code></td></tr>",
            t.id,
            t.count,
            t.surprisal_bits,
            escape_html(&t.pattern)
        );
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>logscout Security Report</title>
<style>
  :root {{ --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3; --muted:#8b949e; }}
  body {{ margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
  .wrap {{ max-width:1080px; margin:0 auto; padding:28px 20px 60px; }}
  h1 {{ margin:0 0 6px; font-size:1.75rem; }}
  h2 {{ margin:28px 0 12px; font-size:1.2rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .sub {{ color:var(--muted); margin-bottom:20px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
  .kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }}
  .kpi .label {{ font-size:.8rem; color:var(--muted); text-transform:uppercase; }}
  .kpi .val {{ font-size:1.5rem; font-weight:700; margin-top:4px; }}
  .card {{ background:var(--panel); border:1px solid var(--border); border-left:4px solid #58a6ff; border-radius:8px; padding:14px 16px; margin-bottom:12px; }}
  .finding-critical {{ border-left-color:#f85149; }}
  .finding-high {{ border-left-color:#ff7b72; }}
  .finding-medium {{ border-left-color:#d29922; }}
  .finding-low {{ border-left-color:#3fb950; }}
  .card-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:6px; }}
  .badge {{ font-size:.72rem; font-weight:700; padding:2px 8px; border-radius:99px; color:#fff; }}
  .badge.critical {{ background:#da3633; }}
  .badge.high {{ background:#b62324; }}
  .badge.medium {{ background:#9e6a03; }}
  .badge.low {{ background:#238636; }}
  .meta {{ font-size:.85rem; color:var(--muted); }}
  .attrs {{ margin:8px 0; font-size:.85rem; }}
  .chip {{ display:inline-block; background:#21262d; border:1px solid var(--border); border-radius:6px; padding:2px 7px; margin:2px 4px 2px 0; font-family:ui-monospace,monospace; font-size:.78rem; }}
  .evidence code {{ display:block; background:#090c10; border:1px solid var(--border); border-radius:6px; padding:6px 8px; margin-top:6px; font-size:.78rem; overflow-x:auto; white-space:pre-wrap; word-break:break-all; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; font-size:.86rem; }}
  th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; }}
  .ok {{ color:#3fb950; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>logscout Security Analysis Report</h1>
  <div class="sub">Offline Drain template mining + MITRE ATT&amp;CK rules + Isolation Forest behavioral ML</div>
  <div class="kpis">
    <div class="kpi"><div class="label">Risk Score</div><div class="val">{}/100 ({})</div></div>
    <div class="kpi"><div class="label">Events Parsed</div><div class="val">{}</div></div>
    <div class="kpi"><div class="label">Findings</div><div class="val">{} ({} rules / {} ML)</div></div>
    <div class="kpi"><div class="label">Drain Templates</div><div class="val">{}</div></div>
    <div class="kpi"><div class="label">Files Scanned</div><div class="val">{}</div></div>
  </div>
  <h2>Security Findings &amp; ML Anomalies</h2>
  {}
  <h2>Top Drain Log Templates</h2>
  <table>
    <thead><tr><th>ID</th><th>Count</th><th>Surprisal</th><th>Template Pattern</th></tr></thead>
    <tbody>{}</tbody>
  </table>
</div>
</body>
</html>
"#,
        s.risk_score,
        escape_html(&s.risk_grade),
        s.total_events,
        report.findings.len(),
        s.rule_findings,
        s.ml_findings,
        s.unique_templates,
        s.files_scanned,
        findings_html,
        templates_html
    )
}

pub(crate) fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}
