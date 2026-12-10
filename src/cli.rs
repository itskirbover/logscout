use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

use crate::drain::{DrainConfig, DrainMiner};
use crate::engine::{AnalyzeOptions, analyze_paths, collect_log_files};
use crate::model::{LogFormat, Severity};
use crate::parser::parse_file;
use crate::report::{OutputFormat, render_report};
use crate::synth::generate_demo_logs;

const HELP_TEXT: &str = "\
logscout — Offline security log analyzer (Drain + MITRE ATT&CK + Isolation Forest)

USAGE:
  logscout analyze <PATH...> [OPTIONS]
  logscout templates <PATH...> [OPTIONS]
  logscout demo [OPTIONS]
  logscout version
  logscout help

COMMANDS:
  analyze     Parse log files/directories, run MITRE rules + Isolation Forest ML, and emit a report
  templates   Mine Drain log templates and Shannon surprisal statistics from log files
  demo        Generate synthetic offline attack/baseline logs and immediately analyze them
  version     Print tool version

ANALYZE OPTIONS:
  --format <auto|auth|http|json>       Input log format (default: auto)
  --output <text|json|sarif|html>      Output report format (default: text)
  --out-file <FILE>                    Write report to file instead of stdout
  --min-severity <low|medium|high|critical>  Filter findings below severity (default: low)
  --ml-threshold <FLOAT>               Isolation Forest anomaly score threshold (default: 0.62)
  --no-ml                              Disable Isolation Forest ML anomaly detection
  --fail-on <low|medium|high|critical> Exit with code 2 if any finding meets/exceeds severity
  --no-color                           Disable ANSI terminal colors

TEMPLATES OPTIONS:
  --format <auto|auth|http|json>       Input log format (default: auto)
  --sim-threshold <FLOAT>              Drain token similarity threshold (default: 0.5)
  --top <N>                            Max templates to print (default: 20)

DEMO OPTIONS:
  --dir <DIR>                          Directory for generated demo logs (default: ./demo-logs)
  --output <text|json|sarif|html>      Output report format (default: text)
  --out-file <FILE>                    Write report to file instead of stdout
  --no-color                           Disable ANSI terminal colors
";

/// Execute the CLI with an argument iterator (excluding argv[0]) and return exit code.
pub fn run_cli(args: &[String]) -> i32 {
    if args.is_empty() {
        print!("{HELP_TEXT}");
        return 0;
    }

    match args[0].as_str() {
        "help" | "-h" | "--help" => {
            print!("{HELP_TEXT}");
            0
        }
        "version" | "-V" | "--version" => {
            println!("logscout {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "analyze" => run_analyze(&args[1..]),
        "templates" => run_templates(&args[1..]),
        "demo" => run_demo(&args[1..]),
        other => {
            eprintln!("error: unknown command '{other}'\n\n{HELP_TEXT}");
            1
        }
    }
}

fn run_analyze(args: &[String]) -> i32 {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut opts = AnalyzeOptions::default();
    let mut output_fmt = OutputFormat::Text;
    let mut out_file: Option<PathBuf> = None;
    let mut fail_on: Option<Severity> = None;
    let mut no_color = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{HELP_TEXT}");
                return 0;
            }
            "--format" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --format requires a value");
                    return 1;
                };
                match LogFormat::parse(v) {
                    Ok(f) => opts.format = f,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--output" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --output requires a value");
                    return 1;
                };
                match OutputFormat::parse(v) {
                    Ok(f) => output_fmt = f,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--out-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --out-file requires a file path");
                    return 1;
                };
                out_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--min-severity" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --min-severity requires a value");
                    return 1;
                };
                match Severity::parse(v) {
                    Ok(s) => opts.min_severity = s,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--ml-threshold" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --ml-threshold requires a float in (0, 1)");
                    return 1;
                };
                match v.parse::<f64>() {
                    Ok(t) if (0.0..=1.0).contains(&t) => opts.ml.threshold = t,
                    _ => {
                        eprintln!("error: --ml-threshold must be a number between 0.0 and 1.0");
                        return 1;
                    }
                }
                i += 2;
            }
            "--no-ml" => {
                opts.enable_ml = false;
                i += 1;
            }
            "--fail-on" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --fail-on requires a severity");
                    return 1;
                };
                match Severity::parse(v) {
                    Ok(s) => fail_on = Some(s),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown option '{flag}'");
                return 1;
            }
            path => {
                paths.push(PathBuf::from(path));
                i += 1;
            }
        }
    }

    if paths.is_empty() {
        eprintln!("error: provide at least one log file or directory to analyze");
        return 1;
    }

    let report = match analyze_paths(&paths, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let use_color = !no_color && out_file.is_none() && std::io::stdout().is_terminal();
    let rendered = render_report(&report, output_fmt, use_color);
    if let Err(e) = emit_output(&rendered, out_file.as_deref()) {
        eprintln!("error: {e}");
        return 1;
    }

    if let Some(gate) = fail_on
        && report.findings.iter().any(|f| f.severity >= gate)
    {
        return 2;
    }
    0
}

fn run_templates(args: &[String]) -> i32 {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut format = LogFormat::Auto;
    let mut sim_threshold = 0.5f64;
    let mut top = 20usize;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{HELP_TEXT}");
                return 0;
            }
            "--format" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --format requires a value");
                    return 1;
                };
                match LogFormat::parse(v) {
                    Ok(f) => format = f,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--sim-threshold" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --sim-threshold requires a float");
                    return 1;
                };
                match v.parse::<f64>() {
                    Ok(t) if (0.0..=1.0).contains(&t) => sim_threshold = t,
                    _ => {
                        eprintln!("error: --sim-threshold must be between 0.0 and 1.0");
                        return 1;
                    }
                }
                i += 2;
            }
            "--top" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --top requires a positive integer");
                    return 1;
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => top = n,
                    _ => {
                        eprintln!("error: --top must be a positive integer");
                        return 1;
                    }
                }
                i += 2;
            }
            flag if flag.starts_with('-') => {
                eprintln!("error: unknown option '{flag}'");
                return 1;
            }
            p => {
                paths.push(PathBuf::from(p));
                i += 1;
            }
        }
    }

    if paths.is_empty() {
        eprintln!("error: provide at least one log file or directory");
        return 1;
    }

    let files = match collect_log_files(&paths) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let mut miner = DrainMiner::new(DrainConfig {
        sim_threshold,
        ..DrainConfig::default()
    });
    for file in &files {
        match parse_file(file, format) {
            Ok(evs) => {
                for ev in evs {
                    miner.ingest(&ev.message);
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        }
    }

    let templates = miner.templates();
    println!(
        "Mined {} unique Drain templates from {} events ({} file(s)):\n",
        templates.len(),
        miner.total_messages(),
        files.len()
    );
    for t in templates.iter().take(top) {
        println!(
            "  #{:<3} count={:<6} surprisal={:>5.2} bits  {}",
            t.id, t.count, t.surprisal_bits, t.pattern
        );
    }
    0
}

fn run_demo(args: &[String]) -> i32 {
    let mut dir = PathBuf::from("demo-logs");
    let mut output_fmt = OutputFormat::Text;
    let mut out_file: Option<PathBuf> = None;
    let mut no_color = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{HELP_TEXT}");
                return 0;
            }
            "--dir" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --dir requires a directory path");
                    return 1;
                };
                dir = PathBuf::from(v);
                i += 2;
            }
            "--output" | "-o" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --output requires a value");
                    return 1;
                };
                match OutputFormat::parse(v) {
                    Ok(f) => output_fmt = f,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                }
                i += 2;
            }
            "--out-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --out-file requires a file path");
                    return 1;
                };
                out_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            flag => {
                eprintln!("error: unknown option '{flag}'");
                return 1;
            }
        }
    }

    let generated = match generate_demo_logs(&dir) {
        Ok(files) => files,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let report = match analyze_paths(&generated, &AnalyzeOptions::default()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let use_color = !no_color && out_file.is_none() && std::io::stdout().is_terminal();
    let rendered = render_report(&report, output_fmt, use_color);
    if let Err(e) = emit_output(&rendered, out_file.as_deref()) {
        eprintln!("error: {e}");
        return 1;
    }
    0
}

fn emit_output(content: &str, out_file: Option<&std::path::Path>) -> Result<(), String> {
    if let Some(path) = out_file {
        fs::write(path, content)
            .map_err(|e| format!("failed to write report to '{}': {e}", path.display()))?;
        eprintln!("Wrote report to {}", path.display());
    } else {
        print!("{content}");
    }
    Ok(())
}
