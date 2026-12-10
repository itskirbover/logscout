# logscout

[![CI](https://github.com/itskirbover/logscout/actions/workflows/ci.yml/badge.svg)](https://github.com/itskirbover/logscout/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-dependency, offline security log analyzer in pure Rust** combining multi-format log parsing, a **Drain** fixed-depth log template miner, a **MITRE ATT&CK** stateful detection engine, and a from-scratch **explainable Isolation Forest** anomaly detector.

Built to run completely locally with **zero external crates, zero servers, and zero cloud APIs** — clone, build in ~1 second, and run `logscout demo` on any machine.

---

## Why `logscout`?

Real-world security engineering sits at the intersection of **systems software**, **threat detection**, and **machine learning**:

1. **Unstructured logs are messy** — `logscout` implements the **Drain** fixed-depth prefix-tree algorithm (He et al., ICWS 2017) from scratch to cluster raw log lines into canonical event templates in $O(1)$ amortized time and compute per-template **Shannon surprisal** ($-\log_2 p$).
2. **Known attacks need deterministic detections** — 9 stateful & signature-based rules mapped to **MITRE ATT&CK** catch SSH brute force, password spraying, post-brute-force compromise, double-encoded path traversal/LFI, SQL/command injection, web directory scanners, sudo abuse, impossible-travel logins, and bulk exfiltration.
3. **Unknown / stealthy actors evade static rules** — a from-scratch **Isolation Forest** (Liu, Ting & Zhou, ICDM 2008) scores 8-dimensional per-entity behavioral profiles and explains *why* an actor was flagged using robust MAD z-score feature attributions.

---

## Architecture

```text
  Raw Logs (auth.log / access.log / audit.jsonl)
                       │
                       ▼
           ┌───────────────────────┐
           │   Multi-Format Parser │  (Auto-detect: Syslog/SSH/Sudo,
           │      src/parser.rs    │   HTTP Combined, Hand-written RFC 8259 JSON)
           └───────────┬───────────┘
                       │ Vec<LogEvent>
          ┌────────────┴────────────┐
          ▼                         ▼
┌───────────────────┐     ┌───────────────────────┐
│   Drain Template  │     │  MITRE ATT&CK Rules   │
│  Miner (O(1) tree)│     │   LS-001 .. LS-009    │
│    src/drain.rs   │     │     src/rules.rs      │
└─────────┬─────────┘     └───────────┬───────────┘
          │ Shannon surprisal         │
          ▼                           │
┌───────────────────┐                 │
│ Isolation Forest  │                 │
│ + MAD Attributions│                 │
│     src/ml.rs     │                 │
└─────────┬─────────┘                 │
          └────────────┬──────────────┘
                       ▼
          ┌─────────────────────────┐
          │   Reporters (Offline)   │  Terminal ANSI · JSON ·
          │      src/report.rs      │  SARIF 2.1.0 · Self-contained HTML
          └─────────────────────────┘
```

---

## Quickstart

Requires only a standard Rust toolchain (`cargo`):

```bash
git clone https://github.com/itskirbover/logscout.git
cd logscout

# Generate synthetic offline attack + baseline logs and analyze them immediately
cargo run -- demo

# Export a self-contained dark-mode HTML dashboard
cargo run -- demo --output html --out-file report.html

# Export SARIF 2.1.0 for GitHub Code Scanning / CI pipelines
cargo run -- analyze ./demo-logs --output sarif --out-file results.sarif --fail-on high

# Inspect mined Drain log templates & Shannon surprisal bits
cargo run -- templates ./demo-logs --top 15
```

Or build an optimized single native binary:

```bash
cargo build --release
./target/release/logscout --help
```

---

## Detection Rules (MITRE ATT&CK)

| Rule ID | Detection | MITRE Tactic | Technique |
| :--- | :--- | :--- | :--- |
| `LS-001` | Authentication Brute-Force Burst (sliding time window) | Credential Access | `T1110.001` |
| `LS-002` | Password Spraying Across Multiple Accounts | Credential Access | `T1110.003` |
| `LS-003` | Successful Login Following Brute-Force Failures (**CRITICAL**) | Initial Access | `T1078` |
| `LS-004` | Path Traversal / LFI Probe (with iterative percent-decoding) | Initial Access | `T1190` |
| `LS-005` | SQL Injection & OS Command Injection Probe | Initial Access | `T1190` |
| `LS-006` | Automated Web Scanning / Directory Enumeration | Reconnaissance | `T1595.003` |
| `LS-007` | Sudo Authentication Failures & High-Risk Privileged Commands | Privilege Escalation | `T1548.003` |
| `LS-008` | Impossible Travel / Rapid Multi-Geo Authentication | Defense Evasion | `T1078` |
| `LS-009` | Bulk Data Exfiltration / Unusual Transfer Spike | Exfiltration | `T1048` |
| `LS-ML-001` | Explainable Behavioral Entity Anomaly (Isolation Forest) | Anomaly Detection | `ML-IForest` |

---

## Machine Learning Details (`src/ml.rs`)

For each entity (source IP or user), `logscout` extracts an 8-dimensional behavioral vector:

1. `event_count_log` — $\ln(1 + \text{events})$
2. `failure_ratio` — fraction of auth/sudo failures or HTTP `4xx`/`5xx` statuses
3. `distinct_targets_log` — $\ln(1 + \text{unique endpoints/usernames touched})$
4. `mean_template_surprisal` — mean Drain Shannon surprisal $-\log_2(p)$ in bits
5. `off_hours_ratio` — fraction of activity between `00:00` and `05:59`
6. `mean_payload_entropy` — mean character-level Shannon entropy of paths/messages
7. `total_bytes_log` — $\ln(1 + \text{total bytes transferred})$
8. `burst_events_per_min` — $\ln(1 + \text{event rate per active minute})$

An ensemble of 100 deterministic isolation trees (seeded with `XorShift64*`) computes the exact harmonic-normalized anomaly score:

$$s(x, \psi) = 2^{-E(h(x)) / c(\psi)}, \quad c(n) = 2(\ln(n-1) + \gamma) - \frac{2(n-1)}{n}$$

Every flagged entity also includes top **MAD-based robust z-score attributions** explaining which behavioral features drove the score.

---

## Security & Robustness Hardening

Because security tools parse hostile attacker-controlled input, `logscout` is hardened against untrusted logs:

- **JSON DoS protection**: recursive-descent JSON parser enforces a strict nesting depth cap (`64`) to prevent stack exhaustion.
- **Double-encoding bypass resistance**: HTTP paths are iteratively percent-decoded before traversal and injection matching.
- **Log-flood bounds**: Drain caps per-message tokenization (`128` tokens) and normalizes empty/whitespace lines safely.
- **Numerical safety**: Isolation Forest sanitizes `NaN`/`Inf` values and clamps output scores to `[0.0, 1.0]`.
- **Output injection defense**: terminal output strips raw ASCII control / ANSI escape bytes (`\x1b`), and HTML reports strictly escape all untrusted strings against XSS.

---

## CLI Reference

```text
logscout analyze <PATH...> [OPTIONS]
  --format <auto|auth|http|json>            Input log format (default: auto)
  --output <text|json|sarif|html>           Output report format (default: text)
  --out-file <FILE>                         Write report to file instead of stdout
  --min-severity <low|medium|high|critical> Minimum finding severity (default: low)
  --ml-threshold <FLOAT>                    Isolation Forest threshold in [0, 1] (default: 0.62)
  --no-ml                                   Disable ML anomaly detection
  --fail-on <low|medium|high|critical>      Exit with code 2 on severity gate match
  --no-color                                Disable ANSI terminal colors

logscout templates <PATH...> [--format ...] [--sim-threshold 0.5] [--top 20]
logscout demo [--dir ./demo-logs] [--output text|json|sarif|html] [--out-file FILE]
logscout version
```

---

## Running Tests

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

MIT — see [LICENSE](LICENSE).
