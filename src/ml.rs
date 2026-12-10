use std::collections::{BTreeMap, BTreeSet};

use crate::model::{EventKind, FeatureAttribution, Finding, LogEvent, Severity};

#[allow(clippy::approx_constant)]
const EULER_MASCHERONI: f64 = 0.577_215_664_901_532_9;

pub const FEATURE_NAMES: [&str; 8] = [
    "event_count_log",
    "failure_ratio",
    "distinct_targets_log",
    "mean_template_surprisal",
    "off_hours_ratio",
    "mean_payload_entropy",
    "total_bytes_log",
    "burst_events_per_min",
];

/// Configuration for the Isolation Forest behavioral anomaly detector.
#[derive(Debug, Clone)]
pub struct MlConfig {
    pub n_trees: usize,
    pub max_samples: usize,
    pub threshold: f64,
    pub seed: u64,
    pub min_entities: usize,
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            n_trees: 100,
            max_samples: 256,
            threshold: 0.62,
            seed: 0x5C00_7A10_2027_1337,
            min_entities: 5,
        }
    }
}

/// Deterministic XorShift64* PRNG (zero external dependencies).
#[derive(Debug, Clone)]
struct Rng {
    state: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }
}

/// Average path length of unsuccessful search in a BST of `n` nodes (Liu et al., 2008).
pub fn harmonic_c(n: usize) -> f64 {
    if n <= 1 {
        return 0.0;
    }
    if n == 2 {
        return 1.0;
    }
    let nf = n as f64;
    2.0 * ((nf - 1.0).ln() + EULER_MASCHERONI) - (2.0 * (nf - 1.0) / nf)
}

#[derive(Debug, Clone)]
enum IsolationNode {
    External {
        size: usize,
    },
    Internal {
        feature: usize,
        split: f64,
        left: Box<IsolationNode>,
        right: Box<IsolationNode>,
    },
}

impl IsolationNode {
    fn build(data: &[&[f64]], depth: usize, max_depth: usize, rng: &mut Rng) -> Self {
        let n = data.len();
        if depth >= max_depth || n <= 1 {
            return Self::External { size: n };
        }
        let dims = data[0].len();
        if dims == 0 {
            return Self::External { size: n };
        }

        // Try up to `dims` candidate features to find a non-constant split axis.
        let start_feat = rng.gen_range(dims);
        for offset in 0..dims {
            let feat = (start_feat + offset) % dims;
            let mut min_v = f64::INFINITY;
            let mut max_v = f64::NEG_INFINITY;
            for row in data {
                let v = row[feat];
                if v < min_v {
                    min_v = v;
                }
                if v > max_v {
                    max_v = v;
                }
            }
            if (max_v - min_v).abs() <= 1e-12 {
                continue;
            }
            let split = min_v + rng.next_f64() * (max_v - min_v);
            let mut left_rows = Vec::new();
            let mut right_rows = Vec::new();
            for &row in data {
                if row[feat] < split {
                    left_rows.push(row);
                } else {
                    right_rows.push(row);
                }
            }
            if left_rows.is_empty() || right_rows.is_empty() {
                continue;
            }
            return Self::Internal {
                feature: feat,
                split,
                left: Box::new(Self::build(&left_rows, depth + 1, max_depth, rng)),
                right: Box::new(Self::build(&right_rows, depth + 1, max_depth, rng)),
            };
        }

        Self::External { size: n }
    }

    fn path_length(&self, point: &[f64], depth: usize) -> f64 {
        match self {
            Self::External { size } => (depth as f64) + harmonic_c(*size),
            Self::Internal {
                feature,
                split,
                left,
                right,
            } => {
                let raw = point.get(*feature).copied().unwrap_or(0.0);
                let val = if raw.is_finite() { raw } else { 0.0 };
                if val < *split {
                    left.path_length(point, depth + 1)
                } else {
                    right.path_length(point, depth + 1)
                }
            }
        }
    }
}

/// From-scratch Isolation Forest ensemble for unsupervised anomaly scoring.
#[derive(Debug, Clone)]
pub struct IsolationForest {
    trees: Vec<IsolationNode>,
    sample_size: usize,
}

impl IsolationForest {
    /// Fit an Isolation Forest on a matrix of feature vectors.
    pub fn fit(data: &[Vec<f64>], n_trees: usize, max_samples: usize, seed: u64) -> Self {
        let n = data.len();
        if n <= 1 || n_trees == 0 {
            return Self {
                trees: Vec::new(),
                sample_size: n,
            };
        }

        // Sanitize non-finite entries so degenerate inputs never poison split bounds.
        let clean: Vec<Vec<f64>> = data
            .iter()
            .map(|row| {
                row.iter()
                    .map(|&v| if v.is_finite() { v } else { 0.0 })
                    .collect()
            })
            .collect();

        let sample_size = n.min(max_samples.max(2));
        let max_depth = ((sample_size as f64).log2().ceil() as usize).max(1);
        let mut rng = Rng::new(seed);
        let mut indices: Vec<usize> = (0..n).collect();
        let mut trees = Vec::with_capacity(n_trees);

        for _ in 0..n_trees {
            // Partial Fisher-Yates shuffle to draw `sample_size` unique indices.
            for i in 0..sample_size {
                let j = i + rng.gen_range(n - i);
                indices.swap(i, j);
            }
            let sample: Vec<&[f64]> = indices[..sample_size]
                .iter()
                .map(|&idx| clean[idx].as_slice())
                .collect();
            trees.push(IsolationNode::build(&sample, 0, max_depth, &mut rng));
        }

        Self { trees, sample_size }
    }

    /// Compute the calibrated Isolation Forest anomaly score in `[0.0, 1.0]`.
    pub fn score(&self, point: &[f64]) -> f64 {
        if self.trees.is_empty() || self.sample_size <= 1 {
            return 0.0;
        }
        let c_n = harmonic_c(self.sample_size);
        if c_n <= 0.0 {
            return 0.0;
        }
        let avg_path: f64 = self
            .trees
            .iter()
            .map(|t| t.path_length(point, 0))
            .sum::<f64>()
            / (self.trees.len() as f64);
        let raw = 2.0_f64.powf(-avg_path / c_n);
        if raw.is_finite() {
            raw.clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
}

/// Behavioral feature profile for a single actor (source IP or username).
#[derive(Debug, Clone)]
pub struct EntityProfile {
    pub entity: String,
    pub features: Vec<f64>,
    pub source_file: String,
    pub line_numbers: Vec<usize>,
    pub evidence: Vec<String>,
}

/// Aggregate normalized events + per-event Drain surprisals into entity feature vectors,
/// run Isolation Forest scoring, and return explainable ML anomaly findings.
pub fn detect_ml_anomalies(
    events: &[LogEvent],
    event_surprisals: &[f64],
    cfg: &MlConfig,
) -> Vec<Finding> {
    let profiles = build_entity_profiles(events, event_surprisals);
    if profiles.len() < cfg.min_entities {
        return Vec::new();
    }

    let matrix: Vec<Vec<f64>> = profiles.iter().map(|p| p.features.clone()).collect();
    let forest = IsolationForest::fit(&matrix, cfg.n_trees, cfg.max_samples, cfg.seed);
    let stats = compute_population_stats(&matrix);

    let mut findings = Vec::new();
    for profile in &profiles {
        let score = forest.score(&profile.features);
        if score >= cfg.threshold {
            let attributions = explain_profile(&profile.features, &stats);
            let severity = if score >= 0.78 {
                Severity::High
            } else if score >= 0.68 {
                Severity::Medium
            } else {
                Severity::Low
            };

            let top_drivers: Vec<String> = attributions
                .iter()
                .take(3)
                .map(|a| format!("{}={:.2} ({:+.1}σ)", a.feature, a.value, a.z_score))
                .collect();

            findings.push(Finding {
                id: "LS-ML-001".to_string(),
                title: "Behavioral Entity Anomaly (Isolation Forest)".to_string(),
                source: "ml-isolation-forest".to_string(),
                severity,
                mitre_tactic: "Anomaly Detection".to_string(),
                mitre_technique: "ML-IForest".to_string(),
                score,
                entity: profile.entity.clone(),
                source_file: profile.source_file.clone(),
                line_numbers: profile.line_numbers.clone(),
                description: format!(
                    "Entity '{}' scored {:.3} on the Isolation Forest behavioral model (threshold {:.2}). Primary drivers: {}.",
                    profile.entity,
                    score,
                    cfg.threshold,
                    if top_drivers.is_empty() {
                        "rare joint feature combination".to_string()
                    } else {
                        top_drivers.join(", ")
                    }
                ),
                evidence: profile.evidence.clone(),
                attributions,
            });
        }
    }

    findings.sort_by(|a, b| b.score.total_cmp(&a.score));
    findings
}

fn build_entity_profiles(events: &[LogEvent], event_surprisals: &[f64]) -> Vec<EntityProfile> {
    let mut grouped: BTreeMap<String, Vec<(usize, &LogEvent)>> = BTreeMap::new();
    for (idx, ev) in events.iter().enumerate() {
        let entity = ev
            .source_ip
            .clone()
            .or_else(|| ev.user.clone())
            .unwrap_or_else(|| "unknown".to_string());
        grouped.entry(entity).or_default().push((idx, ev));
    }

    let mut profiles = Vec::with_capacity(grouped.len());
    for (entity, items) in grouped {
        let count = items.len() as f64;
        let mut failures = 0usize;
        let mut off_hours = 0usize;
        let mut distinct_targets = BTreeSet::new();
        let mut total_bytes = 0u64;
        let mut sum_surprisal = 0.0f64;
        let mut sum_entropy = 0.0f64;
        let mut min_ts = i64::MAX;
        let mut max_ts = i64::MIN;
        let mut line_numbers = Vec::new();
        let mut evidence = Vec::new();

        for &(idx, ev) in &items {
            if matches!(ev.kind, EventKind::AuthFailure | EventKind::SudoFailure)
                || ev.status_code.is_some_and(|c| c >= 400)
            {
                failures += 1;
            }
            if ev.hour.is_some_and(|h| h < 6) {
                off_hours += 1;
            }
            if let Some(t) = &ev.target {
                distinct_targets.insert(t.as_str());
                sum_entropy += shannon_entropy(t);
            } else {
                sum_entropy += shannon_entropy(&ev.message);
            }
            if let Some(u) = &ev.user {
                distinct_targets.insert(u.as_str());
            }
            if let Some(b) = ev.bytes {
                total_bytes = total_bytes.saturating_add(b);
            }
            if let Some(&s) = event_surprisals.get(idx) {
                sum_surprisal += s;
            }
            if ev.timestamp > 0 {
                min_ts = min_ts.min(ev.timestamp);
                max_ts = max_ts.max(ev.timestamp);
            }
            if line_numbers.len() < 15 {
                line_numbers.push(ev.line_number);
            }
            if evidence.len() < 3 {
                evidence.push(ev.raw_line.clone());
            }
        }

        let span_mins = if max_ts > min_ts && min_ts != i64::MAX {
            ((max_ts - min_ts) as f64 / 60.0).max(1.0 / 60.0)
        } else {
            1.0
        };
        let burst_rate = (count / span_mins).min(10_000.0);

        let features = vec![
            (1.0 + count).ln(),
            (failures as f64) / count,
            (1.0 + distinct_targets.len() as f64).ln(),
            sum_surprisal / count,
            (off_hours as f64) / count,
            sum_entropy / count,
            (1.0 + total_bytes as f64).ln(),
            (1.0 + burst_rate).ln(),
        ];

        profiles.push(EntityProfile {
            entity,
            features,
            source_file: items[0].1.source_file.clone(),
            line_numbers,
            evidence,
        });
    }

    profiles
}

struct FeatureStats {
    median: f64,
    scale: f64,
}

fn compute_population_stats(matrix: &[Vec<f64>]) -> Vec<FeatureStats> {
    if matrix.is_empty() {
        return Vec::new();
    }
    let dims = matrix[0].len();
    let mut stats = Vec::with_capacity(dims);

    for d in 0..dims {
        let mut col: Vec<f64> = matrix.iter().map(|r| r[d]).collect();
        col.sort_by(|a, b| a.total_cmp(b));
        let median = median_sorted(&col);

        let mut abs_devs: Vec<f64> = col.iter().map(|v| (v - median).abs()).collect();
        abs_devs.sort_by(|a, b| a.total_cmp(b));
        let mad = median_sorted(&abs_devs) * 1.4826;

        let scale = if mad > 1e-9 {
            mad
        } else {
            let mean = col.iter().sum::<f64>() / (col.len() as f64);
            let var = col.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (col.len() as f64);
            var.sqrt()
        };

        stats.push(FeatureStats { median, scale });
    }

    stats
}

fn median_sorted(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        0.5 * (sorted[n / 2 - 1] + sorted[n / 2])
    }
}

fn explain_profile(features: &[f64], stats: &[FeatureStats]) -> Vec<FeatureAttribution> {
    let mut attrs: Vec<FeatureAttribution> = features
        .iter()
        .enumerate()
        .filter_map(|(i, &val)| {
            let st = stats.get(i)?;
            let z = if st.scale > 1e-9 {
                (val - st.median) / st.scale
            } else {
                0.0
            };
            Some(FeatureAttribution {
                feature: FEATURE_NAMES
                    .get(i)
                    .copied()
                    .unwrap_or("feature")
                    .to_string(),
                value: val,
                baseline_median: st.median,
                z_score: z,
            })
        })
        .collect();

    attrs.sort_by(|a, b| b.z_score.abs().total_cmp(&a.z_score.abs()));
    attrs.truncate(4);
    attrs
}

/// Character-level Shannon entropy in bits/byte for a string slice.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    h
}
