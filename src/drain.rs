use std::collections::HashMap;

use crate::model::TemplateCluster;
use crate::parser::is_ipv4;

const WILDCARD: &str = "<*>";
const MAX_TOKENS: usize = 128;

/// Configuration for the Drain fixed-depth log template miner.
#[derive(Debug, Clone)]
pub struct DrainConfig {
    /// Total tree depth including root and length level (must be >= 2).
    pub depth: usize,
    /// Minimum token similarity in [0.0, 1.0] to merge into an existing cluster.
    pub sim_threshold: f64,
    /// Maximum number of explicit child branches per internal node before collapsing to `<*>`.
    pub max_children: usize,
}

impl Default for DrainConfig {
    fn default() -> Self {
        Self {
            depth: 4,
            sim_threshold: 0.5,
            max_children: 100,
        }
    }
}

#[derive(Debug, Default)]
struct TreeNode {
    children: HashMap<String, TreeNode>,
    cluster_ids: Vec<usize>,
}

#[derive(Debug, Clone)]
struct InternalCluster {
    id: usize,
    tokens: Vec<String>,
    count: usize,
    sample_line: String,
}

/// Fixed-depth prefix-tree log template miner inspired by Drain (He et al., ICWS 2017).
///
/// Groups unstructured log messages into canonical templates in O(1) amortized time
/// and computes Shannon surprisal (`-log2(p)`) per template so downstream anomaly
/// detectors can spot rare or previously unseen log event types.
pub struct DrainMiner {
    config: DrainConfig,
    roots_by_len: HashMap<usize, TreeNode>,
    clusters: Vec<InternalCluster>,
    total_messages: usize,
}

impl DrainMiner {
    pub fn new(config: DrainConfig) -> Self {
        Self {
            config,
            roots_by_len: HashMap::new(),
            clusters: Vec::new(),
            total_messages: 0,
        }
    }

    /// Ingest a log message and return its assigned template cluster ID.
    pub fn ingest(&mut self, message: &str) -> usize {
        self.total_messages += 1;
        let tokens = tokenize_and_mask(message);
        let len = tokens.len();

        let prefix_depth = self.config.depth.saturating_sub(2);
        let max_children = self.config.max_children;

        // Navigate (and lazily create) path through fixed-depth prefix tree.
        let mut node = self.roots_by_len.entry(len).or_default();
        for tok in tokens.iter().take(prefix_depth) {
            let key = if has_digit(tok) || tok.starts_with('<') {
                WILDCARD.to_string()
            } else if node.children.contains_key(tok) || node.children.len() < max_children {
                tok.clone()
            } else {
                WILDCARD.to_string()
            };
            node = node.children.entry(key).or_default();
        }

        // Find the most similar existing cluster at this leaf.
        let mut best_id: Option<usize> = None;
        let mut best_sim = -1.0f64;
        for &cid in &node.cluster_ids {
            let sim = token_similarity(&self.clusters[cid].tokens, &tokens);
            if sim > best_sim {
                best_sim = sim;
                best_id = Some(cid);
            }
        }

        if let Some(cid) = best_id
            && best_sim >= self.config.sim_threshold
        {
            let cluster = &mut self.clusters[cid];
            merge_template(&mut cluster.tokens, &tokens);
            cluster.count += 1;
            return cid;
        }

        // Create a new cluster at this leaf.
        let new_id = self.clusters.len();
        self.clusters.push(InternalCluster {
            id: new_id,
            tokens,
            count: 1,
            sample_line: message.to_string(),
        });
        node.cluster_ids.push(new_id);
        new_id
    }

    /// Total number of ingested messages.
    pub fn total_messages(&self) -> usize {
        self.total_messages
    }

    /// Number of discovered template clusters.
    pub fn cluster_count(&self) -> usize {
        self.clusters.len()
    }

    /// Shannon surprisal (in bits) for a given template cluster ID: `-log2(count / total)`.
    pub fn surprisal_bits(&self, cluster_id: usize) -> f64 {
        if self.total_messages == 0 {
            return 0.0;
        }
        let Some(cluster) = self.clusters.get(cluster_id) else {
            return 0.0;
        };
        let p = (cluster.count as f64) / (self.total_messages as f64);
        if p <= 0.0 { 0.0 } else { -p.log2() }
    }

    /// Return all mined templates sorted by descending frequency.
    pub fn templates(&self) -> Vec<TemplateCluster> {
        let mut out: Vec<TemplateCluster> = self
            .clusters
            .iter()
            .map(|c| TemplateCluster {
                id: c.id,
                pattern: c.tokens.join(" "),
                count: c.count,
                surprisal_bits: self.surprisal_bits(c.id),
                sample_line: c.sample_line.clone(),
            })
            .collect();
        out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.id.cmp(&b.id)));
        out
    }
}

/// Mask variable parameters (IPs, UUIDs, hex tokens, numbers) while keeping semantic keywords.
/// Caps token count at `MAX_TOKENS` to prevent memory/CPU blowup on flooded log lines.
pub fn tokenize_and_mask(message: &str) -> Vec<String> {
    let mut tokens: Vec<String> = message
        .split_whitespace()
        .take(MAX_TOKENS)
        .map(mask_token)
        .collect();
    if tokens.is_empty() {
        tokens.push("<EMPTY>".to_string());
    }
    tokens
}

fn mask_token(tok: &str) -> String {
    let trimmed = tok.trim_matches(|c: char| c == ',' || c == ';' || c == '"' || c == '\'');
    if is_ipv4(trimmed) {
        return "<IP>".to_string();
    }
    if is_uuid(trimmed) {
        return "<UUID>".to_string();
    }
    if is_pure_number(trimmed) {
        return "<NUM>".to_string();
    }
    if is_hex_blob(trimmed) {
        return "<HEX>".to_string();
    }
    if let Some((k, v)) = trimmed.split_once('=')
        && !k.is_empty()
        && !v.is_empty()
    {
        if is_ipv4(v) {
            return format!("{k}=<IP>");
        }
        if is_pure_number(v) {
            return format!("{k}=<NUM>");
        }
        if is_hex_blob(v) || is_uuid(v) {
            return format!("{k}=<HEX>");
        }
    }
    tok.to_string()
}

fn has_digit(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_digit())
}

fn is_pure_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let body = s.strip_prefix('-').unwrap_or(s);
    !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit())
}

fn is_hex_blob(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit());
    }
    s.len() >= 12
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b.is_ascii_digit())
}

fn is_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let b = s.as_bytes();
    b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn token_similarity(template: &[String], candidate: &[String]) -> f64 {
    if template.len() != candidate.len() {
        return 0.0;
    }
    if template.is_empty() {
        return 1.0;
    }
    let mut matches = 0usize;
    for (t, c) in template.iter().zip(candidate.iter()) {
        if t == WILDCARD || t == c {
            matches += 1;
        }
    }
    (matches as f64) / (template.len() as f64)
}

fn merge_template(template: &mut [String], candidate: &[String]) {
    for (t, c) in template.iter_mut().zip(candidate.iter()) {
        if t != c {
            *t = WILDCARD.to_string();
        }
    }
}
