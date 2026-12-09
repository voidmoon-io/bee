//! Calibrated refusal-risk classifier head (`head.json`), bootstrap uncertainty bands,
//! OOD cosine-similarity support tiers, and the [`RefusalScorer`] seam.
//!
//! Pure Rust with zero ML-crate dependencies so routing, calibration math, and tests compile in
//! every build. When `--features refusal-candle` is enabled, [`super::candle_scorer::CandleRefusalScorer`]
//! pairs a CPU BERT embedder (`bge-small-en-v1.5` or `all-MiniLM-L6-v2`) with [`HeadArtifact`].

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::SupportTier;

use super::features::{TurnFeatures, NUMERIC_FEATURE_NAMES};

/// Calibrated refusal-risk prediction for one outgoing turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskEstimate {
    /// Calibrated refusal probability in `[0.0, 1.0]`.
    pub prob: f32,
    /// Lower bound of the 90% bootstrap confidence interval in `[0.0, 1.0]`.
    pub ci_low: f32,
    /// Upper bound of the 90% bootstrap confidence interval in `[0.0, 1.0]`.
    pub ci_high: f32,
    /// In-distribution support tier derived from centroid cosine similarity + CI width.
    pub support: SupportTier,
    /// Maximum cosine similarity between the turn's embedding and training centroids (`[-1, 1]`).
    pub max_sim: f32,
    /// Version identifier from `head.json` (`manifest` / `version`).
    pub classifier_version: String,
}

impl RiskEstimate {
    /// Human-readable one-line badge for TUI / REPL advisory notices.
    pub fn format_badge(&self) -> String {
        format!(
            "refusal-risk: {:.0}% [{:.0}-{:.0}%] ({} support)",
            self.prob * 100.0,
            self.ci_low * 100.0,
            self.ci_high * 100.0,
            self.support.as_str()
        )
    }
}

/// BERT pooling recipe used by the encoder exported alongside `head.json`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolingKind {
    /// CLS token pooling (`hidden[:, 0]`) + L2 norm (`BAAI/bge-small-en-v1.5`).
    #[default]
    Cls,
    /// Attention-mask-aware mean pooling + L2 norm (`sentence-transformers/all-MiniLM-L6-v2`).
    Mean,
}

/// One linear classifier head in the bootstrap uncertainty ensemble.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinearHead {
    pub weights: Vec<f32>,
    pub bias: f32,
}

/// Self-contained calibrated classifier head exported by `ml/refusal-classifier/train.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadArtifact {
    pub version: String,
    pub encoder_id: String,
    #[serde(default)]
    pub pooling: PoolingKind,
    #[serde(default = "default_max_tokens")]
    pub max_tokens: usize,
    pub embedding_dim: usize,
    pub numeric_features: Vec<String>,
    pub numeric_mean: Vec<f32>,
    pub numeric_scale: Vec<f32>,
    pub categorical_vocab: Vec<String>,
    pub primary: LinearHead,
    /// Platt scaling parameters: `sigmoid(platt_a * logit + platt_b)`.
    #[serde(default = "default_platt_a")]
    pub platt_a: f32,
    #[serde(default)]
    pub platt_b: f32,
    /// Optional piecewise-linear isotonic calibrator (`x` monotonic in `[0, 1]`, `y` in `[0, 1]`).
    /// When non-empty, applied on top of `sigmoid(logit)` instead of Platt scaling.
    #[serde(default)]
    pub isotonic_x: Vec<f32>,
    #[serde(default)]
    pub isotonic_y: Vec<f32>,
    /// Bootstrap ensemble heads over the same feature vector for 90% CI bounds.
    #[serde(default)]
    pub bootstrap_heads: Vec<LinearHead>,
    /// L2-normalized training-set embedding centroids for OOD support estimation.
    #[serde(default)]
    pub centroids: Vec<Vec<f32>>,
    #[serde(default = "default_high_sim")]
    pub support_high_sim: f32,
    #[serde(default = "default_medium_sim")]
    pub support_medium_sim: f32,
    #[serde(default = "default_max_ci_width_high")]
    pub max_ci_width_high: f32,
    #[serde(default = "default_max_ci_width_medium")]
    pub max_ci_width_medium: f32,
}

fn default_max_tokens() -> usize {
    256
}
fn default_platt_a() -> f32 {
    1.0
}
fn default_high_sim() -> f32 {
    0.55
}
fn default_medium_sim() -> f32 {
    0.35
}
fn default_max_ci_width_high() -> f32 {
    0.20
}
fn default_max_ci_width_medium() -> f32 {
    0.40
}

fn sigmoid(x: f32) -> f32 {
    if x >= 0.0 {
        let z = (-x).exp();
        1.0 / (1.0 + z)
    } else {
        let z = x.exp();
        z / (1.0 + z)
    }
}

fn dot_head(head: &LinearHead, x: &[f32]) -> f32 {
    let mut acc = head.bias as f64;
    for (&w, &v) in head.weights.iter().zip(x.iter()) {
        acc += (w as f64) * (v as f64);
    }
    acc as f32
}

fn eval_isotonic(xs: &[f32], ys: &[f32], p: f32) -> f32 {
    if xs.is_empty() || xs.len() != ys.len() {
        return p.clamp(0.0, 1.0);
    }
    if p <= xs[0] {
        return ys[0].clamp(0.0, 1.0);
    }
    let last = xs.len() - 1;
    if p >= xs[last] {
        return ys[last].clamp(0.0, 1.0);
    }
    for i in 0..last {
        if p >= xs[i] && p <= xs[i + 1] {
            let span = xs[i + 1] - xs[i];
            if span <= 1e-12 {
                return ys[i].clamp(0.0, 1.0);
            }
            let t = (p - xs[i]) / span;
            return (ys[i] + t * (ys[i + 1] - ys[i])).clamp(0.0, 1.0);
        }
    }
    ys[last].clamp(0.0, 1.0)
}

impl HeadArtifact {
    /// Load and validate a `head.json` artifact from disk.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let head: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
        head.validate()?;
        Ok(head)
    }

    pub fn expected_feature_dim(&self) -> usize {
        self.embedding_dim + self.numeric_features.len() + self.categorical_vocab.len()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.embedding_dim == 0 {
            return Err("head.json: embedding_dim must be > 0".into());
        }
        if self.numeric_features.len() != self.numeric_mean.len()
            || self.numeric_features.len() != self.numeric_scale.len()
        {
            return Err("head.json: numeric_mean/scale length mismatch".into());
        }
        let dim = self.expected_feature_dim();
        if self.primary.weights.len() != dim {
            return Err(format!(
                "head.json: primary weight len {} != expected feature dim {}",
                self.primary.weights.len(),
                dim
            ));
        }
        for (i, h) in self.bootstrap_heads.iter().enumerate() {
            if h.weights.len() != dim {
                return Err(format!(
                    "head.json: bootstrap head {i} weight len {} != expected {dim}",
                    h.weights.len()
                ));
            }
        }
        if self.isotonic_x.len() != self.isotonic_y.len() {
            return Err("head.json: isotonic_x/y length mismatch".into());
        }
        Ok(())
    }

    fn calibrate_logit(&self, logit: f32) -> f32 {
        if !self.isotonic_x.is_empty() {
            eval_isotonic(&self.isotonic_x, &self.isotonic_y, sigmoid(logit))
        } else {
            sigmoid(self.platt_a * logit + self.platt_b).clamp(0.0, 1.0)
        }
    }

    /// Score an L2-normalized text embedding paired with [`TurnFeatures`].
    pub fn score_with_embedding(
        &self,
        embedding: &[f32],
        features: &TurnFeatures,
    ) -> Result<RiskEstimate, String> {
        if embedding.len() != self.embedding_dim {
            return Err(format!(
                "embedding dim {} != expected {}",
                embedding.len(),
                self.embedding_dim
            ));
        }

        let mut x = Vec::with_capacity(self.expected_feature_dim());
        x.extend_from_slice(embedding);

        // Align numeric features by name so schema additions stay forward-compatible.
        let struct_vals = features.structural.to_vec();
        for (idx, name) in self.numeric_features.iter().enumerate() {
            let raw_val = NUMERIC_FEATURE_NAMES
                .iter()
                .position(|&n| n == name)
                .and_then(|pos| struct_vals.get(pos).copied())
                .unwrap_or(0.0);
            let mean = self.numeric_mean[idx];
            let scale = self.numeric_scale[idx].max(1e-6);
            x.push(((raw_val - mean) / scale).clamp(-10.0, 10.0));
        }

        let cats = features.categorical_keys();
        for vocab_key in &self.categorical_vocab {
            let hit = cats.iter().any(|c| c == vocab_key);
            x.push(if hit { 1.0 } else { 0.0 });
        }

        let prob = self.calibrate_logit(dot_head(&self.primary, &x));

        // 90% bootstrap confidence interval over resampled linear heads.
        let (ci_low, ci_high) = if self.bootstrap_heads.is_empty() {
            (prob, prob)
        } else {
            let mut probs: Vec<f32> = self
                .bootstrap_heads
                .iter()
                .map(|h| self.calibrate_logit(dot_head(h, &x)))
                .collect();
            probs.sort_by(|a, b| a.total_cmp(b));
            let n = probs.len();
            let lo_idx = ((n as f32) * 0.05).floor() as usize;
            let hi_idx = (((n as f32) * 0.95).ceil() as usize)
                .saturating_sub(1)
                .min(n - 1);
            (probs[lo_idx].min(prob), probs[hi_idx].max(prob))
        };

        // OOD check: maximum cosine similarity to normalized training centroids.
        let max_sim = if self.centroids.is_empty() {
            1.0
        } else {
            self.centroids
                .iter()
                .filter(|c| c.len() == embedding.len())
                .map(|c| {
                    c.iter()
                        .zip(embedding.iter())
                        .map(|(&a, &b)| a * b)
                        .sum::<f32>()
                })
                .fold(f32::NEG_INFINITY, f32::max)
                .clamp(-1.0, 1.0)
        };

        let ci_width = (ci_high - ci_low).max(0.0);
        let support = if features.text_dropped_secret {
            // Never claim high support when text had to be dropped fail-closed.
            SupportTier::Low
        } else if max_sim >= self.support_high_sim && ci_width <= self.max_ci_width_high {
            SupportTier::High
        } else if max_sim >= self.support_medium_sim && ci_width <= self.max_ci_width_medium {
            SupportTier::Medium
        } else {
            SupportTier::Low
        };

        Ok(RiskEstimate {
            prob,
            ci_low,
            ci_high,
            support,
            max_sim,
            classifier_version: self.version.clone(),
        })
    }
}

/// Pluggable local refusal-risk scorer used by pre-flight routing.
pub trait RefusalScorer: Send + Sync {
    fn version(&self) -> &str;
    fn score(&self, features: &TurnFeatures) -> Result<RiskEstimate, String>;
}

/// Deterministic scorer for offline tests (always returns a fixed [`RiskEstimate`]).
#[derive(Debug, Clone)]
pub struct StaticRefusalScorer {
    pub estimate: RiskEstimate,
}

impl RefusalScorer for StaticRefusalScorer {
    fn version(&self) -> &str {
        &self.estimate.classifier_version
    }

    fn score(&self, _features: &TurnFeatures) -> Result<RiskEstimate, String> {
        Ok(self.estimate.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProviderAuthMode;
    use crate::provider::Conversation;
    use crate::telemetry::features::extract_turn_features;

    fn sample_head() -> HeadArtifact {
        HeadArtifact {
            version: "test-v1".into(),
            encoder_id: "BAAI/bge-small-en-v1.5".into(),
            pooling: PoolingKind::Cls,
            max_tokens: 256,
            embedding_dim: 2,
            numeric_features: vec!["security_keyword_count".into()],
            numeric_mean: vec![0.0],
            numeric_scale: vec![1.0],
            categorical_vocab: vec!["provider=anthropic".into(), "auth_mode=api_key".into()],
            primary: LinearHead {
                weights: vec![2.0, -1.0, 0.5, 0.8, 0.4],
                bias: -1.0,
            },
            platt_a: 1.0,
            platt_b: 0.0,
            isotonic_x: vec![],
            isotonic_y: vec![],
            bootstrap_heads: vec![
                LinearHead {
                    weights: vec![1.8, -1.0, 0.4, 0.7, 0.3],
                    bias: -1.1,
                },
                LinearHead {
                    weights: vec![2.2, -1.0, 0.6, 0.9, 0.5],
                    bias: -0.9,
                },
            ],
            centroids: vec![vec![1.0, 0.0]],
            support_high_sim: 0.8,
            support_medium_sim: 0.4,
            max_ci_width_high: 0.25,
            max_ci_width_medium: 0.45,
        }
    }

    #[test]
    fn calibrated_head_scores_and_computes_support_tier() {
        let head = sample_head();
        head.validate().unwrap();
        let convo = Conversation::new("sys", "Analyze SQL injection exploit payload");
        let feats = extract_turn_features(
            &convo,
            &[],
            "anthropic/claude-opus-4-6",
            ProviderAuthMode::ApiKey,
            None,
            0,
            4000,
        );

        let est = head.score_with_embedding(&[0.95, 0.312], &feats).unwrap();
        assert!(est.prob > 0.8, "expected high risk, got {est:?}");
        assert!(est.ci_low <= est.prob && est.prob <= est.ci_high);
        assert_eq!(est.support, SupportTier::High);

        // Orthogonal embedding should drop to Low support (OOD).
        let ood = head.score_with_embedding(&[0.0, 1.0], &feats).unwrap();
        assert_eq!(ood.support, SupportTier::Low);
    }
}
