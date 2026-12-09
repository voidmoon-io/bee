//! Pure-Rust CPU BERT embedder (`candle` + `tokenizers`) paired with [`super::classifier::HeadArtifact`].
//!
//! - Loads `<model_dir>/{head.json, config.json, tokenizer.json, model.safetensors}` locally.
//! - Supports both `PoolingKind::Cls` (`BAAI/bge-small-en-v1.5`) and `PoolingKind::Mean`
//!   (`sentence-transformers/all-MiniLM-L6-v2`) with L2 normalization.
//! - Zero network calls; always compiled into the `bee` binary (no feature flag required).

use std::path::Path;
use std::sync::Arc;

use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert;
use tokenizers::{Tokenizer, TruncationParams};

use super::classifier::{HeadArtifact, PoolingKind, RefusalScorer, RiskEstimate};
use super::features::TurnFeatures;

/// Pure-Rust CPU refusal-risk classifier combining a Candle BERT embedder with a calibrated
/// linear + bootstrap ensemble head (`head.json`).
pub struct CandleRefusalScorer {
    head: HeadArtifact,
    model: bert::BertModel,
    tokenizer: Tokenizer,
    device: Device,
}

impl CandleRefusalScorer {
    /// Load a complete local classifier bundle from `model_dir`:
    /// `head.json`, `config.json`, `tokenizer.json`, and `model.safetensors`.
    pub fn load(model_dir: &Path) -> Result<Self, String> {
        let head_path = model_dir.join("head.json");
        let config_path = model_dir.join("config.json");
        let tokenizer_path = model_dir.join("tokenizer.json");
        let weights_path = model_dir.join("model.safetensors");

        let head = HeadArtifact::from_path(&head_path)?;
        let config_bytes = std::fs::read(&config_path)
            .map_err(|e| format!("cannot read {}: {e}", config_path.display()))?;
        let bert_cfg: bert::Config = serde_json::from_slice(&config_bytes)
            .map_err(|e| format!("cannot parse {}: {e}", config_path.display()))?;

        let tokenizer_bytes = std::fs::read(&tokenizer_path)
            .map_err(|e| format!("cannot read {}: {e}", tokenizer_path.display()))?;
        let tokenizer = Tokenizer::from_bytes(&tokenizer_bytes)
            .map_err(|e| format!("cannot load tokenizer {}: {e}", tokenizer_path.display()))?;

        let file = std::fs::File::open(&weights_path)
            .map_err(|e| format!("cannot open {}: {e}", weights_path.display()))?;
        // SAFETY: caller keeps model artifacts immutable during load; Candle copies tensor
        // buffers into owned CPU storage during `BertModel::load`.
        let mapped = unsafe { memmap2::MmapOptions::new().map(&file) }
            .map_err(|e| format!("cannot mmap {}: {e}", weights_path.display()))?;
        let device = Device::Cpu;
        let vb = VarBuilder::from_slice_safetensors(&mapped, DType::F32, &device)
            .map_err(|e| format!("cannot parse safetensors {}: {e}", weights_path.display()))?;
        let model = bert::BertModel::load(vb, &bert_cfg)
            .map_err(|e| format!("cannot load BERT model `{}`: {e}", head.encoder_id))?;

        Ok(Self {
            head,
            model,
            tokenizer,
            device,
        })
    }

    /// Compute an L2-normalized embedding vector for `text` on CPU.
    pub fn embed(&self, text: &str) -> Result<Vec<f32>, String> {
        let mut tokenizer = self.tokenizer.clone();
        tokenizer
            .with_truncation(Some(TruncationParams {
                max_length: self.head.max_tokens,
                ..Default::default()
            }))
            .map_err(|e| format!("cannot configure tokenizer truncation: {e}"))?;

        let encoded = tokenizer
            .encode(text, true)
            .map_err(|e| format!("tokenization failed: {e}"))?;
        let ids = encoded.get_ids();
        if ids.is_empty() {
            return Ok(vec![0.0; self.head.embedding_dim]);
        }
        let type_ids = encoded.get_type_ids();
        let mask = encoded.get_attention_mask();

        let forward = || -> Result<Vec<f32>, candle_core::Error> {
            let input_ids = Tensor::new(ids, &self.device)?.unsqueeze(0)?;
            let token_type_ids = Tensor::new(type_ids, &self.device)?.unsqueeze(0)?;
            let attention_mask = Tensor::new(mask, &self.device)?.unsqueeze(0)?;
            let hidden = self
                .model
                .forward(&input_ids, &token_type_ids, Some(&attention_mask))?;

            let pooled = match self.head.pooling {
                PoolingKind::Cls => hidden.narrow(1, 0, 1)?.squeeze(1)?,
                PoolingKind::Mean => {
                    let mask_f = attention_mask.to_dtype(DType::F32)?.unsqueeze(2)?;
                    let summed = hidden.broadcast_mul(&mask_f)?.sum(1)?;
                    let count = mask_f.sum(1)?.clamp(1e-9f32, f32::MAX)?;
                    summed.broadcast_div(&count)?
                }
            };
            let norm = pooled
                .sqr()?
                .sum_keepdim(1)?
                .sqrt()?
                .clamp(1e-12f32, f32::MAX)?;
            pooled.broadcast_div(&norm)?.squeeze(0)?.to_vec1::<f32>()
        };

        let vec = forward().map_err(|e| format!("candle embedder forward failed: {e}"))?;
        if vec.iter().any(|v| !v.is_finite()) {
            return Err("candle embedder returned non-finite values".into());
        }
        Ok(vec)
    }
}

impl RefusalScorer for CandleRefusalScorer {
    fn version(&self) -> &str {
        &self.head.version
    }

    fn score(&self, features: &TurnFeatures) -> Result<RiskEstimate, String> {
        let embedding = match features.model_input_text() {
            Some(text) => self.embed(&text)?,
            None => vec![0.0; self.head.embedding_dim],
        };
        self.head.score_with_embedding(&embedding, features)
    }
}

/// Load the local Candle refusal-risk scorer from `model_dir`.
/// Fails cleanly (so callers fail open) when the model bundle has not been initialized yet.
pub fn load_local_scorer(model_dir: &Path) -> Result<Arc<dyn RefusalScorer>, String> {
    Ok(Arc::new(CandleRefusalScorer::load(model_dir)?))
}
