//! Local scrubbed refusal telemetry, structural feature extraction, initialization/training
//! orchestration, and calibrated CPU refusal-risk scoring (Candle).
//!
//! Zero cloud calls at inference time: all scrubbing, feature extraction, SQLite recording,
//! and Candle BERT embedding happen strictly on the local host.

pub mod candle_scorer;
pub mod classifier;
pub mod features;
pub mod init;
pub mod scrub;
pub mod store;

pub use candle_scorer::{load_local_scorer, CandleRefusalScorer};
pub use classifier::{HeadArtifact, PoolingKind, RefusalScorer, RiskEstimate, StaticRefusalScorer};
pub use features::{extract_turn_features, StructuralFeatures, TurnFeatures};
pub use init::{check_status, discover_pipeline_dir, run_init, InitOptions, InitOutcome};
pub use scrub::{detect_secrets, redact_pii_with_byte_map, scrub_text, sha256_hex, ScrubResult};
pub use store::{
    default_model_dir, default_telemetry_path, MemoryTelemetrySink, SqliteTelemetryStore,
    TelemetryRecorder, TelemetrySink, TelemetryStats, TurnOutcomeRecord,
};
