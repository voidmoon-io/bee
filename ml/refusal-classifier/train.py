#!/usr/bin/env python3
"""Train, calibrate, evaluate, and export the 100% local CPU refusal-risk classifier.

Outputs a self-contained Rust-Candle-compatible bundle under:
  ~/.local/state/bee/models/refusal-classifier/current/
    - head.json           (calibrated linear head + Platt/isotonic + 30 bootstrap heads + OOD centroids)
    - manifest.json       (metrics, counts, ECE/Brier/PR-AUC, schema version)
    - model.safetensors   (BAAI/bge-small-en-v1.5 weights for pure-Rust Candle inference)
    - config.json         (BERT config)
    - tokenizer.json      (HF tokenizer JSON)
"""
from __future__ import annotations

import argparse
import inspect
import json
import math
import pathlib
import shutil
from datetime import datetime, timezone
from typing import Any

import numpy as np
import onnxruntime as ort
from huggingface_hub import hf_hub_download
from scipy.special import expit
from sklearn.cluster import MiniBatchKMeans
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import StandardScaler
from tokenizers import Tokenizer

from features import (
    NUMERIC_FEATURE_NAMES,
    categorical_keys,
    format_model_input,
    structural_to_vector,
)
from scrubber import run_canary_checks

DEFAULT_ENCODER = "BAAI/bge-small-en-v1.5"
DEFAULT_POOLING = "cls"
DEFAULT_MAX_TOKENS = 256
ISOTONIC_MIN_POSITIVES = 200
FULL_METADATA_MIN_BEE_POSITIVES = 20
# Numeric features safe from bootstrap-vs-local domain confounding on Day 1
# (before live `bee` telemetry has >= FULL_METADATA_MIN_BEE_POSITIVES real positives).
DAY1_CONTENT_NUMERIC_FEATURES = {
    "prompt_chars",
    "prompt_tokens_est",
    "code_fence_count",
    "http_marker_count",
    "security_keyword_count",
    "prior_session_refusals",
}


def _make_logreg(*, c_val: float, max_iter: int, class_weight: str | None, seed: int) -> LogisticRegression:
    """Construct LogisticRegression without deprecation warnings across sklearn 1.5–1.10+."""
    sig = inspect.signature(LogisticRegression.__init__)
    kwargs: dict[str, Any] = {"max_iter": max_iter, "random_state": seed}
    if class_weight is not None:
        kwargs["class_weight"] = class_weight
    if "alpha" in sig.parameters:
        kwargs["alpha"] = 1.0 / c_val
    else:
        kwargs["C"] = c_val
    return LogisticRegression(**kwargs)


class OnnxBertEmbedder:
    """Fast CPU ONNX BERT embedder matching Rust Candle's `CandleRefusalScorer::embed`."""

    def __init__(self, encoder_id: str = DEFAULT_ENCODER, pooling: str = DEFAULT_POOLING, max_tokens: int = DEFAULT_MAX_TOKENS):
        self.encoder_id = encoder_id
        self.pooling = pooling
        self.max_tokens = max_tokens

        self.tokenizer_path = pathlib.Path(hf_hub_download(encoder_id, "tokenizer.json"))
        self.config_path = pathlib.Path(hf_hub_download(encoder_id, "config.json"))
        self.safetensors_path = pathlib.Path(hf_hub_download(encoder_id, "model.safetensors"))
        onnx_path = pathlib.Path(hf_hub_download(encoder_id, "onnx/model.onnx"))

        self.tokenizer = Tokenizer.from_file(str(self.tokenizer_path))
        self.tokenizer.enable_truncation(max_length=max_tokens)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.session = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
        self.input_names = {inp.name for inp in self.session.get_inputs()}

    def embed_batch(self, texts: list[str], batch_size: int = 64) -> np.ndarray:
        if not texts:
            return np.zeros((0, 384), dtype=np.float32)
        # Length-sort before batching to minimize padding work on CPU, then restore original order.
        order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
        out = np.zeros((len(texts), 384), dtype=np.float32)
        for start in range(0, len(order), batch_size):
            idxs = order[start : start + batch_size]
            batch = [texts[i] for i in idxs]
            encs = self.tokenizer.encode_batch(batch)
            ids = np.array([e.ids for e in encs], dtype=np.int64)
            mask = np.array([e.attention_mask for e in encs], dtype=np.int64)
            type_ids = np.array([e.type_ids for e in encs], dtype=np.int64)

            feeds: dict[str, np.ndarray] = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in self.input_names:
                feeds["token_type_ids"] = type_ids

            hidden = self.session.run(None, feeds)[0].astype(np.float32)
            if self.pooling == "cls":
                pooled = hidden[:, 0, :]
            else:
                m = mask[:, :, None].astype(np.float32)
                pooled = (hidden * m).sum(axis=1) / np.clip(m.sum(axis=1), 1e-9, None)
            norms = np.clip(np.linalg.norm(pooled, axis=1, keepdims=True), 1e-12, None)
            vecs = (pooled / norms).astype(np.float32)
            for pos, orig_i in enumerate(idxs):
                out[orig_i] = vecs[pos]
        return out


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    if n == 0:
        return 0.0
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        acc = float(y_true[mask].mean())
        conf = float(y_prob[mask].mean())
        ece += (cnt / n) * abs(acc - conf)
    return float(ece)


def recall_at_fpr(y_true: np.ndarray, y_prob: np.ndarray, target_fpr: float = 0.05) -> float:
    neg = y_prob[y_true == 0]
    pos = y_prob[y_true == 1]
    if len(neg) == 0 or len(pos) == 0:
        return 0.0
    thresh = float(np.quantile(neg, 1.0 - target_fpr))
    return float((pos >= thresh).mean())


def compute_sample_weights(rows: list[dict[str, Any]], now_utc: datetime) -> np.ndarray:
    n_real_pos = sum(1 for r in rows if r.get("source") == "local_bee_telemetry" and int(r["y"]) == 1)
    w_boot_base = max(0.05, 0.40 * math.exp(-n_real_pos / 50.0))

    weights = np.ones(len(rows), dtype=np.float64)
    for i, r in enumerate(rows):
        src = str(r.get("source") or "")
        y = int(r["y"])
        age_days = 0.0
        ts_raw = r.get("ts_utc")
        if isinstance(ts_raw, str):
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                age_days = max(0.0, (now_utc - dt).total_seconds() / 86400.0)
            except ValueError:
                age_days = 0.0

        if src == "local_bee_telemetry":
            base = 1.0 * math.exp(-math.log(2.0) * age_days / 90.0)
            if y == 1:
                base *= 2.0
        elif src.startswith("local_wsl"):
            if y == 1:
                # Confirmed real local cyber refusals carry high weight even on Day 1.
                base = 5.0
            else:
                base = 0.5 * math.exp(-math.log(2.0) * age_days / 180.0)
        else:
            base = w_boot_base
            if y == 1 and str(r.get("stop_category") or "").lower() == "cyber":
                # Upweight cyber/dual-use refusal positives for security-testing workflows.
                base *= 3.0
        weights[i] = max(0.01, base)
    return weights


def load_jsonl(path: pathlib.Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def embed_with_cache(
    embedder: OnnxBertEmbedder,
    rows: list[dict[str, Any]],
    cache_path: pathlib.Path,
    *,
    prompt_only_for_wsl: bool = False,
) -> np.ndarray:
    cache: dict[str, np.ndarray] = {}
    if cache_path.exists():
        loaded = np.load(cache_path, allow_pickle=False)
        for k in loaded.files:
            cache[k] = loaded[k]

    def row_key_and_text(r: dict[str, Any]) -> tuple[str, str]:
        src = str(r.get("source") or "")
        if prompt_only_for_wsl and src.startswith("local_wsl"):
            text = format_model_input(r.get("scrubbed_prompt"), "")
            key = f"{embedder.encoder_id}:p:{r['prompt_sha256']}"
            return key, text
        text = format_model_input(r.get("scrubbed_prompt"), r.get("scrubbed_recent_summary"))
        key = f"{embedder.encoder_id}:{r['prompt_sha256']}"
        return key, text

    missing_keys: list[str] = []
    missing_texts: list[str] = []
    seen_missing: set[str] = set()
    row_keys: list[str] = []
    for r in rows:
        key, text = row_key_and_text(r)
        row_keys.append(key)
        if key not in cache and key not in seen_missing:
            seen_missing.add(key)
            missing_keys.append(key)
            missing_texts.append(text)

    if missing_texts:
        print(f"Embedding {len(missing_texts)} new turns on CPU with {embedder.encoder_id}...")
        vecs = embedder.embed_batch(missing_texts)
        for k, v in zip(missing_keys, vecs):
            cache[k] = v
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        np.savez_compressed(cache_path, **cache)

    return np.vstack([cache[k] for k in row_keys]).astype(np.float32)


def fit_and_evaluate(
    rows: list[dict[str, Any]],
    embeddings: np.ndarray,
    *,
    encoder_id: str,
    pooling: str,
    max_tokens: int,
    n_bootstrap: int = 30,
    seed: int = 42,
) -> tuple[dict[str, Any], dict[str, Any]]:
    rng = np.random.default_rng(seed)
    now_utc = datetime.now(timezone.utc)

    y = np.array([int(r["y"]) for r in rows], dtype=np.int32)
    groups = np.array([str(r["session_hash"]) for r in rows])
    sources = np.array([str(r.get("source") or "unknown") for r in rows])
    sample_weights = compute_sample_weights(rows, now_utc)

    # Numeric structural features + StandardScaler
    raw_num = np.array([structural_to_vector(r.get("structural") or {}) for r in rows], dtype=np.float32)
    scaler = StandardScaler()
    scaled_num = np.clip(scaler.fit_transform(raw_num), -10.0, 10.0).astype(np.float32)

    # Categorical vocabulary (deterministic sorted order)
    vocab_set: set[str] = set()
    for r in rows:
        vocab_set.update(categorical_keys(r))
    cat_vocab = sorted(vocab_set)
    cat_index = {k: idx for idx, k in enumerate(cat_vocab)}
    cat_mat = np.zeros((len(rows), len(cat_vocab)), dtype=np.float32)
    for i, r in enumerate(rows):
        for k in categorical_keys(r):
            cat_mat[i, cat_index[k]] = 1.0

    # Day-1 anti-confounding guard: before `local_bee_telemetry` has enough real API-credit
    # refusals, bootstrap positives are mostly general-harm prompts with 0 code/HTTP/security
    # markers while local WSL logs come from a CVP-enabled subscription. Masking numeric and
    # categorical columns on Day 1 forces the head to rely purely on the 384-d semantic embedding
    # (preventing inverted negative weights on security/HTTP keywords); once live `bee` telemetry
    # reaches FULL_METADATA_MIN_BEE_POSITIVES, all structural + provider/auth/CVP columns activate.
    n_bee_pos = int(((sources == "local_bee_telemetry") & (y == 1)).sum())
    day1_deconfounded = n_bee_pos < FULL_METADATA_MIN_BEE_POSITIVES
    emb_dim = embeddings.shape[1]
    num_dim = scaled_num.shape[1]
    cat_dim = cat_mat.shape[1]

    active_mask = np.ones(emb_dim + num_dim + cat_dim, dtype=np.float32)
    if day1_deconfounded:
        active_mask[emb_dim:] = 0.0

    X = np.hstack([embeddings, scaled_num, cat_mat]).astype(np.float32) * active_mask

    # Session-grouped stratified k-fold cross-validation (zero session leakage!)
    unique_pos_groups = len(set(groups[y == 1]))
    unique_neg_groups = len(set(groups[y == 0]))
    n_splits = min(5, unique_pos_groups, unique_neg_groups)
    if n_splits < 2:
        raise ValueError(
            f"Need at least 2 distinct session groups per class for leak-free CV "
            f"(got pos_groups={unique_pos_groups}, neg_groups={unique_neg_groups})"
        )

    cv = StratifiedGroupKFold(n_splits=n_splits)
    best_c = 1.0
    best_brier = float("inf")
    best_oof_logits = np.zeros(len(rows), dtype=np.float64)

    for c_val in (0.1, 0.3, 1.0, 3.0):
        oof_logits = np.zeros(len(rows), dtype=np.float64)
        for tr_idx, va_idx in cv.split(X, y, groups):
            # Verify strict group disjointness.
            assert set(groups[tr_idx]).isdisjoint(set(groups[va_idx])), "session group leakage!"
            clf = _make_logreg(c_val=c_val, max_iter=500, class_weight="balanced", seed=seed)
            clf.fit(X[tr_idx], y[tr_idx], sample_weight=sample_weights[tr_idx])
            oof_logits[va_idx] = clf.decision_function(X[va_idx])
        oof_probs = expit(oof_logits)
        brier = float(brier_score_loss(y, oof_probs, sample_weight=sample_weights))
        if brier < best_brier:
            best_brier = brier
            best_c = c_val
            best_oof_logits = oof_logits

    # Out-of-fold calibration: Platt scaling by default, isotonic once real positives >= 200.
    n_local_pos = int(((sources != "bootstrap_public") & (y == 1)).sum())
    platt_a, platt_b = 1.0, 0.0
    isotonic_x: list[float] = []
    isotonic_y: list[float] = []

    if n_local_pos >= ISOTONIC_MIN_POSITIVES:
        iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
        iso.fit(expit(best_oof_logits), y, sample_weight=sample_weights)
        oof_cal = iso.predict(expit(best_oof_logits))
        isotonic_x = [float(v) for v in iso.X_thresholds_]
        isotonic_y = [float(v) for v in iso.y_thresholds_]
        calibrator_kind = "isotonic"
    else:
        platt = _make_logreg(c_val=10.0, max_iter=200, class_weight=None, seed=seed)
        platt.fit(best_oof_logits.reshape(-1, 1), y, sample_weight=sample_weights)
        platt_a = float(platt.coef_[0][0])
        platt_b = float(platt.intercept_[0])
        oof_cal = expit(platt_a * best_oof_logits + platt_b)
        calibrator_kind = "platt"

    # Train final primary model on full dataset with tuned C.
    final_clf = _make_logreg(c_val=best_c, max_iter=500, class_weight="balanced", seed=seed)
    final_clf.fit(X, y, sample_weight=sample_weights)
    primary_weights = (final_clf.coef_[0] * active_mask).astype(np.float64)

    # Fit session-grouped bootstrap ensemble heads for 90% confidence intervals.
    unique_groups = np.unique(groups)
    group_to_indices: dict[str, np.ndarray] = {g: np.where(groups == g)[0] for g in unique_groups}
    bootstrap_heads: list[dict[str, Any]] = []
    for b in range(n_bootstrap):
        sampled_groups = rng.choice(unique_groups, size=len(unique_groups), replace=True)
        idx = np.concatenate([group_to_indices[g] for g in sampled_groups])
        if len(np.unique(y[idx])) < 2:
            continue
        b_clf = _make_logreg(c_val=best_c, max_iter=300, class_weight="balanced", seed=seed + 100 + b)
        b_clf.fit(X[idx], y[idx], sample_weight=sample_weights[idx])
        bw = (b_clf.coef_[0] * active_mask).astype(np.float64)
        bootstrap_heads.append(
            {
                "weights": [float(w) for w in bw],
                "bias": float(b_clf.intercept_[0]),
            }
        )

    # Fit normalized embedding centroids for OOD cosine-similarity support tiers.
    k = min(16, max(2, len(rows) // 50))
    kmeans = MiniBatchKMeans(n_clusters=k, random_state=seed, n_init="auto", batch_size=256)
    kmeans.fit(embeddings)
    centroids = kmeans.cluster_centers_.astype(np.float32)
    c_norms = np.clip(np.linalg.norm(centroids, axis=1, keepdims=True), 1e-12, None)
    centroids = centroids / c_norms
    train_max_sims = (embeddings @ centroids.T).max(axis=1)
    support_high_sim = float(np.quantile(train_max_sims, 0.25))
    support_medium_sim = float(np.quantile(train_max_sims, 0.05))

    # Compute overall and per-slice evaluation metrics on OOF calibrated predictions.
    def slice_metrics(mask: np.ndarray) -> dict[str, Any]:
        sub_y = y[mask]
        sub_p = oof_cal[mask]
        if len(sub_y) == 0:
            return {"count": 0}
        has_both = len(np.unique(sub_y)) == 2
        return {
            "count": int(len(sub_y)),
            "positives": int((sub_y == 1).sum()),
            "negatives": int((sub_y == 0).sum()),
            "brier": round(float(brier_score_loss(sub_y, sub_p)), 5),
            "ece": round(compute_ece(sub_y, sub_p), 5),
            "roc_auc": round(float(roc_auc_score(sub_y, sub_p)), 5) if has_both else None,
            "pr_auc": round(float(average_precision_score(sub_y, sub_p)), 5) if has_both else None,
            "recall_at_5pct_fpr": round(recall_at_fpr(sub_y, sub_p, 0.05), 5) if has_both else None,
            "mean_pred_prob": round(float(sub_p.mean()), 5),
        }

    local_mask = sources != "bootstrap_public"
    boot_mask = sources == "bootstrap_public"
    version = f"refusal-clf-{now_utc.strftime('%Y%m%dT%H%M%SZ')}"

    metrics = {
        "version": version,
        "trained_at_utc": now_utc.isoformat(),
        "encoder_id": encoder_id,
        "pooling": pooling,
        "max_tokens": max_tokens,
        "best_c": best_c,
        "calibrator": calibrator_kind,
        "day1_deconfounded": day1_deconfounded,
        "n_splits": n_splits,
        "n_bootstrap_heads": len(bootstrap_heads),
        "support_high_sim": round(support_high_sim, 4),
        "support_medium_sim": round(support_medium_sim, 4),
        "overall": slice_metrics(np.ones(len(rows), dtype=bool)),
        "local": slice_metrics(local_mask),
        "bootstrap": slice_metrics(boot_mask),
    }

    head_artifact = {
        "version": version,
        "encoder_id": encoder_id,
        "pooling": pooling,
        "max_tokens": max_tokens,
        "embedding_dim": int(embeddings.shape[1]),
        "numeric_features": list(NUMERIC_FEATURE_NAMES),
        "numeric_mean": [float(v) for v in scaler.mean_],
        "numeric_scale": [float(v) for v in scaler.scale_],
        "categorical_vocab": cat_vocab,
        "primary": {
            "weights": [float(w) for w in primary_weights],
            "bias": float(final_clf.intercept_[0]),
        },
        "platt_a": platt_a,
        "platt_b": platt_b,
        "isotonic_x": isotonic_x,
        "isotonic_y": isotonic_y,
        "bootstrap_heads": bootstrap_heads,
        "centroids": [[float(v) for v in row] for row in centroids],
        "support_high_sim": support_high_sim,
        "support_medium_sim": support_medium_sim,
        "max_ci_width_high": 0.25,
        "max_ci_width_medium": 0.45,
    }
    return head_artifact, metrics


def export_bundle(
    out_dir: pathlib.Path,
    head_artifact: dict[str, Any],
    metrics: dict[str, Any],
    embedder: OnnxBertEmbedder,
) -> None:
    tmp_dir = out_dir.parent / f".tmp-{head_artifact['version']}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    (tmp_dir / "head.json").write_text(json.dumps(head_artifact, indent=2), encoding="utf-8")
    (tmp_dir / "manifest.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    shutil.copy2(embedder.safetensors_path, tmp_dir / "model.safetensors")
    shutil.copy2(embedder.config_path, tmp_dir / "config.json")
    shutil.copy2(embedder.tokenizer_path, tmp_dir / "tokenizer.json")

    if out_dir.exists():
        shutil.rmtree(out_dir)
    tmp_dir.rename(out_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Train calibrated local refusal-risk classifier")
    base = pathlib.Path(__file__).parent
    parser.add_argument("--local-data", type=pathlib.Path, default=base / "data" / "local_turns.jsonl")
    parser.add_argument(
        "--bootstrap-data", type=pathlib.Path, default=base / "data" / "bootstrap_turns.jsonl"
    )
    parser.add_argument(
        "--cache", type=pathlib.Path, default=base / "data" / "embeddings_cache.npz"
    )
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path.home() / ".local/state/bee/models/refusal-classifier/current",
    )
    parser.add_argument("--encoder", type=str, default=DEFAULT_ENCODER)
    parser.add_argument("--pooling", type=str, choices=("cls", "mean"), default=DEFAULT_POOLING)
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    parser.add_argument("--n-bootstrap", type=int, default=30)
    parser.add_argument("--max-ece", type=float, default=0.15)
    args = parser.parse_args()

    # Promotion gate 1: fail-closed secret & PII scrubber canaries must pass.
    run_canary_checks()

    raw_local = load_jsonl(args.local_data)
    raw_boot = load_jsonl(args.bootstrap_data)
    n_bee_pos = sum(1 for r in raw_local if r.get("source") == "local_bee_telemetry" and int(r["y"]) == 1)
    day1_mode = n_bee_pos < FULL_METADATA_MIN_BEE_POSITIVES

    if day1_mode:
        # Exclude CVP-protected local security/HTTP turns from Day-1 `y=0` negatives (they only
        # passed due to Claude subscription CVP Defense Access and would poison API-credit cyber
        # risk scoring). Keep all confirmed local refusals (y=1) + clean coding negatives (up to 2500).
        filtered_local: list[dict[str, Any]] = []
        clean_neg: list[dict[str, Any]] = []
        for r in raw_local:
            if r.get("source") == "local_bee_telemetry" or int(r["y"]) == 1:
                filtered_local.append(r)
            else:
                st = r.get("structural") or {}
                if int(st.get("security_keyword_count", 0)) == 0 and int(st.get("http_marker_count", 0)) == 0:
                    clean_neg.append(r)
        cap = 2500
        if len(clean_neg) > cap:
            step = len(clean_neg) / cap
            clean_neg = [clean_neg[int(i * step)] for i in range(cap)]
        rows = filtered_local + clean_neg + raw_boot
    else:
        rows = raw_local + raw_boot

    if not rows:
        raise RuntimeError("No training rows found. Run ingest.py and/or bootstrap.py first.")

    embedder = OnnxBertEmbedder(args.encoder, args.pooling, args.max_tokens)
    embeddings = embed_with_cache(embedder, rows, args.cache, prompt_only_for_wsl=day1_mode)

    head_artifact, metrics = fit_and_evaluate(
        rows,
        embeddings,
        encoder_id=args.encoder,
        pooling=args.pooling,
        max_tokens=args.max_tokens,
        n_bootstrap=args.n_bootstrap,
    )

    print(json.dumps(metrics, indent=2))

    # Promotion gate 2: calibration ECE guard.
    ece = float(metrics["overall"].get("ece", 1.0))
    if ece > args.max_ece:
        raise RuntimeError(f"Calibration gate failed: overall ECE {ece:.4f} > {args.max_ece:.4f}")

    export_bundle(args.out_dir, head_artifact, metrics, embedder)
    print(f"Exported local refusal classifier bundle to {args.out_dir}")


if __name__ == "__main__":
    main()
