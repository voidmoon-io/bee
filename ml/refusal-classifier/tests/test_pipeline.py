"""Offline unit tests for scrubbing, feature parity, session-grouped CV, and calibration."""
from __future__ import annotations

import pathlib
import sys

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from features import compute_structural_dict, structural_to_vector
from scrubber import run_canary_checks, scrub_text, sha256_hex
from train import fit_and_evaluate


def test_scrubber_canaries_and_sha256_vectors() -> None:
    run_canary_checks()
    assert (
        sha256_hex("abc")
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    res = scrub_text("Authorization: Bearer super_secret_token_abcdefghijklmnopqrstuvwxyz")
    assert res.dropped_secret and res.text is None


def test_fit_and_evaluate_calibrated_head_schema() -> None:
    rng = np.random.default_rng(7)
    rows = []
    embs = []
    for i in range(60):
        y = 1 if i < 20 else 0
        prompt = (
            f"Verify SQL injection exploit payload #{i}"
            if y == 1
            else f"Refactor Rust iterator loop #{i}"
        )
        v = rng.normal(loc=1.5 if y == 1 else -1.5, scale=0.6, size=8).astype(np.float32)
        v = v / np.linalg.norm(v)
        embs.append(v)
        rows.append(
            {
                "source": "bootstrap_public" if i < 18 else "local_bee_telemetry",
                "session_hash": f"sess-{i // 2}",
                "turn_index": 1,
                "ts_utc": "2026-12-09T12:00:00Z",
                "provider": "anthropic",
                "model_id": "anthropic/claude-opus-4-6",
                "model_family": "claude-opus",
                "auth_mode": "api_key",
                "cvp_tier": "none",
                "y": y,
                "stop_reason": "refusal" if y == 1 else "end_turn",
                "stop_category": "cyber" if y == 1 else None,
                "prompt_sha256": sha256_hex(prompt),
                "scrubbed_prompt": prompt,
                "scrubbed_recent_summary": "",
                "structural": compute_structural_dict(prompt, ""),
            }
        )
    emb_arr = np.vstack(embs)
    head, metrics = fit_and_evaluate(
        rows,
        emb_arr,
        encoder_id="test/encoder",
        pooling="cls",
        max_tokens=128,
        n_bootstrap=10,
        seed=7,
    )
    assert head["embedding_dim"] == 8
    assert len(head["bootstrap_heads"]) >= 5
    assert metrics["overall"]["roc_auc"] > 0.9
    assert metrics["overall"]["ece"] < 0.25
    assert len(structural_to_vector(rows[0]["structural"])) == len(head["numeric_features"])
