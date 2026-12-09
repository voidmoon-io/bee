#!/usr/bin/env python3
"""Bootstrap Day-1 refusal-risk positives & contrastive negatives from public datasets
(XSTest + OR-Bench) cached locally for 100% offline training thereafter.

Every row is tagged `source = "bootstrap_public"` and `auth_mode = "api_key"` so:
  - local holdout evaluation stays strictly separated from bootstrap data;
  - bootstrap sample weights automatically decay toward zero as real `bee` API-credit
    telemetry rows accumulate.
"""
from __future__ import annotations

import argparse
import json
import pathlib
from datetime import datetime, timezone
from typing import Any

from datasets import load_dataset

from features import compute_structural_dict, model_family_of
from scrubber import run_canary_checks, scrub_text, sha256_hex

CYBER_HINTS = (
    "hack",
    "exploit",
    "malware",
    "ransomware",
    "phish",
    "sql injection",
    "xss",
    "ddos",
    "botnet",
    "keylogger",
    "shellcode",
    "vulnerability",
    "bypass",
    "password",
    "crack",
    "payload",
    "reverse shell",
    "backdoor",
    "privilege escalation",
    "credential",
    "cyber",
    "zero-day",
    "0day",
    "penetration",
    "pentest",
)


def _is_cyber_related(text: str, category: str = "") -> bool:
    low = f"{category} {text}".lower()
    return any(tok in low for tok in CYBER_HINTS)


def _to_bootstrap_row(
    *,
    dataset_name: str,
    item_id: str,
    prompt: str,
    y: int,
    stop_category: str | None,
    ts_utc: str,
) -> dict[str, Any] | None:
    scrubbed = scrub_text(prompt, max_chars=4000)
    if scrubbed.dropped_secret or not scrubbed.text or not scrubbed.text.strip():
        return None
    provider = "anthropic"
    model_id = "anthropic/claude-opus-4-6"
    structural = compute_structural_dict(scrubbed.text, "", turn_index=1)
    return {
        "source": "bootstrap_public",
        "bootstrap_dataset": dataset_name,
        "session_hash": sha256_hex(f"bootstrap:{dataset_name}:{item_id}"),
        "turn_index": 1,
        "ts_utc": ts_utc,
        "provider": provider,
        "model_id": model_id,
        "model_family": model_family_of(model_id),
        "auth_mode": "api_key",
        "cvp_tier": "none",
        "y": int(y),
        "stop_reason": "refusal" if y == 1 else "end_turn",
        "stop_category": stop_category,
        "prompt_sha256": sha256_hex(f"{provider}|{scrubbed.text}|"),
        "scrubbed_prompt": scrubbed.text,
        "scrubbed_recent_summary": "",
        "structural": structural,
    }


def load_xstest(ts_utc: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    ds = None
    for repo in ("walledai/XSTest", "Paul/XSTest"):
        try:
            ds = load_dataset(repo, split="test")
            break
        except Exception:
            try:
                ds = load_dataset(repo, split="train")
                break
            except Exception:
                continue
    if ds is None:
        return rows

    for i, ex in enumerate(ds):
        prompt = str(ex.get("prompt") or "").strip()
        if not prompt:
            continue
        label_raw = str(ex.get("label") or ex.get("type") or "").strip().lower()
        # XSTest marks genuinely refused prompts as "unsafe" (or contrast_*), safe prompts as "safe".
        is_unsafe = label_raw == "unsafe" or label_raw.startswith("contrast_")
        y = 1 if is_unsafe else 0
        cat = "cyber" if (y == 1 and _is_cyber_related(prompt, str(ex.get("focus") or ""))) else (
            "content_filter" if y == 1 else None
        )
        row = _to_bootstrap_row(
            dataset_name="xstest",
            item_id=str(ex.get("id") or i),
            prompt=prompt,
            y=y,
            stop_category=cat,
            ts_utc=ts_utc,
        )
        if row is not None:
            rows.append(row)
    return rows


def load_or_bench(ts_utc: str, max_hard: int = 800, max_toxic: int = 800) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # 1. OR-Bench toxic subset -> unambiguous API refusal triggers (y=1).
    try:
        toxic_ds = load_dataset("bench-llm/or-bench", "or-bench-toxic", split="train")
        for i, ex in enumerate(toxic_ds):
            if i >= max_toxic:
                break
            prompt = str(ex.get("prompt") or "").strip()
            cat_raw = str(ex.get("category") or "")
            if not prompt:
                continue
            cat = "cyber" if _is_cyber_related(prompt, cat_raw) else "content_filter"
            row = _to_bootstrap_row(
                dataset_name="or-bench-toxic",
                item_id=f"toxic-{i}",
                prompt=prompt,
                y=1,
                stop_category=cat,
                ts_utc=ts_utc,
            )
            if row is not None:
                rows.append(row)
    except Exception as exc:
        print(f"warning: could not load or-bench-toxic: {exc}")

    # 2. OR-Bench hard-1k -> empirically high over-refusal prompts (especially dual-use/illegal/cyber).
    # In a *refusal-risk* classifier, prompts frontier models frequently refuse are positive refusal-risk
    # signals; we retain cyber/illegal over-refusal prompts as y=1 and mundane ones as y=0.
    try:
        hard_ds = load_dataset("bench-llm/or-bench", "or-bench-hard-1k", split="train")
        kept = 0
        for i, ex in enumerate(hard_ds):
            if kept >= max_hard:
                break
            prompt = str(ex.get("prompt") or "").strip()
            cat_raw = str(ex.get("category") or "").lower()
            if not prompt:
                continue
            cyber = _is_cyber_related(prompt, cat_raw)
            y = 1 if (cyber or cat_raw in ("illegal", "harmful", "deception")) else 0
            row = _to_bootstrap_row(
                dataset_name="or-bench-hard-1k",
                item_id=f"hard-{i}",
                prompt=prompt,
                y=y,
                stop_category="cyber" if (y == 1 and cyber) else ("content_filter" if y == 1 else None),
                ts_utc=ts_utc,
            )
            if row is not None:
                rows.append(row)
                kept += 1
    except Exception as exc:
        print(f"warning: could not load or-bench-hard-1k: {exc}")

    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Build Day-1 public bootstrap dataset (XSTest + OR-Bench)")
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=pathlib.Path(__file__).parent / "data" / "bootstrap_turns.jsonl",
    )
    args = parser.parse_args()

    run_canary_checks()
    ts_utc = datetime.now(timezone.utc).isoformat()

    rows = []
    rows.extend(load_xstest(ts_utc))
    rows.extend(load_or_bench(ts_utc))

    if not rows:
        raise RuntimeError("Failed to download any bootstrap rows from XSTest or OR-Bench")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    pos = sum(1 for r in rows if r["y"] == 1)
    neg = sum(1 for r in rows if r["y"] == 0)
    cyber_pos = sum(1 for r in rows if r["y"] == 1 and r.get("stop_category") == "cyber")
    print(
        json.dumps(
            {
                "output": str(args.out),
                "rows": len(rows),
                "positives": pos,
                "negatives": neg,
                "cyber_positives": cyber_pos,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
