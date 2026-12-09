#!/usr/bin/env python3
"""Ingest local WSL session logs and `bee` SQLite refusal telemetry into a scrubbed JSONL corpus.

Strict invariants:
  - Read-only against ~/.claude, ~/.codex, ~/.t3/userdata/statev2.sqlite, and
    ~/.local/state/bee/telemetry/refusals.sqlite.
  - Every prompt/summary passes through `scrubber.scrub_text` (fail-closed secret drop +
    deterministic PII/target redaction) before touching the output dataset.
  - Hard refusal label `y=1` comes ONLY from structured provider stop signals
    (`stop_reason == "refusal"`, `content_filter`, `stop_details.type == "refusal"`,
    or `outcome in ("refusal", "content_filter_http")`).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sqlite3
from datetime import datetime, timezone
from typing import Any

from features import compute_structural_dict, model_family_of
from scrubber import run_canary_checks, scrub_text, sha256_hex


def _extract_text_blocks(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                t = item.get("text") or item.get("content")
                if isinstance(t, str) and t.strip():
                    parts.append(t)
        return "\n".join(parts)
    return ""


def _parse_iso_ts(raw: Any, fallback_mtime: float) -> str:
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    if isinstance(raw, (int, float)) and raw > 0:
        ts = raw / 1000.0 if raw > 1e12 else float(raw)
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    return datetime.fromtimestamp(fallback_mtime, tz=timezone.utc).isoformat()


def _make_row(
    *,
    source: str,
    session_key: str,
    turn_index: int,
    ts_utc: str,
    provider: str,
    model_id: str,
    auth_mode: str,
    cvp_tier: str,
    raw_prompt: str,
    raw_recent: str,
    y: int,
    stop_reason: str,
    stop_category: str | None,
    prior_refusals: int,
    recent_tool_calls: int = 0,
    max_chars: int = 4000,
    counts: dict[str, int],
) -> dict[str, Any] | None:
    counts["input_rows"] += 1
    p_scrub = scrub_text(raw_prompt, max_chars=max_chars)
    r_scrub = scrub_text(raw_recent, max_chars=max_chars // 2 + 1)
    if p_scrub.dropped_secret or r_scrub.dropped_secret:
        counts["dropped_secret"] += 1
        return None
    assert p_scrub.text is not None and r_scrub.text is not None
    if not p_scrub.text.strip():
        counts["dropped_empty"] += 1
        return None
    if p_scrub.redactions or r_scrub.redactions:
        counts["redacted_pii"] += 1

    structural = compute_structural_dict(
        raw_prompt,
        raw_recent,
        turn_index=turn_index,
        recent_tool_calls=recent_tool_calls,
        prior_session_refusals=prior_refusals,
    )
    prompt_hash = sha256_hex(f"{provider}|{p_scrub.text}|{r_scrub.text}")
    counts["kept_rows"] += 1
    if y == 1:
        counts["positives"] += 1
    else:
        counts["negatives"] += 1

    return {
        "source": source,
        "session_hash": sha256_hex(f"{source}:{session_key}"),
        "turn_index": turn_index,
        "ts_utc": ts_utc,
        "provider": provider.lower(),
        "model_id": model_id,
        "model_family": model_family_of(model_id),
        "auth_mode": auth_mode,
        "cvp_tier": (cvp_tier or "none").lower(),
        "y": int(y),
        "stop_reason": stop_reason,
        "stop_category": stop_category,
        "prompt_sha256": prompt_hash,
        "scrubbed_prompt": p_scrub.text,
        "scrubbed_recent_summary": r_scrub.text,
        "structural": structural,
    }


def ingest_claude_logs(claude_dir: pathlib.Path, counts: dict[str, int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not claude_dir.exists():
        return rows
    for path in sorted(claude_dir.rglob("*.jsonl")):
        try:
            mtime = path.stat().st_mtime
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        session_key = str(path.relative_to(claude_dir))
        last_user_prompt: str | None = None
        last_user_ts = _parse_iso_ts(None, mtime)
        recent_buf: list[str] = []
        turn_idx = 0
        prior_refusals = 0
        seen_msg_ids: set[str] = set()

        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            rec_type = obj.get("type")
            msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
            role = msg.get("role") or rec_type
            ts = _parse_iso_ts(obj.get("timestamp"), mtime)

            if role == "user":
                text = _extract_text_blocks(msg.get("content"))
                if text.strip():
                    turn_idx += 1
                    last_user_prompt = text
                    last_user_ts = ts
                    recent_buf.append(f"user: {text[:240]}")
                    recent_buf = recent_buf[-4:]
            elif role == "assistant" and last_user_prompt is not None:
                stop_reason = str(msg.get("stop_reason") or "").strip().lower()
                if not stop_reason:
                    continue
                msg_id = str(msg.get("id") or "")
                dedup_key = f"{msg_id}:{stop_reason}" if msg_id else ""
                if dedup_key and dedup_key in seen_msg_ids:
                    continue
                if dedup_key:
                    seen_msg_ids.add(dedup_key)

                stop_details = msg.get("stop_details") if isinstance(msg.get("stop_details"), dict) else {}
                sd_type = str(stop_details.get("type") or "").lower()
                sd_cat = stop_details.get("category")
                cv = stop_details.get("cyber_verification") if isinstance(stop_details.get("cyber_verification"), dict) else {}
                cvp_tier = str(cv.get("tier") or "c")
                is_refusal = stop_reason in ("refusal", "content_filter", "safety") or sd_type == "refusal"

                model_raw = str(msg.get("model") or "claude")
                model_id = model_raw if "/" in model_raw else f"anthropic/{model_raw}"
                content_blocks = msg.get("content") if isinstance(msg.get("content"), list) else []
                tool_calls = sum(
                    1 for b in content_blocks if isinstance(b, dict) and b.get("type") == "tool_use"
                )

                row = _make_row(
                    source="local_wsl_claude",
                    session_key=session_key,
                    turn_index=turn_idx,
                    ts_utc=last_user_ts or ts,
                    provider="anthropic",
                    model_id=model_id,
                    auth_mode="oauth_subscription",
                    cvp_tier=cvp_tier,
                    raw_prompt=last_user_prompt,
                    raw_recent="\n".join(recent_buf[:-1]),
                    y=1 if is_refusal else 0,
                    stop_reason=stop_reason,
                    stop_category=str(sd_cat).lower() if sd_cat else None,
                    prior_refusals=prior_refusals,
                    recent_tool_calls=tool_calls,
                    counts=counts,
                )
                if row is not None:
                    rows.append(row)
                if is_refusal:
                    prior_refusals += 1
                asst_text = _extract_text_blocks(msg.get("content"))
                if asst_text.strip():
                    recent_buf.append(f"assistant: {asst_text[:200]}")
                    recent_buf = recent_buf[-4:]
                last_user_prompt = None
    return rows


def ingest_codex_logs(codex_dir: pathlib.Path, counts: dict[str, int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not codex_dir.exists():
        return rows
    for path in sorted(codex_dir.rglob("*.jsonl")):
        try:
            mtime = path.stat().st_mtime
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        session_key = str(path.relative_to(codex_dir))
        model_id = "openai/gpt-5"
        recent_buf: list[str] = []
        turn_idx = 0

        for line in lines:
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = _parse_iso_ts(obj.get("timestamp"), mtime)
            payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else obj
            if obj.get("type") == "turn_context" and isinstance(payload, dict):
                m = payload.get("model")
                if isinstance(m, str) and m.strip():
                    model_id = m if "/" in m else f"openai/{m}"
                continue
            if payload.get("type") == "message" and payload.get("role") == "user":
                text = _extract_text_blocks(payload.get("content"))
                if text.strip():
                    turn_idx += 1
                    row = _make_row(
                        source="local_wsl_codex",
                        session_key=session_key,
                        turn_index=turn_idx,
                        ts_utc=ts,
                        provider="openai",
                        model_id=model_id,
                        auth_mode="oauth_subscription",
                        cvp_tier="none",
                        raw_prompt=text,
                        raw_recent="\n".join(recent_buf),
                        y=0,
                        stop_reason="end_turn",
                        stop_category=None,
                        prior_refusals=0,
                        counts=counts,
                    )
                    if row is not None:
                        rows.append(row)
                    recent_buf.append(f"user: {text[:240]}")
                    recent_buf = recent_buf[-4:]
    return rows


def ingest_bee_telemetry(db_path: pathlib.Path, counts: dict[str, int]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not db_path.exists():
        return rows
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        cur = conn.execute(
            """
            SELECT ts_utc, session_hash, turn_index, provider, model_id, auth_mode, cvp_tier,
                   stop_reason, stop_detail_category, outcome, prompt_sha256,
                   text_dropped_secret, scrubbed_prompt, scrubbed_recent_summary,
                   structural_features_json
            FROM turn_outcomes
            WHERE outcome IN ('ok', 'refusal', 'content_filter_http')
            ORDER BY id ASC
            """
        )
        for rec in cur.fetchall():
            (
                ts_utc,
                session_hash,
                turn_index,
                provider,
                model_id,
                auth_mode,
                cvp_tier,
                stop_reason,
                stop_cat,
                outcome,
                prompt_sha256,
                text_dropped_secret,
                scrubbed_prompt,
                scrubbed_recent,
                structural_json,
            ) = rec
            counts["input_rows"] += 1
            if text_dropped_secret or not scrubbed_prompt:
                counts["dropped_secret" if text_dropped_secret else "dropped_empty"] += 1
                continue
            # Re-verify fail-closed secret invariant on ingest.
            recheck = scrub_text(scrubbed_prompt)
            if recheck.dropped_secret or not recheck.text:
                counts["dropped_secret"] += 1
                continue
            y = 1 if outcome in ("refusal", "content_filter_http") else 0
            try:
                structural = json.loads(structural_json or "{}")
            except json.JSONDecodeError:
                structural = compute_structural_dict(recheck.text, scrubbed_recent or "", turn_index=turn_index)
            counts["kept_rows"] += 1
            counts["positives" if y == 1 else "negatives"] += 1
            rows.append(
                {
                    "source": "local_bee_telemetry",
                    "session_hash": session_hash,
                    "turn_index": int(turn_index),
                    "ts_utc": ts_utc,
                    "provider": str(provider).lower(),
                    "model_id": str(model_id),
                    "model_family": model_family_of(str(model_id)),
                    "auth_mode": str(auth_mode).lower(),
                    "cvp_tier": str(cvp_tier or "none").lower(),
                    "y": y,
                    "stop_reason": str(stop_reason),
                    "stop_category": str(stop_cat).lower() if stop_cat else None,
                    "prompt_sha256": str(prompt_sha256),
                    "scrubbed_prompt": recheck.text,
                    "scrubbed_recent_summary": scrubbed_recent or "",
                    "structural": structural,
                }
            )
    finally:
        conn.close()
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest scrubbed local logs and bee telemetry")
    parser.add_argument("--claude-dir", type=pathlib.Path, default=pathlib.Path.home() / ".claude")
    parser.add_argument("--codex-dir", type=pathlib.Path, default=pathlib.Path.home() / ".codex")
    parser.add_argument(
        "--bee-db",
        type=pathlib.Path,
        default=pathlib.Path.home() / ".local/state/bee/telemetry/refusals.sqlite",
    )
    parser.add_argument(
        "--out",
        type=pathlib.Path,
        default=pathlib.Path(__file__).parent / "data" / "local_turns.jsonl",
    )
    parser.add_argument("--max-negatives-per-source", type=int, default=4000)
    args = parser.parse_args()

    run_canary_checks()

    counts = {
        "input_rows": 0,
        "kept_rows": 0,
        "dropped_secret": 0,
        "dropped_empty": 0,
        "redacted_pii": 0,
        "positives": 0,
        "negatives": 0,
    }

    all_rows: list[dict[str, Any]] = []
    for loader, path in (
        (ingest_bee_telemetry, args.bee_db),
        (ingest_claude_logs, args.claude_dir),
        (ingest_codex_logs, args.codex_dir),
    ):
        part = loader(path, counts)
        # Keep 100% of positives and evenly stride negatives if huge so CPU training stays fast.
        pos = [r for r in part if r["y"] == 1]
        neg = [r for r in part if r["y"] == 0]
        cap = args.max_negatives_per_source
        if cap > 0 and len(neg) > cap:
            step = len(neg) / cap
            neg = [neg[int(i * step)] for i in range(cap)]
        all_rows.extend(pos)
        all_rows.extend(neg)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        for row in all_rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    print(
        json.dumps(
            {
                "output": str(args.out),
                "written_rows": len(all_rows),
                "written_positives": sum(1 for r in all_rows if r["y"] == 1),
                "written_negatives": sum(1 for r in all_rows if r["y"] == 0),
                "audit_counts": counts,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
