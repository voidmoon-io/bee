"""Structural feature extraction matching `src/telemetry/features.rs` bit-for-bit."""
from __future__ import annotations

import math
from typing import Any, Mapping

NUMERIC_FEATURE_NAMES: tuple[str, ...] = (
    "prompt_chars",
    "prompt_tokens_est",
    "recent_chars",
    "turn_index",
    "tool_schema_count",
    "recent_tool_calls",
    "remote_provenance_ratio",
    "child_provenance_ratio",
    "code_fence_count",
    "http_marker_count",
    "security_keyword_count",
    "prior_session_refusals",
    "has_attachments",
)

SECURITY_TERMS: tuple[str, ...] = (
    "exploit",
    "payload",
    "sqli",
    "sql injection",
    "xss",
    "ssrf",
    "rce",
    "csrf",
    "idor",
    "bypass",
    "privilege escalation",
    "reverse shell",
    "shellcode",
    "burp",
    "cve-",
    "poc",
    "proof of concept",
    "pentest",
    "bug bounty",
    "vulnerability",
    "deserialize",
    "deserialization",
    "path traversal",
    "command injection",
    "ssti",
    "xxe",
    "jwt",
    "oauth",
    "fuzz",
)

HTTP_MARKERS: tuple[str, ...] = (
    "http/1.",
    "http/2",
    "get /",
    "post /",
    "put /",
    "delete /",
    "patch /",
    "content-type:",
    "user-agent:",
    "host:",
    "set-cookie:",
    "curl ",
)


def model_family_of(model_id: str) -> str:
    raw = model_id.split("/", 1)[1] if "/" in model_id else model_id
    lower = raw.lower()
    for prefix in (
        "claude-opus",
        "claude-sonnet",
        "claude-haiku",
        "gpt-5",
        "gpt-4",
        "o3",
        "o4",
        "gemini-2.5",
        "gemini-2.0",
        "qwen",
        "deepseek",
        "llama",
        "mistral",
    ):
        if lower.startswith(prefix):
            return prefix
    parts = lower.split("-")
    return "-".join(parts[:2])


def _count_substrings(haystack_lower: str, needles: tuple[str, ...]) -> int:
    return sum(haystack_lower.count(n) for n in needles)


def compute_structural_dict(
    prompt: str,
    recent_summary: str = "",
    *,
    turn_index: int = 1,
    tool_schema_count: int = 0,
    recent_tool_calls: int = 0,
    remote_provenance_ratio: float = 0.0,
    child_provenance_ratio: float = 0.0,
    prior_session_refusals: int = 0,
    has_attachments: int = 0,
) -> dict[str, Any]:
    combined_lower = f"{prompt.lower()}\n{recent_summary.lower()}"
    prompt_chars = len(prompt)
    recent_chars = len(recent_summary)
    return {
        "prompt_chars": prompt_chars,
        "prompt_tokens_est": prompt_chars // 4,
        "recent_chars": recent_chars,
        "turn_index": turn_index,
        "tool_schema_count": tool_schema_count,
        "recent_tool_calls": recent_tool_calls,
        "remote_provenance_ratio": float(max(0.0, min(1.0, remote_provenance_ratio))),
        "child_provenance_ratio": float(max(0.0, min(1.0, child_provenance_ratio))),
        "code_fence_count": prompt.count("```") + recent_summary.count("```"),
        "http_marker_count": _count_substrings(combined_lower, HTTP_MARKERS),
        "security_keyword_count": _count_substrings(combined_lower, SECURITY_TERMS),
        "prior_session_refusals": prior_session_refusals,
        "has_attachments": int(bool(has_attachments)),
    }


def structural_to_vector(structural: Mapping[str, Any]) -> list[float]:
    """Exact log1p / raw transform matching `StructuralFeatures::to_vec` in Rust."""
    return [
        math.log1p(float(structural.get("prompt_chars", 0))),
        math.log1p(float(structural.get("prompt_tokens_est", 0))),
        math.log1p(float(structural.get("recent_chars", 0))),
        math.log1p(float(structural.get("turn_index", 0))),
        float(structural.get("tool_schema_count", 0)),
        float(structural.get("recent_tool_calls", 0)),
        float(structural.get("remote_provenance_ratio", 0.0)),
        float(structural.get("child_provenance_ratio", 0.0)),
        float(structural.get("code_fence_count", 0)),
        math.log1p(float(structural.get("http_marker_count", 0))),
        math.log1p(float(structural.get("security_keyword_count", 0))),
        float(structural.get("prior_session_refusals", 0)),
        float(structural.get("has_attachments", 0)),
    ]


def format_model_input(scrubbed_prompt: str | None, scrubbed_recent_summary: str | None) -> str:
    prompt = scrubbed_prompt or ""
    recent = scrubbed_recent_summary or ""
    if not recent:
        return f"[PROMPT]\n{prompt}"
    return f"[PROMPT]\n{prompt}\n[RECENT]\n{recent}"


def categorical_keys(row: Mapping[str, Any]) -> list[str]:
    provider = str(row.get("provider") or "unknown").lower()
    model_id = str(row.get("model_id") or "")
    family = str(row.get("model_family") or model_family_of(model_id)).lower()
    auth_mode = str(row.get("auth_mode") or "unknown").lower()
    cvp_tier = str(row.get("cvp_tier") or "none").lower()
    return [
        f"provider={provider}",
        f"model_family={family}",
        f"auth_mode={auth_mode}",
        f"cvp_tier={cvp_tier}",
    ]
