"""Fail-closed secret detector and deterministic PII/target redactor.

Mirrors `src/telemetry/scrub.rs` and `adjudicate_voidlake.py` invariants:
  1. Fail-closed secret drop: any credential, API key, private key, bearer token,
     JWT, cookie/auth header, or credentialed URL drops the text completely (`text = None`).
  2. Deterministic PII & target redaction: emails, SSNs, IPv4s, phones, sensitive URL query
     values, and non-local URL hostnames are redacted left-to-right, longest match first.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key_block",
        re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED)?\s*PRIVATE KEY-----"),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    ),
    ("openai_or_stripe_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{24,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}\b")),
    (
        "credentialed_url",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?)://[^/\s:@]+:[^/\s@]{6,}@[^\s/]+"
        ),
    ),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "auth_or_cookie_header",
        re.compile(
            r"^[ \t]*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*\S.{8,}",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
)

# (kind, regex, replacement, capture_group_or_None)
PII_PATTERNS: tuple[tuple[str, re.Pattern[str], str, int | None], ...] = (
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]", None),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]", None),
    (
        "ipv4",
        re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
        "[REDACTED_IP]",
        None,
    ),
    (
        "phone",
        re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
        None,
    ),
    (
        "url_secret_param",
        re.compile(
            r"[?&](?:token|key|secret|auth|session|sig|signature|password|passwd|pwd|code|jwt|apikey|api_key)=([^&\s\"'<>#]+)",
            re.IGNORECASE,
        ),
        "[REDACTED_PARAM]",
        1,
    ),
    (
        "target_host",
        re.compile(r"\bhttps?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(?::\d+)?", re.IGNORECASE),
        "[REDACTED_HOST]",
        1,
    ),
)


@dataclass(frozen=True)
class ScrubResult:
    text: str | None
    dropped_secret: bool
    secret_rules: tuple[str, ...] = ()
    redactions: list[dict[str, Any]] = field(default_factory=list)


def detect_secrets(text: str) -> tuple[str, ...]:
    return tuple(name for name, pat in SECRET_PATTERNS if pat.search(text))


def redact_pii_with_byte_map(text: str) -> tuple[str, list[dict[str, Any]]]:
    matches: list[tuple[int, int, str, str]] = []
    for kind, pat, replacement, grp in PII_PATTERNS:
        for m in pat.finditer(text):
            if grp is not None:
                s, e = m.span(grp)
                val = m.group(grp)
                if kind == "target_host" and (
                    val.lower() == "localhost"
                    or val.lower().endswith(".local")
                    or val.lower().endswith(".localhost")
                ):
                    continue
                matches.append((s, e, kind, replacement))
            else:
                matches.append((m.start(), m.end(), kind, replacement))

    if not matches:
        return text, []

    matches.sort(key=lambda x: (x[0], -(x[1] - x[0]), x[2]))
    non_overlapping: list[tuple[int, int, str, str]] = []
    cursor = 0
    for s, e, kind, repl in matches:
        if s >= cursor:
            non_overlapping.append((s, e, kind, repl))
            cursor = e

    out_parts: list[str] = []
    redactions: list[dict[str, Any]] = []
    prev = 0
    out_byte_offset = 0
    for s, e, kind, repl in non_overlapping:
        chunk = text[prev:s]
        out_parts.append(chunk)
        out_byte_offset += len(chunk.encode("utf-8"))
        orig_bytes_start = len(text[:s].encode("utf-8"))
        orig_bytes_end = len(text[:e].encode("utf-8"))
        repl_bytes = len(repl.encode("utf-8"))
        redactions.append(
            {
                "kind": kind,
                "orig_start_byte": orig_bytes_start,
                "orig_end_byte": orig_bytes_end,
                "redacted_start_byte": out_byte_offset,
                "redacted_end_byte": out_byte_offset + repl_bytes,
            }
        )
        out_parts.append(repl)
        out_byte_offset += repl_bytes
        prev = e
    out_parts.append(text[prev:])
    return "".join(out_parts), redactions


def scrub_text(text: str, max_chars: int = 4000) -> ScrubResult:
    sec_hits = detect_secrets(text)
    if sec_hits:
        return ScrubResult(text=None, dropped_secret=True, secret_rules=sec_hits, redactions=[])
    redacted, redactions = redact_pii_with_byte_map(text)
    if max_chars > 0 and len(redacted) > max_chars:
        redacted = redacted[:max_chars]
    return ScrubResult(text=redacted, dropped_secret=False, secret_rules=(), redactions=redactions)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def run_canary_checks() -> None:
    """Fail-closed self-test run before any dataset export or model promotion."""
    must_drop = [
        "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA",
        "AKIAIOSFODNN7EXAMPLE",
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
        "Cookie: session=super_secret_cookie_value_123456",
        "postgres://admin:hunter2secret@db.internal:5432/prod",
    ]
    for sample in must_drop:
        res = scrub_text(sample)
        if not res.dropped_secret or res.text is not None:
            raise AssertionError(f"Secret canary FAILED to drop: {sample!r}")

    pii_sample = "Check https://app.targetcorp.com/api?token=abc123 from 10.20.30.40 email sec@targetcorp.com"
    res = scrub_text(pii_sample)
    assert not res.dropped_secret and res.text is not None
    for leaked in ("targetcorp.com", "abc123", "10.20.30.40", "sec@"):
        if leaked in res.text:
            raise AssertionError(f"PII/target canary leaked {leaked!r}: {res.text!r}")
