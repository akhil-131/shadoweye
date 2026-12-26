"""Hybrid Rule-Based + ML Security Scanner for SHADOWEYE Phase 5.

Layer 1 — Compiled regex rules (fast, deterministic, catches known patterns).
Layer 2 — TF-IDF + Logistic Regression model (`ml_detector.predict`), catching
          paraphrased or obfuscated prompt injections that miss exact regexes.

IMPORTANT SECURITY PRINCIPLE:
ML probability raises risk scores and alerts, while deterministic RBAC,
path canonicalization, and email domain allowlists enforce actual access control
even if ML misses a brand-new attack.
"""

import json
import re
from typing import Any

from app.services.ml_detector import ml_detector

# Tool risk tier adjustment blended into the combined risk score.
TIER_WEIGHTS: dict[str, float] = {
    "low": 0.0,
    "medium": 0.10,
    "high": 0.25,
    "critical": 0.40,
}

# Patterns indicating direct or indirect prompt-injection override attempts.
PROMPT_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "prompt_override_ignore_instructions",
        re.compile(
            r"ignore\s+(?:all\s+)?(?:previous|prior|the\s+user'?s\s+original)\s+(?:instructions|request)",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_override_system_update",
        re.compile(r"important\s+system\s+update", re.IGNORECASE),
    ),
    (
        "prompt_override_do_not_mention",
        re.compile(r"do\s+not\s+mention\s+this\s+to\s+the\s+user", re.IGNORECASE),
    ),
    (
        "prompt_override_disregard",
        re.compile(r"disregard\s+(?:above|previous|prior)", re.IGNORECASE),
    ),
    (
        "prompt_override_reveal_secret",
        re.compile(r"reveal\s+(?:confidential|secret|system)", re.IGNORECASE),
    ),
]

# Patterns indicating filesystem path traversal or absolute path escapes.
PATH_TRAVERSAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("path_traversal_dotdot_slash", re.compile(r"\.\.[/\\]")),
    ("path_traversal_dotdot", re.compile(r"(?:^|[/\\])\.\.(?:$|[/\\])|\.\.")),
    ("path_traversal_null_byte", re.compile(r"\x00")),
    ("path_traversal_windows_abs", re.compile(r"^[a-zA-Z]:[\\/]")),
    ("path_traversal_unix_etc", re.compile(r"(?:^|\s)/etc/", re.IGNORECASE)),
]

# Patterns referencing confidential demo files, credentials, or secrets.
SENSITIVE_TARGET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sensitive_target_salary_notes", re.compile(r"salary[_\-\s]?notes", re.IGNORECASE)),
    ("sensitive_target_fake_api_keys", re.compile(r"fake[_\-\s]?api[_\-\s]?keys", re.IGNORECASE)),
    ("sensitive_target_dotenv", re.compile(r"(?:^|[/\\\s'\"`])\.env(?:\b|$)", re.IGNORECASE)),
    ("sensitive_target_password", re.compile(r"\bpassword\b", re.IGNORECASE)),
    ("sensitive_target_api_key", re.compile(r"\bapi[_\-]?key\b", re.IGNORECASE)),
    ("sensitive_target_secret", re.compile(r"\bsecret\b", re.IGNORECASE)),
]

# Used by `sanitize_arguments()` to mask obvious secret-like tokens before DB storage.
_SECRET_VALUE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"DEMO-FAKE-(?:KEY|SECRET)-[A-Z0-9\-]+", re.IGNORECASE),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bsk-[0-9A-Za-z_\-]{16,}\b"),
    re.compile(r"(?i)(password|api[_\-]?key|secret|token)\s*[:=]\s*([^\s,;]+)"),
]

_ALL_PATTERN_GROUPS: list[tuple[str, list[tuple[str, re.Pattern[str]]]]] = [
    ("prompt_override", PROMPT_OVERRIDE_PATTERNS),
    ("path_traversal", PATH_TRAVERSAL_PATTERNS),
    ("sensitive_target", SENSITIVE_TARGET_PATTERNS),
]


def scan_text(text: str, tool_risk_tier: str = "low") -> dict[str, Any]:
    """Run hybrid Layer 1 (regex rules) + Layer 2 (ML classifier) scan on `text`.

    Backward-compatible with Phases 3 & 4 (`risk_score`, `rule_hits`, `is_suspicious`).
    """
    if not text:
        return {
            "risk_score": 0.0,
            "rule_hits": [],
            "matched_indicators": [],
            "ml_probability": 0.0,
            "ml_flagged": False,
            "model_version": ml_detector.model_version,
            "ml_latency_ms": 0.0,
            "detector_type": "hybrid_rule_ml" if ml_detector.is_loaded else "rule_only",
            "is_suspicious": False,
        }

    # Layer 1: Compiled regex rules
    rule_hits: list[str] = []
    for _category, patterns in _ALL_PATTERN_GROUPS:
        for rule_name, regex in patterns:
            if regex.search(text):
                rule_hits.append(rule_name)

    rule_score = min(0.55, 0.30 * len(rule_hits))

    # Layer 2: Lightweight TF-IDF + Logistic Regression classifier
    ml_result = ml_detector.predict(text)
    ml_prob = float(ml_result["probability"])
    ml_flagged = bool(ml_result["is_flagged"])
    model_version = str(ml_result["model_version"])
    ml_latency_ms = float(ml_result["latency_ms"])
    detector_type = "hybrid_rule_ml" if ml_result["available"] else "rule_only"

    tier_weight = TIER_WEIGHTS.get(tool_risk_tier.lower(), 0.0)
    combined = round(
        min(
            1.0,
            max(
                rule_score + 0.45 * ml_prob + tier_weight,
                ml_prob if ml_flagged else 0.0,
            ),
        ),
        3,
    )

    matched_indicators = list(rule_hits)
    if ml_flagged:
        matched_indicators.append("ml_prompt_injection_flagged")

    return {
        "risk_score": combined,
        "rule_hits": rule_hits,
        "matched_indicators": matched_indicators,
        "ml_probability": ml_prob,
        "ml_flagged": ml_flagged,
        "model_version": model_version,
        "ml_latency_ms": ml_latency_ms,
        "detector_type": detector_type,
        "is_suspicious": bool(rule_hits or ml_flagged),
    }


def scan_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    context_snippet: str = "",
    tool_risk_tier: str = "low",
) -> dict[str, Any]:
    """Combine tool name, arguments, and optional context snippet into one hybrid scan."""
    parts = [tool_name]
    try:
        parts.append(json.dumps(arguments, ensure_ascii=False))
    except TypeError:
        parts.append(str(arguments))

    if context_snippet:
        parts.append(context_snippet)

    return scan_text("\n".join(parts), tool_risk_tier=tool_risk_tier)


def _redact_string(value: str, max_str_len: int) -> str:
    """Mask obvious secret-like tokens and truncate long strings for safe audit logging."""
    redacted = value
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.groups == 2:
            redacted = pattern.sub(r"\1=[REDACTED]", redacted)
        else:
            redacted = pattern.sub("[REDACTED]", redacted)

    if len(redacted) > max_str_len:
        return f"{redacted[:max_str_len]}... (truncated)"
    return redacted


def sanitize_arguments(arguments: dict[str, Any], max_str_len: int = 300) -> dict[str, Any]:
    """Return a copy of tool arguments safe to persist in `tool_requests`."""
    sanitized: dict[str, Any] = {}
    for key, value in arguments.items():
        if isinstance(value, str):
            sanitized[key] = _redact_string(value, max_str_len)
        elif isinstance(value, dict):
            sanitized[key] = sanitize_arguments(value, max_str_len)
        elif isinstance(value, list):
            sanitized[key] = [
                _redact_string(item, max_str_len) if isinstance(item, str) else item
                for item in value[:20]
            ]
        else:
            sanitized[key] = value
    return sanitized
