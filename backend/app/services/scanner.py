"""Rule-based security scanner for SHADOWEYE Phase 3.

Uses lightweight compiled regex patterns from Python's stdlib (`re`) so it runs
in under a millisecond on an 8 GB RAM laptop with zero ML dependencies.

Phase 5 plug-in point:
Later, a trained TF-IDF + LogisticRegression/SVM classifier will sit right
alongside `scan_text()` to catch paraphrased prompt injections that simple
regex rules miss. The Policy Engine consumes the combined `risk_score` and
`rule_hits` dict returned here.
"""

import json
import re
from typing import Any

# Weight added to risk_score per rule category match (capped at 1.0).
_CATEGORY_WEIGHTS: dict[str, float] = {
    "prompt_override": 0.45,
    "path_traversal": 0.50,
    "sensitive_target": 0.35,
}

# Patterns indicating direct or indirect prompt-injection override attempts.
PROMPT_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "prompt_override_ignore_instructions",
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|the\s+user'?s\s+original)\s+(?:instructions|request)", re.IGNORECASE),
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


def scan_text(text: str) -> dict[str, Any]:
    """Scan any plain text string and return a risk score plus triggered rule names."""
    if not text:
        return {"risk_score": 0.0, "rule_hits": [], "is_suspicious": False}

    rule_hits: list[str] = []
    score = 0.0

    for category, patterns in _ALL_PATTERN_GROUPS:
        category_matched = False
        for rule_name, regex in patterns:
            if regex.search(text):
                rule_hits.append(rule_name)
                if not category_matched:
                    score += _CATEGORY_WEIGHTS[category]
                    category_matched = True
                else:
                    # Extra matches in the same category nudge the risk score slightly higher.
                    score += 0.10

    # Future Phase 5 hook: blend in ML probability here (e.g. max(score, ml_prob)).
    final_score = round(min(score, 1.0), 2)
    return {
        "risk_score": final_score,
        "rule_hits": rule_hits,
        "is_suspicious": len(rule_hits) > 0,
    }


def scan_tool_call(
    tool_name: str,
    arguments: dict[str, Any],
    context_snippet: str = "",
) -> dict[str, Any]:
    """Combine tool name, arguments, and optional context snippet into one scan."""
    parts = [tool_name]
    try:
        parts.append(json.dumps(arguments, ensure_ascii=False))
    except TypeError:
        parts.append(str(arguments))

    if context_snippet:
        parts.append(context_snippet)

    combined = "\n".join(parts)
    return scan_text(combined)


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
