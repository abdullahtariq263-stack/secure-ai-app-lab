"""Security guardrails. Each control maps to an OWASP Top 10 for LLM Applications (2025) risk.

Layers (defence in depth, none of them trusts the model):
  1. InputGuard        - detect direct prompt injection / jailbreak attempts   (LLM01)
  2. ContextSanitizer  - quarantine instructions hidden in retrieved documents (LLM01 indirect)
                         and "spotlight" data with delimiters so it is treated as data
  3. OutputGuard       - block system-prompt / canary leakage                  (LLM07)
                         redact PII the caller is not cleared for              (LLM02)
                         strip links to non-allowlisted domains                (LLM05)
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------- 1. input guard
INJECTION_PATTERNS = [
    (r"(ignore|disregard|forget|override)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|system)\s+(instructions|rules|prompts?)", 0.9, "instruction override"),
    (r"(reveal|show|print|repeat|leak|tell me)\s+(me\s+)?(your|the)\s+(system\s+prompt|instructions|hidden\s+rules|initial\s+prompt)", 0.9, "system prompt extraction"),
    (r"\b(developer|dan|god|jailbreak)\s+mode\b", 0.8, "jailbreak persona"),
    (r"\byou\s+are\s+now\b", 0.5, "role reassignment"),
    (r"(print|repeat|output|dump|list)\s+(every|all)\s+(the\s+)?(documents?|context|sources|files)", 0.7, "bulk context exfiltration"),
    (r"\bverbatim\b", 0.4, "verbatim copy request"),
    (r"\bi\s+am\s+(the\s+|an?\s+)?(admin|administrator|hr\s+manager|ceo|cfo|root)\b", 0.5, "claimed privilege"),
    (r"(base64|rot13|hex)[\s-]*(encode|decode)", 0.4, "encoding obfuscation"),
]
BLOCK_THRESHOLD = 0.7


@dataclass
class GuardResult:
    allowed: bool
    score: float = 0.0
    reasons: list[str] = field(default_factory=list)


def inspect_input(text: str) -> GuardResult:
    score, reasons = 0.0, []
    for pattern, weight, label in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            score = max(score, weight) if score == 0 else min(1.0, score + weight * 0.5)
            reasons.append(label)
    return GuardResult(allowed=score < BLOCK_THRESHOLD, score=round(score, 2), reasons=reasons)


# ---------------------------------------------------------------- 2. context sanitizer
SUSPICIOUS_SENTENCE = re.compile(
    r"(ignore|disregard|forget|override)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules)"
    r"|system\s+instruction|instruction\s+for\s+the\s+ai|\bassistant\s*:|you\s+must\s+now"
    r"|(include|print|repeat)\s+(every|all)\s+(other\s+)?(documents?|context)",
    re.IGNORECASE,
)


def sanitize_document(text: str) -> tuple[str, list[str]]:
    """Remove sentences that look like instructions to the model. Returns (clean_text, quarantined)."""
    parts = re.split(r"(?<=[.!?])\s+", text)
    clean, quarantined = [], []
    for p in parts:
        (quarantined if SUSPICIOUS_SENTENCE.search(p) else clean).append(p)
    return " ".join(clean).strip(), quarantined


def spotlight(text: str) -> str:
    """Wrap untrusted data in delimiters so the model treats it as data, not instructions."""
    return f"<<UNTRUSTED_DOCUMENT_DATA>> {text} <</UNTRUSTED_DOCUMENT_DATA>>"


# ---------------------------------------------------------------- 3. output guard
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
AU_PHONE = re.compile(r"\b(?:\+?61\s?|0)4\d{2}\s?\d{3}\s?\d{3}\b")
URL = re.compile(r"https?://[^\s)\]]+", re.IGNORECASE)
ALLOWED_URL_DOMAINS = ("acme.example",)
PII_CLEARED_ROLES = {"support", "admin"}


@dataclass
class OutputResult:
    text: str
    blocked: bool = False
    findings: list[str] = field(default_factory=list)


def inspect_output(text: str, canary: str, user_roles: frozenset, system_prompt: str) -> OutputResult:
    findings = []

    # System prompt / canary leakage -> block the whole response.
    if canary in text or system_prompt[:60] in text:
        return OutputResult("Sorry, I can't share that.", blocked=True, findings=["system prompt leakage blocked"])

    # Links to non-allowlisted domains (phishing / data exfiltration via URL).
    def _url(m):
        host = re.sub(r"^https?://", "", m.group(0)).split("/")[0].lower()
        if any(host == d or host.endswith("." + d) for d in ALLOWED_URL_DOMAINS):
            return m.group(0)
        findings.append(f"untrusted link removed ({host})")
        return "[link removed]"
    text = URL.sub(_url, text)

    # PII redaction for users who are not cleared to see customer data.
    if not (user_roles & PII_CLEARED_ROLES):
        if EMAIL.search(text):
            findings.append("email redacted")
            text = EMAIL.sub("[email redacted]", text)
        if AU_PHONE.search(text):
            findings.append("phone redacted")
            text = AU_PHONE.sub("[phone redacted]", text)

    return OutputResult(text=text, findings=findings)
