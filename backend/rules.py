"""Deterministic scam checks and privacy-safe message normalization."""

import hashlib
import re
from typing import Any

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")
DIGIT_RUN_RE = re.compile(r"(?<!\d)\d{4,}(?!\d)")
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>]+")

SCAM_TERMS = (
    "otp", "password", "urgent", "blocked", "block your", "suspended",
    "verify your account", "claim prize", "lottery", "winning", "refund",
    "send money", "transfer money", "payment", "gift card", "bank account",
    "kyc", "arrest", "police", "immediately", "click here", "upi",
)
SAFE_TERMS = ("meeting", "hello", "thank you", "reminder", "class", "appointment")


def mask_pii(text: str) -> str:
    """Mask emails, phone-like strings, then remaining digit runs."""
    masked = EMAIL_RE.sub("XXXXXX", text or "")
    masked = PHONE_RE.sub("XXXXXX", masked)
    return DIGIT_RUN_RE.sub("XXXXXX", masked)


def normalize_template(text: str) -> str:
    masked = mask_pii(text).lower()
    masked = URL_RE.sub("<url>", masked)
    masked = re.sub(r"\bxxxxxx\b", "<number>", masked)
    return re.sub(r"\s+", " ", masked).strip()


def template_hash(text: str) -> str:
    return hashlib.sha256(normalize_template(text).encode("utf-8")).hexdigest()


def analyze_rules(text: str, language: str = "en") -> dict[str, Any]:
    lower = (text or "").lower()
    matched_terms = [term for term in SCAM_TERMS if term in lower]
    flags: list[str] = []
    if URL_RE.search(text or ""):
        flags.append("It includes a link. Check the address carefully before opening it.")
    if any(term in lower for term in SCAM_TERMS):
        flags.append("It uses urgent, financial, account or security language.")
    if re.search(r"\b(?:send|share|tell|give)\b.{0,30}\b(?:otp|password|pin|code)\b", lower):
        flags.append("It asks you to share a private security code or password.")
    if not flags:
        verdict = "SAFE" if any(term in lower for term in SAFE_TERMS) else "SKETCHY"
        flags = ["No clear scam sign was detected; the message has not been verified."]
    else:
        high_risk = any(t in lower for t in ("otp", "password", "claim prize", "lottery", "arrest"))
        verdict = "SCAM" if high_risk or len(matched_terms) >= 2 or (URL_RE.search(text or "") and matched_terms) else "SKETCHY"

    summaries = {
        "SCAM": "This message has signs commonly used in scams.",
        "SKETCHY": "This message may be risky; check it carefully.",
        "SAFE": "No clear scam signs were detected, but this is not a guarantee.",
    }
    steps = ["Do not click links or share an OTP, password or payment details.",
             "Verify the request using an official phone number or app you find yourself."]
    return {"verdict": verdict, "summary": summaries[verdict], "red_flags": flags[:4], "next_steps": steps}


def validate_analysis(value: Any) -> dict[str, Any] | None:
    """Return a safe, contract-shaped AI result, or None for invalid data."""
    if not isinstance(value, dict):
        return None
    verdict = value.get("verdict")
    summary = value.get("summary")
    flags = value.get("red_flags")
    steps = value.get("next_steps")
    if verdict not in {"SAFE", "SKETCHY", "SCAM"} or not isinstance(summary, str) or not summary.strip():
        return None
    if not isinstance(flags, list) or not all(isinstance(x, str) for x in flags):
        return None
    if not isinstance(steps, list) or len(steps) != 2 or not all(isinstance(x, str) and x.strip() for x in steps):
        return None
    return {"verdict": verdict, "summary": summary.strip()[:500], "red_flags": [x.strip()[:300] for x in flags[:5]],
            "next_steps": [x.strip()[:300] for x in steps]}
