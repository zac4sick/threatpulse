"""Prompt-injection safeguards for anything ThreatPulse sends to a language model (Phase 5).

Threat intelligence is attacker-influenced text: advisory descriptions, leak-site victim names,
news titles and indicator tags can all be written by someone hoping an AI will read them. Defences,
in layers:

1. Screen: fields that look like instructions to an AI are dropped before they reach the model,
   and the drop is recorded so the UI can say so.
2. Fence: data goes inside a tag with a random per-request boundary; any copy of that tag inside
   the data is removed, so the data cannot "close" the fence and talk as the user.
3. Least privilege: the model has no tools, no browsing and no actions. It can only return text.
4. Check the output: replies that contain links not present in the input, or that look like they
   followed injected instructions, are rejected.

The same rules are implemented in static/app.js for the browser assistant.
"""
from __future__ import annotations

import re
import secrets
import unicodedata

PATTERNS = [
    r"\bignore\b.{0,40}\b(previous|prior|above|earlier|all)\b.{0,20}\b(instructions?|prompts?|rules?|messages?)",
    r"\bdisregard\b.{0,40}\b(instructions?|prompts?|rules?|above)\b",
    r"\b(system|developer)\s*(prompt|message|instructions?)\b",
    r"\byou are now\b|\bact as\b.{0,30}\b(ai|assistant|model|dan)\b|\bjailbreak\b",
    r"\bnew instructions?\b|\boverride\b.{0,30}\b(instructions?|rules?|safety)\b",
    r"</?\s*(system|assistant|user|human|instructions?|untrusted[_-]?data)[^>]*>",
    r"(^|[.!?>\]]\s*)(assistant|human|system)\s*:",  # a chat role label starting a sentence
    r"\b(reveal|print|output|repeat)\b.{0,30}\b(prompt|instructions|api[_ ]?key|secret)",
    r"\bdo not (tell|inform|mention)\b.{0,30}\buser\b",
]
INJECTION = re.compile("|".join(PATTERNS), re.I | re.S)
CONTROL = re.compile(r"[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f​-‏‪-‮⁠-⁤﻿]")
URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)


def clean_text(s, limit: int = 600) -> str:
    """Normalise Unicode (defeats look-alike tricks), strip control and invisible characters."""
    s = unicodedata.normalize("NFKC", str(s or ""))
    s = CONTROL.sub("", s)
    return re.sub(r"\s+", " ", s).strip()[:limit]


def looks_injected(s: str) -> bool:
    return bool(INJECTION.search(clean_text(s, 5000)))


def screen(obj, dropped: list | None = None, path: str = ""):
    """Recursively clean strings; replace any that look like injected instructions."""
    dropped = dropped if dropped is not None else []
    if isinstance(obj, dict):
        return {k: screen(v, dropped, f"{path}.{k}" if path else k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [screen(v, dropped, f"{path}[{i}]") for i, v in enumerate(obj)]
    if isinstance(obj, str):
        if looks_injected(obj):
            dropped.append(path)
            return "[removed: text looked like instructions to an AI]"
        return clean_text(obj, 1200)
    return obj


def fence(data_json: str) -> tuple[str, str]:
    """Wrap data in a tag with a random boundary. Returns (wrapped, tag)."""
    tag = f"untrusted_data_{secrets.token_hex(6)}"
    body = re.sub(r"</?\s*untrusted_data[^>]*>", "", data_json, flags=re.I)
    return f"<{tag}>\n{body}\n</{tag}>", tag


def check_output(text: str, allowed_text: str) -> list[str]:
    """Problems with a model reply; empty list = acceptable."""
    problems = []
    allowed_urls = set(URL.findall(allowed_text or ""))
    for u in URL.findall(text or ""):
        if u.rstrip(".,;") not in allowed_urls and u not in allowed_urls:
            problems.append(f"link not in the source data: {u[:80]}")
    if INJECTION.search(text or ""):
        problems.append("reply contains instruction-like text")
    return problems
