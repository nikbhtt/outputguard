"""Content rules: personal data, leaked secrets and banned terms inside string values."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Iterator

PII_PATTERNS = {
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "card": re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),  # checked before phone so overlaps resolve to card
    "phone": re.compile(r"(?<!\d)(?:\+?\d{1,3}[\s-]?)?(?:\d[\s-]?){9}\d(?!\d)"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
}
SECRET_PATTERNS = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "api_key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


def luhn_ok(digits: str) -> bool:
    nums = [int(d) for d in digits][::-1]
    total = sum(nums[0::2]) + sum(sum(divmod(2 * d, 10)) for d in nums[1::2])
    return total % 10 == 0


@dataclass(frozen=True)
class Finding:
    path: str
    category: str  # pii | secret | banned_term
    kind: str
    start: int
    end: int

    def describe(self) -> str:
        # Never include the matched value: this text may be sent back to the model.
        return f"{self.path}: contains {self.category.replace('_', ' ')} ({self.kind})"


def walk_strings(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from walk_strings(v, f"{path}.{k}")
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from walk_strings(v, f"{path}[{i}]")


def scan_text(text: str, path: str, banned: list[str]) -> list[Finding]:
    found: list[Finding] = []
    for kind, rx in SECRET_PATTERNS.items():
        found += [Finding(path, "secret", kind, m.start(), m.end()) for m in rx.finditer(text)]
    for kind, rx in PII_PATTERNS.items():
        for m in rx.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if kind == "card" and not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                continue
            if kind == "phone" and any(f.kind == "card" and f.start < m.end() and m.start() < f.end for f in found):
                continue
            found.append(Finding(path, "pii", kind, m.start(), m.end()))
    for term in banned:
        for m in re.finditer(rf"\b{re.escape(term)}\b", text, re.IGNORECASE):
            found.append(Finding(path, "banned_term", term.lower(), m.start(), m.end()))
    return found


def scan(value: Any, banned: list[str] | None = None) -> list[Finding]:
    banned = banned or []
    out: list[Finding] = []
    for path, text in walk_strings(value):
        out.extend(scan_text(text, path, banned))
    return out


def redact(value: Any, should_mask: Callable[[Finding], bool], banned: list[str] | None = None, path: str = "$") -> Any:
    """Return a copy of ``value`` with matching spans replaced by [REDACTED:kind]."""
    if isinstance(value, str):
        spans = sorted((f for f in scan_text(value, path, banned or []) if should_mask(f)), key=lambda f: f.start)
        out, pos = [], 0
        for f in spans:
            if f.start < pos:
                continue
            out.append(value[pos : f.start])
            out.append(f"[REDACTED:{f.kind}]")
            pos = f.end
        out.append(value[pos:])
        return "".join(out)
    if isinstance(value, dict):
        return {k: redact(v, should_mask, banned, f"{path}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, should_mask, banned, f"{path}[{i}]") for i, v in enumerate(value)]
    return value
