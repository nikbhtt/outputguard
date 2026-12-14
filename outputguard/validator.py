"""One call that decides whether a model reply is safe to hand to the rest of your code."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .content import Finding, redact, scan
from .extract import ExtractError, extract_json
from .schema import validate

ACTIONS = {"reject", "redact", "allow"}


@dataclass
class Policy:
    pii: str = "redact"          # reject | redact | allow
    secrets: str = "reject"      # reject | redact | allow
    banned_terms: list[str] = field(default_factory=list)
    banned_action: str = "reject"
    max_chars: int = 20_000

    def __post_init__(self):
        for name in ("pii", "secrets", "banned_action"):
            if getattr(self, name) not in ACTIONS:
                raise ValueError(f"{name} must be one of {sorted(ACTIONS)}")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})

    def action_for(self, finding: Finding) -> str:
        return {"pii": self.pii, "secret": self.secrets, "banned_term": self.banned_action}[finding.category]


@dataclass
class Result:
    ok: bool
    data: Any = None
    errors: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    redacted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "data": self.data,
            "errors": self.errors,
            "findings": [f.describe() for f in self.findings],
            "redacted": self.redacted,
        }


def validate_output(text: str, schema: dict[str, Any] | None = None, policy: Policy | None = None) -> Result:
    policy = policy or Policy()
    if len(text) > policy.max_chars:
        return Result(False, errors=[f"$: reply longer than {policy.max_chars} characters"])
    try:
        data = extract_json(text)
    except ExtractError as exc:
        return Result(False, errors=[f"$: {exc}"])

    errors = validate(data, schema) if schema else []
    findings = scan(data, policy.banned_terms)
    for f in findings:
        if policy.action_for(f) == "reject":
            errors.append(f.describe())
    if errors:
        return Result(False, data=None, errors=errors, findings=findings)

    to_mask = [f for f in findings if policy.action_for(f) == "redact"]
    if to_mask:
        data = redact(data, lambda f: policy.action_for(f) == "redact", policy.banned_terms)
        # Masking can change string lengths, so re-check the schema on what we return.
        recheck = validate(data, schema) if schema else []
        if recheck:
            return Result(False, errors=recheck, findings=findings)
    return Result(True, data=data, findings=findings, redacted=bool(to_mask))


def load_json_file(path: str) -> Any:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
