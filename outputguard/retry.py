"""Call a model, validate the reply, and ask again with specific feedback when it fails."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

from .validator import Policy, Result, validate_output

Generate = Callable[[list[dict[str, str]]], str]


@dataclass
class Attempt:
    reply: str
    result: Result


@dataclass
class Outcome:
    ok: bool
    data: Any
    attempts: list[Attempt] = field(default_factory=list)

    @property
    def errors(self) -> list[str]:
        return self.attempts[-1].result.errors if self.attempts else []


def feedback_message(errors: list[str], schema: dict[str, Any] | None) -> str:
    lines = ["Your previous reply was rejected by an automated check:"]
    lines += [f"- {e}" for e in errors[:15]]
    lines.append("Reply again with only a JSON value that fixes every problem above.")
    lines.append("Do not include personal data, credentials or keys.")
    if schema:
        lines.append("The JSON must match this schema: " + json.dumps(schema, separators=(",", ":")))
    return "\n".join(lines)


def run_with_retries(
    generate: Generate,
    messages: list[dict[str, str]],
    schema: dict[str, Any] | None = None,
    policy: Policy | None = None,
    max_attempts: int = 3,
) -> Outcome:
    """``generate`` receives the running chat history and returns the model's text.

    Feedback lists the problem and the JSON path only. Detected personal data or
    secrets are never copied back into the conversation.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be at least 1")
    history = list(messages)
    outcome = Outcome(ok=False, data=None)
    for _ in range(max_attempts):
        reply = generate(history)
        result = validate_output(reply, schema, policy)
        outcome.attempts.append(Attempt(reply, result))
        if result.ok:
            outcome.ok, outcome.data = True, result.data
            return outcome
        history = history + [
            {"role": "assistant", "content": "[reply withheld: failed validation]"},
            {"role": "user", "content": feedback_message(result.errors, schema)},
        ]
    return outcome
