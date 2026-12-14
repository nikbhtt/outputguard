"""Pull a JSON value out of a model reply that may contain prose or code fences."""

from __future__ import annotations

import json
import re
from typing import Any

FENCE = re.compile(r"```(?:json|JSON)?\s*\n(.*?)```", re.DOTALL)


class ExtractError(ValueError):
    pass


def _balanced(text: str, start: int) -> str | None:
    """Return the balanced {...} or [...] starting at text[start], respecting strings."""
    opener = text[start]
    closer = "}" if opener == "{" else "]"
    depth, in_str, escaped = 0, False, False
    for i in range(start, len(text)):
        ch = text[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0:
                return text[start : i + 1] if ch == closer else None
    return None


def extract_json(text: str) -> Any:
    """Return the first JSON object or array in ``text``.

    Order: a fenced ```json block, then the whole reply, then the first balanced
    object/array found in the prose.
    """
    candidates = [m.group(1) for m in FENCE.finditer(text)]
    candidates.append(text.strip())
    for cand in candidates:
        try:
            return json.loads(cand)
        except json.JSONDecodeError:
            pass
    for i, ch in enumerate(text):
        if ch in "{[":
            chunk = _balanced(text, i)
            if chunk:
                try:
                    return json.loads(chunk)
                except json.JSONDecodeError:
                    continue
    raise ExtractError("no valid JSON object or array found in the reply")
