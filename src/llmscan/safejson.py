"""JSON parsing for untrusted input.

Plain ``json.loads`` can end a run with RecursionError on deep nesting, and it accepts half
characters (lone surrogates) that later fail when a report is written.
"""

from __future__ import annotations

import json
from typing import Any

MAX_DEPTH = 50


def clean(value: Any, depth: int = 0) -> Any:
    """Replace half characters and refuse deep nesting with ValueError."""
    if depth > MAX_DEPTH:
        raise ValueError("nested too deeply")
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict):
        return {clean(k): clean(v, depth + 1) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, depth + 1) for v in value]
    return value


def loads(text: str | bytes) -> Any:
    """Parse JSON. Every kind of bad input raises ValueError."""
    try:
        return clean(json.loads(text))
    except RecursionError as exc:
        raise ValueError("nested too deeply") from exc
