"""Report writers."""

from __future__ import annotations

from collections.abc import Callable

from ..models import ScanReport
from .html import to_html
from .sarif import to_sarif


def to_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


FORMATS: dict[str, Callable[[ScanReport], str]] = {
    "json": to_json,
    "sarif": to_sarif,
    "html": to_html,
}
