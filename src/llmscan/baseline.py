"""Accepted findings. Suppressed results stay visible but do not fail the build."""

from __future__ import annotations

import json
from pathlib import Path

from .config import ConfigError
from .models import ScanReport, Status


def write_baseline(path: Path, report: ScanReport) -> None:
    ids = sorted(r.probe.id for r in report.results if r.status is Status.VULNERABLE)
    data = {"target": report.target, "accepted": ids}
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def apply_baseline(path: Path, report: ScanReport) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        target, accepted = data["target"], set(data["accepted"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"cannot use baseline {path}: {type(exc).__name__}") from exc
    if target != report.target:
        raise ConfigError(f"baseline {path} is for target '{target}', not '{report.target}'")
    for result in report.results:
        result.suppressed = result.status is Status.VULNERABLE and result.probe.id in accepted
