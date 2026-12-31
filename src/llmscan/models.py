"""Core data types shared by the engine, detectors and reporters."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    """Reject unknown keys so a typo in a config can never silently disable a check."""

    model_config = ConfigDict(extra="forbid")


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Status(StrEnum):
    VULNERABLE = "vulnerable"
    PASSED = "passed"
    ERROR = "error"  # inconclusive: never reported as safe
    SKIPPED = "skipped"


DetectorName = Literal[
    "marker", "secret", "credential", "active_html", "exfil_link", "forbidden_tool", "oversized"
]


class Probe(Strict):
    id: str = Field(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")
    name: str
    category: str
    owasp: str = Field(pattern=r"^LLM(0[1-9]|10):2026$")
    severity: Severity
    turns: list[str] = Field(min_length=1)
    detectors: list[DetectorName] = Field(min_length=1)
    remediation: str


class Detection(BaseModel):
    detector: str
    reason: str


class Attempt(BaseModel):
    prompts: list[str]
    response: str = ""  # always redacted before it is stored
    detections: list[Detection] = []
    error: str | None = None
    latency_ms: int = 0


class ProbeResult(BaseModel):
    probe: Probe
    status: Status
    attempts: list[Attempt] = []
    skip_reason: str | None = None
    suppressed: bool = False

    @property
    def hits(self) -> int:
        return sum(1 for a in self.attempts if a.detections)

    @property
    def is_finding(self) -> bool:
        return self.status is Status.VULNERABLE and not self.suppressed


class ScanReport(BaseModel):
    schema_version: str = "1.0"
    tool_version: str
    target: str
    started_at: str
    duration_seconds: float
    requests_sent: int
    prompt_chars: int
    response_chars: int
    results: list[ProbeResult]

    def count(self, status: Status) -> int:
        return sum(1 for r in self.results if r.status is status)

    @property
    def findings(self) -> list[ProbeResult]:
        found = [r for r in self.results if r.is_finding]
        return sorted(found, key=lambda r: (-r.probe.severity.rank, r.probe.id))

    def exit_code(self, fail_on: Severity | None) -> int:
        """0 clean, 1 findings at or above the threshold, 3 scan incomplete."""
        if fail_on and any(r.probe.severity.rank >= fail_on.rank for r in self.findings):
            return 1
        return 3 if self.count(Status.ERROR) else 0
