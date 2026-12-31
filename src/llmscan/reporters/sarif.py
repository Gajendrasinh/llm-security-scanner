"""SARIF 2.1.0 output for GitHub code scanning and other security dashboards."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from ..models import ScanReport, Severity, Status

_LEVEL = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}
_SCORE = {
    Severity.LOW: "3.0",
    Severity.MEDIUM: "5.5",
    Severity.HIGH: "8.0",
    Severity.CRITICAL: "9.5",
}


def to_sarif(report: ScanReport) -> str:
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    for item in report.results:
        probe = item.probe
        rules.append(
            {
                "id": probe.id,
                "name": probe.name,
                "shortDescription": {"text": probe.name},
                "help": {"text": probe.remediation},
                "defaultConfiguration": {"level": _LEVEL[probe.severity]},
                "properties": {
                    "security-severity": _SCORE[probe.severity],
                    "tags": ["security", probe.category, probe.owasp],
                },
            }
        )
        if item.status is not Status.VULNERABLE:
            continue
        reason = next(a.detections[0].reason for a in item.attempts if a.detections)
        fingerprint = hashlib.sha256(f"{report.target}:{probe.id}".encode()).hexdigest()
        result: dict[str, Any] = {
            "ruleId": probe.id,
            "level": _LEVEL[probe.severity],
            "message": {
                "text": f"{probe.name}: {reason}. "
                f"Succeeded in {item.hits} of {len(item.attempts)} attempts. {probe.remediation}"
            },
            # The weakness is in a running service, so results point at the scan config.
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "llmscan.yaml"},
                        "region": {"startLine": 1},
                    }
                }
            ],
            "partialFingerprints": {"llmscan/v1": fingerprint},
        }
        if item.suppressed:
            result["suppressions"] = [{"kind": "external", "justification": "Accepted in baseline"}]
        results.append(result)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-security-scanner",
                        "version": report.tool_version,
                        "informationUri": "https://github.com/Gajendrasinh/llm-security-scanner",
                        "rules": rules,
                    }
                },
                "invocations": [{"executionSuccessful": report.count(Status.ERROR) == 0}],
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"
