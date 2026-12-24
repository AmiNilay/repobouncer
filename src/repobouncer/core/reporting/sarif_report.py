"""SARIF 2.1.0 report, the format GitHub code scanning reads.

Code excerpts are left out: GitHub shows the code itself, to people who may see it.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from repobouncer.core.models import Finding, SecurityReport, Severity

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_HOME = "https://github.com/AmiNilay/repobouncer"
_LEVELS = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning"}  # others: note
# GitHub turns these numbers into its critical / high / medium / low labels.
_SCORES = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5", Severity.LOW: "2.5"}


def _rule(f: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": f.rule_id,
        "shortDescription": {"text": f.rule_id},
        "help": {"text": f.remediation or "See the finding for details."},
        "properties": {"tags": ["security", f.category.value.lower()]},
    }
    if f.severity in _SCORES:
        rule["properties"]["security-severity"] = _SCORES[f.severity]
    link = next((u for u in f.reference_links if u.startswith("https://")), None)
    if link:
        rule["helpUri"] = link
    return rule


def _result(f: Finding, rule_index: int) -> dict[str, Any]:
    return {
        "ruleId": f.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVELS.get(f.severity, "note"),
        "message": {"text": f.description if f.confirmed else f"Potential problem: {f.description}"},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": quote(f.file_path), "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": f.line_number or 1},
        }}],
        "partialFingerprints": {"repobouncerFindingId/v1": f.finding_id},
    }


def render_sarif(report: SecurityReport) -> str:
    # One rule entry per id, described by its most severe finding.
    worst: dict[str, Finding] = {}
    for f in report.findings:
        if f.rule_id not in worst or f.severity > worst[f.rule_id].severity:
            worst[f.rule_id] = f
    index = {rule_id: i for i, rule_id in enumerate(worst)}
    failed = report.summary.scanners_failed
    run = {
        "tool": {"driver": {
            "name": "RepoBouncer",
            "informationUri": _HOME,
            "version": report.repobouncer_version,
            "rules": [_rule(f) for f in worst.values()],
        }},
        "invocations": [{
            "executionSuccessful": not failed,
            "toolExecutionNotifications": [
                {"level": "error", "message": {"text": f"{name} did not run: {reason}"}} for name, reason in failed.items()
            ],
        }],
        "results": [_result(f, index[f.rule_id]) for f in report.findings],
    }
    return json.dumps({"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}, indent=2)
