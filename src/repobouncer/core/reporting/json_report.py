"""JSON report serialization."""
from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from repobouncer.core.models import SecurityReport


class ReportFormatError(ValueError):
    """A report file could not be read or is not a valid RepoBouncer report."""


def report_to_json(report: SecurityReport) -> str:
    return json.dumps(report.to_dict(), indent=2, sort_keys=False)


def write_json_report(report: SecurityReport, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report_to_json(report) + "\n", encoding="utf-8")
    return path


def read_json_report(path: Path) -> SecurityReport:
    try:
        return SecurityReport.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValidationError) as err:
        raise ReportFormatError(f"Cannot read report '{path}': {err}") from err
