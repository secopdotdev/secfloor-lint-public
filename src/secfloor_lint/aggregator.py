"""SARIF aggregation for secfloor-lint.

Merges per-invocation SARIF documents into a single SARIF 2.1.0 document,
stamps UTC ISO-8601 invocation time, and optionally writes atomically to disk.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from secfloor_lint import __version__
from secfloor_lint.models import (
    ConftestResult,
    SARIFDocument,
    SARIFDriver,
    SARIFInvocation,
    SARIFResult,
    SARIFRun,
    SARIFTool,
)

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)


def _parse_sarif(text: str) -> list[SARIFRun]:
    """Parse SARIF JSON text and return the runs list.

    Returns an empty list if text is empty or unparseable.
    """
    if not text.strip():
        return []
    try:
        doc: dict[str, Any] = json.loads(text)
        raw_runs: list[Any] = doc.get("runs", [])
        # Return as SARIFRun — we only use the results field downstream
        return raw_runs  # type: ignore[return-value]
    except (json.JSONDecodeError, KeyError):
        return []


def collect_findings(results: list[ConftestResult]) -> list[SARIFResult]:
    """Return the findings from all conftest runs.

    conftest also reports passed and skipped policies (level "none"); those are
    dropped. ruleIndex is removed because it points into the per-run rule table,
    which the merged run does not carry.
    """
    findings: list[SARIFResult] = []
    for cr in results:
        for run in _parse_sarif(cr.stdout):
            run_results: list[Any] = run.get("results", [])  # type: ignore[attr-defined]
            for item in run_results:
                if item.get("level") != "none":
                    findings.append({k: v for k, v in item.items() if k != "ruleIndex"})  # type: ignore[misc]
    return findings


def aggregate(
    results: list[ConftestResult],
    out_path: Path | None = None,
    emit_stdout: bool = True,
) -> SARIFDocument:
    """Merge conftest results into a single SARIF 2.1.0 document.

    Args:
        results: ConftestResult objects from each conftest invocation.
        out_path: Optional file path; if set, write SARIF atomically.
        emit_stdout: Also write the document to stdout.

    Returns:
        The merged SARIFDocument.
    """
    invocation: SARIFInvocation = {
        "executionSuccessful": True,
        "startTimeUtc": datetime.now(tz=UTC).isoformat(),
    }
    driver_info: SARIFDriver = {
        "name": "secfloor-lint",
        "version": __version__,
    }
    tool: SARIFTool = {"driver": driver_info}
    merged_run: SARIFRun = {
        "tool": tool,
        "invocations": [invocation],
        "results": collect_findings(results),
    }
    doc: SARIFDocument = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [merged_run],
    }

    sarif_text = json.dumps(doc, indent=2)
    if emit_stdout:
        sys.stdout.write(sarif_text + "\n")

    if out_path is not None:
        # A new name each time, so no existing file is overwritten on the way.
        tmp_path = out_path.with_name(f".{out_path.name}.{uuid4().hex}.tmp")
        try:
            with tmp_path.open("x", encoding="utf-8") as handle:
                handle.write(sarif_text)
            os.replace(tmp_path, out_path)
        finally:
            tmp_path.unlink(missing_ok=True)

    return doc
