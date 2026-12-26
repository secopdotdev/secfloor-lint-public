"""Shared pytest fixtures for secfloor-lint tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from secfloor_lint.models import ConftestResult, FileType

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_sarif(violations: list[str]) -> str:
    """Build a minimal SARIF JSON string with the given violation messages."""
    results = [
        {
            "ruleId": "secfloor-deny",
            "message": {"text": msg},
            "level": "error",
        }
        for msg in violations
    ]
    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "conftest", "version": "0.68.2"}},
                "results": results,
            }
        ],
    }
    return json.dumps(doc)


def make_pass_result(file_type: FileType = FileType.DOCKERFILE) -> ConftestResult:
    """Return a ConftestResult representing a clean conftest run."""
    return ConftestResult(
        exit_code=0,
        stdout=_make_sarif([]),
        stderr="",
        files=[],
        file_type=file_type,
    )


def make_fail_result(
    violations: list[str],
    file_type: FileType = FileType.DOCKERFILE,
) -> ConftestResult:
    """Return a ConftestResult representing a failing conftest run."""
    return ConftestResult(
        exit_code=1,
        stdout=_make_sarif(violations),
        stderr="",
        files=[],
        file_type=file_type,
    )


@pytest.fixture()
def fixtures_dir() -> Path:
    """Return the path to the test fixtures directory."""
    return FIXTURES_DIR
