"""Integration tests for Rule 5: RESTRICTED-PSS.

Runs real conftest v0.68.2 against rule5 fixtures using the restricted_pss.rego +
helpers.rego policy.

FAIL fixtures assert:
  - conftest exits non-zero
  - at least one deny message contains the expected violation-specific text

PASS fixtures assert:
  - conftest exits 0 with no RESTRICTED-PSS deny messages

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_restricted_pss.py -m integration -v
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import FIXTURES_DIR

pytestmark = pytest.mark.integration

_POLICIES_DIR = Path(__file__).parent.parent / "src" / "secfloor_lint" / "policies"
_RULE_POLICIES = [
    str(_POLICIES_DIR / "restricted_pss.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path]) -> subprocess.CompletedProcess[str]:
    """Run conftest using the rule-specific policy bundle."""
    conftest = shutil.which("conftest") or "conftest"
    cmd: list[str] = [conftest, "test", "--all-namespaces", "--output", "json"]
    for p in _RULE_POLICIES:
        cmd.extend(["--policy", p])
    cmd.extend(str(f) for f in files)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)  # noqa: S603


def _failure_messages(result: subprocess.CompletedProcess[str]) -> list[str]:
    """Extract deny messages from conftest JSON output."""
    if not result.stdout:
        return []
    data: list[Any] = json.loads(result.stdout)
    return [str(entry["msg"]) for ns in data for entry in ns.get("failures", [])]


@pytest.mark.skipif(not _conftest_available(), reason="conftest binary not on PATH")
class TestRestrictedPSSIntegration:
    """Integration tests — real conftest against rule5 RESTRICTED-PSS fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_k8s_pod(self) -> None:
        """Fully restricted-PSS-compliant Pod should pass."""
        result = _run([FIXTURES_DIR / "rule5_restricted_pss" / "pass_k8s_pod.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("RESTRICTED-PSS" in m for m in msgs), (
            f"Unexpected RESTRICTED-PSS failures: {msgs}"
        )

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_k8s_privileged(self) -> None:
        """Pod with privileged: true should be denied with 'privileged' in the message."""
        result = _run([FIXTURES_DIR / "rule5_restricted_pss" / "fail_k8s_privileged.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("privileged" in m for m in msgs), (
            f"Expected 'privileged' in deny message, got: {msgs}"
        )

    def test_fail_k8s_hostpid(self) -> None:
        """Pod with hostPID: true should be denied with 'hostPID' in the message."""
        result = _run([FIXTURES_DIR / "rule5_restricted_pss" / "fail_k8s_hostpid.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("hostPID" in m for m in msgs), (
            f"Expected 'hostPID' in deny message, got: {msgs}"
        )

    def test_fail_k8s_no_seccomp(self) -> None:
        """Pod missing seccompProfile should be denied with 'seccompProfile' in the message."""
        result = _run([FIXTURES_DIR / "rule5_restricted_pss" / "fail_k8s_no_seccomp.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("RESTRICTED-PSS" in m for m in msgs), (
            f"Expected RESTRICTED-PSS deny message, got: {msgs}"
        )
        assert any("seccompProfile" in m for m in msgs), (
            f"Expected 'seccompProfile' in deny message, got: {msgs}"
        )
