"""Integration tests for Rule 6: DEFAULT-DENY-NETWORKPOLICY.

Runs real conftest v0.68.2 against rule6 fixtures using the default_deny_netpol.rego
policy with --combine (required for absence-detection across a namespace file set).

PASS fixture asserts:
  - conftest exits 0 when a qualifying default-deny NetworkPolicy is present

FAIL fixture asserts:
  - conftest exits non-zero when no qualifying NetworkPolicy exists
  - deny message contains "DEFAULT-DENY-NETWORKPOLICY"

Note: helpers.rego is NOT imported by default_deny_netpol.rego (rule6 uses array
iteration over the combined input, not the per-manifest helpers.containers helper).

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_default_deny_netpol.py -m integration -v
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
_RULE_POLICY = str(_POLICIES_DIR / "default_deny_netpol.rego")


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path]) -> subprocess.CompletedProcess[str]:
    """Run conftest with --combine against the provided file list."""
    conftest = shutil.which("conftest") or "conftest"
    cmd: list[str] = [
        conftest, "test",
        "--all-namespaces",
        "--output", "json",
        "--combine",
        "--policy", _RULE_POLICY,
    ]
    cmd.extend(str(f) for f in files)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)  # noqa: S603


def _failure_messages(result: subprocess.CompletedProcess[str]) -> list[str]:
    """Extract deny messages from conftest JSON output."""
    if not result.stdout:
        return []
    data: list[Any] = json.loads(result.stdout)
    return [str(entry["msg"]) for ns in data for entry in ns.get("failures", [])]


@pytest.mark.skipif(not _conftest_available(), reason="conftest binary not on PATH")
class TestDefaultDenyNetpolIntegration:
    """Integration tests — real conftest against rule6 DEFAULT-DENY-NETWORKPOLICY fixtures."""

    def test_pass_namespace_with_netpol(self) -> None:
        """Namespace directory with a qualifying default-deny NetworkPolicy should pass."""
        ns_dir = FIXTURES_DIR / "rule6_default_deny_netpol" / "pass_namespace_with_netpol"
        files = [ns_dir / "deployment.yaml", ns_dir / "default-deny-netpol.yaml"]
        result = _run(files)
        msgs = _failure_messages(result)
        assert result.returncode == 0, (
            f"Expected exit 0 (namespace has default-deny netpol), got {result.returncode}. "
            f"Failures: {msgs}"
        )
        assert not any("DEFAULT-DENY-NETWORKPOLICY" in m for m in msgs), (
            f"Unexpected DEFAULT-DENY-NETWORKPOLICY failure: {msgs}"
        )

    def test_fail_namespace_no_netpol(self) -> None:
        """Namespace directory without a NetworkPolicy should be denied."""
        ns_dir = FIXTURES_DIR / "rule6_default_deny_netpol" / "fail_namespace_no_netpol"
        files = [ns_dir / "deployment.yaml"]
        result = _run(files)
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DEFAULT-DENY-NETWORKPOLICY" in m for m in msgs), (
            f"Expected DEFAULT-DENY-NETWORKPOLICY deny message, got: {msgs}"
        )
