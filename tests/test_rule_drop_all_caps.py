"""Integration tests for Rule 3: DROP-ALL-CAPS.

Runs real conftest v0.68.2 against rule3 fixtures using the drop_all_caps.rego +
helpers.rego policy.  Each FAIL fixture asserts:
  - conftest exits non-zero
  - at least one deny message contains the "DROP-ALL-CAPS" prefix

Each PASS fixture asserts:
  - conftest exits 0 with no DROP-ALL-CAPS deny messages

Note: Dockerfiles are NOT checked by this rule — capabilities are a runtime concern
that cannot be expressed in a Dockerfile.

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_drop_all_caps.py -m integration -v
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
    str(_POLICIES_DIR / "drop_all_caps.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path], *, parser: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run conftest against files using the drop_all_caps policy."""
    conftest = shutil.which("conftest") or "conftest"
    cmd: list[str] = [conftest, "test", "--all-namespaces", "--output", "json"]
    for p in _RULE_POLICIES:
        cmd.extend(["--policy", p])
    if parser:
        cmd.extend(["--parser", parser])
    cmd.extend(str(f) for f in files)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)  # noqa: S603


def _failure_messages(result: subprocess.CompletedProcess[str]) -> list[str]:
    """Extract deny messages from conftest JSON output."""
    if not result.stdout:
        return []
    data: list[Any] = json.loads(result.stdout)
    return [str(entry["msg"]) for ns in data for entry in ns.get("failures", [])]


@pytest.mark.skipif(not _conftest_available(), reason="conftest binary not on PATH")
class TestDropAllCapsIntegration:
    """Integration tests — real conftest against rule3 DROP-ALL-CAPS fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_k8s(self) -> None:
        """K8s manifest with capabilities.drop: [ALL] should pass."""
        result = _run([FIXTURES_DIR / "rule3_drop_all_caps" / "pass_k8s.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("DROP-ALL-CAPS" in m for m in msgs), (
            f"Unexpected DROP-ALL-CAPS failures: {msgs}"
        )

    def test_pass_compose(self) -> None:
        """Compose with cap_drop: [ALL] should pass."""
        result = _run([FIXTURES_DIR / "rule3_drop_all_caps" / "pass_compose.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("DROP-ALL-CAPS" in m for m in msgs), (
            f"Unexpected DROP-ALL-CAPS failures: {msgs}"
        )

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_k8s_partial_drop(self) -> None:
        """K8s with partial cap drop (e.g. NET_RAW only, not ALL) should be denied."""
        result = _run([FIXTURES_DIR / "rule3_drop_all_caps" / "fail_k8s_partial_drop.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DROP-ALL-CAPS" in m for m in msgs), (
            f"Expected DROP-ALL-CAPS deny message, got: {msgs}"
        )

    def test_fail_k8s_no_drop(self) -> None:
        """K8s container with no capabilities.drop field should be denied."""
        result = _run([FIXTURES_DIR / "rule3_drop_all_caps" / "fail_k8s_no_drop.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DROP-ALL-CAPS" in m for m in msgs), (
            f"Expected DROP-ALL-CAPS deny message, got: {msgs}"
        )

    def test_fail_compose_no_cap_drop(self) -> None:
        """Compose service without cap_drop field should be denied."""
        result = _run([FIXTURES_DIR / "rule3_drop_all_caps" / "fail_compose_no_cap_drop.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DROP-ALL-CAPS" in m for m in msgs), (
            f"Expected DROP-ALL-CAPS deny message, got: {msgs}"
        )
