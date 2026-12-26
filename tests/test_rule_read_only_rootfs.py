"""Integration tests for Rule 4: READ-ONLY-ROOTFS.

Runs real conftest v0.68.2 against rule4 fixtures using the read_only_rootfs.rego +
helpers.rego policy.  Each FAIL fixture asserts:
  - conftest exits non-zero
  - at least one deny message contains the "READ-ONLY-ROOTFS" prefix

Each PASS fixture asserts:
  - conftest exits 0 with no READ-ONLY-ROOTFS deny messages

Note: Dockerfiles are NOT checked by this rule — readOnlyRootFilesystem is a
runtime/orchestration concern that cannot be expressed in a Dockerfile.

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_read_only_rootfs.py -m integration -v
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
    str(_POLICIES_DIR / "read_only_rootfs.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path], *, parser: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run conftest against files using the read_only_rootfs policy."""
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
class TestReadOnlyRootfsIntegration:
    """Integration tests — real conftest against rule4 READ-ONLY-ROOTFS fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_k8s(self) -> None:
        """K8s with readOnlyRootFilesystem: true should pass."""
        result = _run([FIXTURES_DIR / "rule4_read_only_rootfs" / "pass_k8s.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("READ-ONLY-ROOTFS" in m for m in msgs), (
            f"Unexpected READ-ONLY-ROOTFS failures: {msgs}"
        )

    def test_pass_compose(self) -> None:
        """Compose with read_only: true should pass."""
        result = _run([FIXTURES_DIR / "rule4_read_only_rootfs" / "pass_compose.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("READ-ONLY-ROOTFS" in m for m in msgs), (
            f"Unexpected READ-ONLY-ROOTFS failures: {msgs}"
        )

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_k8s_writable(self) -> None:
        """K8s container without readOnlyRootFilesystem: true should be denied."""
        result = _run([FIXTURES_DIR / "rule4_read_only_rootfs" / "fail_k8s_writable.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("READ-ONLY-ROOTFS" in m for m in msgs), (
            f"Expected READ-ONLY-ROOTFS deny message, got: {msgs}"
        )

    def test_fail_compose_writable(self) -> None:
        """Compose service without read_only: true should be denied."""
        result = _run([FIXTURES_DIR / "rule4_read_only_rootfs" / "fail_compose_writable.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("READ-ONLY-ROOTFS" in m for m in msgs), (
            f"Expected READ-ONLY-ROOTFS deny message, got: {msgs}"
        )
