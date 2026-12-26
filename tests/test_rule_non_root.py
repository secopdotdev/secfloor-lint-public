"""Integration tests for Rule 1: NON-ROOT.

Runs real conftest v0.68.2 against rule1 fixtures using the non_root.rego +
helpers.rego policy.  Each FAIL fixture asserts:
  - conftest exits non-zero
  - at least one deny message contains the "NON-ROOT" prefix

Each PASS fixture asserts:
  - conftest exits 0 with no deny messages for this rule

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_non_root.py -m integration -v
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
    str(_POLICIES_DIR / "non_root.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path], *, parser: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run conftest against files using the non_root policy."""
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
class TestNonRootIntegration:
    """Integration tests — real conftest against rule1 NON-ROOT fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_dockerfile(self) -> None:
        """Dockerfile with USER instruction should pass the NON-ROOT rule."""
        result = _run([FIXTURES_DIR / "rule1_non_root" / "pass_dockerfile"], parser="dockerfile")
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NON-ROOT" in m for m in msgs), f"Unexpected NON-ROOT failures: {msgs}"

    def test_pass_k8s(self) -> None:
        """K8s manifest with runAsNonRoot: true should pass."""
        result = _run([FIXTURES_DIR / "rule1_non_root" / "pass_k8s.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NON-ROOT" in m for m in msgs), f"Unexpected NON-ROOT failures: {msgs}"

    def test_pass_compose(self) -> None:
        """Compose service with explicit non-root user should pass."""
        result = _run([FIXTURES_DIR / "rule1_non_root" / "pass_compose.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NON-ROOT" in m for m in msgs), f"Unexpected NON-ROOT failures: {msgs}"

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_dockerfile_no_user(self) -> None:
        """Dockerfile with no USER instruction should be denied (implicit root)."""
        result = _run(
            [FIXTURES_DIR / "rule1_non_root" / "fail_dockerfile_no_user"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NON-ROOT" in m for m in msgs), (
            f"Expected NON-ROOT deny message, got: {msgs}"
        )

    def test_fail_dockerfile_root_user(self) -> None:
        """Dockerfile with USER root should be denied."""
        result = _run(
            [FIXTURES_DIR / "rule1_non_root" / "fail_dockerfile_root_user"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NON-ROOT" in m for m in msgs), (
            f"Expected NON-ROOT deny message, got: {msgs}"
        )

    def test_fail_k8s_root(self) -> None:
        """K8s container with runAsUser: 0 should be denied."""
        result = _run([FIXTURES_DIR / "rule1_non_root" / "fail_k8s_root.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NON-ROOT" in m for m in msgs), (
            f"Expected NON-ROOT deny message, got: {msgs}"
        )

    def test_fail_compose_no_user(self) -> None:
        """Compose service without user field should be denied."""
        result = _run([FIXTURES_DIR / "rule1_non_root" / "fail_compose_no_user.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NON-ROOT" in m for m in msgs), (
            f"Expected NON-ROOT deny message, got: {msgs}"
        )
