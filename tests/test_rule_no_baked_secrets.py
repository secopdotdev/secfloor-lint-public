"""Integration tests for Rule 7: NO-BAKED-SECRETS.

Runs real conftest v0.68.2 against rule7 fixtures using the no_baked_secrets.rego +
helpers.rego policy.  Each FAIL fixture asserts:
  - conftest exits non-zero
  - at least one deny message contains the "NO-BAKED-SECRETS" prefix

Each PASS fixture asserts:
  - conftest exits 0 with no NO-BAKED-SECRETS deny messages

Security note: deny messages must include the KEY NAME but NOT the secret value.
This is enforced in the Rego rule and confirmed by not asserting on value text here.

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_no_baked_secrets.py -m integration -v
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
    str(_POLICIES_DIR / "no_baked_secrets.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path], *, parser: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run conftest against files using the no_baked_secrets policy."""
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
class TestNoBakedSecretsIntegration:
    """Integration tests — real conftest against rule7 NO-BAKED-SECRETS fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_dockerfile(self) -> None:
        """Dockerfile with no secret-like ENV/ARG values should pass."""
        result = _run(
            [FIXTURES_DIR / "rule7_no_baked_secrets" / "pass_dockerfile"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Unexpected NO-BAKED-SECRETS failures: {msgs}"
        )

    def test_pass_k8s(self) -> None:
        """K8s manifest with no literal secret env vars should pass."""
        result = _run([FIXTURES_DIR / "rule7_no_baked_secrets" / "pass_k8s.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Unexpected NO-BAKED-SECRETS failures: {msgs}"
        )

    def test_pass_compose(self) -> None:
        """Compose with no literal secret values should pass."""
        result = _run([FIXTURES_DIR / "rule7_no_baked_secrets" / "pass_compose.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Unexpected NO-BAKED-SECRETS failures: {msgs}"
        )

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_dockerfile_env_secret(self) -> None:
        """Dockerfile with ENV secret key = literal value should be denied."""
        result = _run(
            [FIXTURES_DIR / "rule7_no_baked_secrets" / "fail_dockerfile_env_secret"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Expected NO-BAKED-SECRETS deny message, got: {msgs}"
        )

    def test_fail_dockerfile_arg_secret(self) -> None:
        """Dockerfile with ARG secret key = literal value should be denied."""
        result = _run(
            [FIXTURES_DIR / "rule7_no_baked_secrets" / "fail_dockerfile_arg_secret"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Expected NO-BAKED-SECRETS deny message, got: {msgs}"
        )

    def test_fail_k8s_literal_secret(self) -> None:
        """K8s container env var with literal secret value should be denied."""
        result = _run([FIXTURES_DIR / "rule7_no_baked_secrets" / "fail_k8s_literal_secret.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Expected NO-BAKED-SECRETS deny message, got: {msgs}"
        )

    def test_fail_compose_env_secret(self) -> None:
        """Compose service with literal secret environment value should be denied."""
        result = _run([FIXTURES_DIR / "rule7_no_baked_secrets" / "fail_compose_env_secret.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("NO-BAKED-SECRETS" in m for m in msgs), (
            f"Expected NO-BAKED-SECRETS deny message, got: {msgs}"
        )
