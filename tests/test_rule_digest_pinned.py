"""Integration tests for Rule 2: DIGEST-PINNED.

Runs real conftest v0.68.2 against rule2 fixtures using the digest_pinned.rego +
helpers.rego policy.  Each FAIL fixture asserts:
  - conftest exits non-zero
  - at least one deny message contains the "DIGEST-PINNED" prefix

Each PASS fixture asserts:
  - conftest exits 0 with no DIGEST-PINNED deny messages

Requires conftest binary on PATH; skipped automatically when absent.
Run with: uv run pytest tests/test_rule_digest_pinned.py -m integration -v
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
    str(_POLICIES_DIR / "digest_pinned.rego"),
    str(_POLICIES_DIR / "helpers.rego"),
]


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


def _run(files: list[Path], *, parser: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run conftest against files using the digest_pinned policy."""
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
class TestDigestPinnedIntegration:
    """Integration tests — real conftest against rule2 DIGEST-PINNED fixtures."""

    # ── PASS fixtures ──────────────────────────────────────────────────────────

    def test_pass_dockerfile(self) -> None:
        """Dockerfile with @sha256: digest on FROM should pass."""
        result = _run(
            [FIXTURES_DIR / "rule2_digest_pinned" / "pass_dockerfile"], parser="dockerfile"
        )
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("DIGEST-PINNED" in m for m in msgs), (
            f"Unexpected DIGEST-PINNED failures: {msgs}"
        )

    def test_pass_k8s(self) -> None:
        """K8s manifest with @sha256: digest on all images should pass."""
        result = _run([FIXTURES_DIR / "rule2_digest_pinned" / "pass_k8s.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("DIGEST-PINNED" in m for m in msgs), (
            f"Unexpected DIGEST-PINNED failures: {msgs}"
        )

    def test_pass_compose(self) -> None:
        """Compose with @sha256: digests should pass."""
        result = _run([FIXTURES_DIR / "rule2_digest_pinned" / "pass_compose.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode == 0, f"Expected exit 0, got {result.returncode}. Failures: {msgs}"
        assert not any("DIGEST-PINNED" in m for m in msgs), (
            f"Unexpected DIGEST-PINNED failures: {msgs}"
        )

    # ── FAIL fixtures ──────────────────────────────────────────────────────────

    def test_fail_dockerfile_tag_only(self) -> None:
        """Dockerfile FROM with tag but no digest should be denied."""
        result = _run(
            [FIXTURES_DIR / "rule2_digest_pinned" / "fail_dockerfile_tag_only"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DIGEST-PINNED" in m for m in msgs), (
            f"Expected DIGEST-PINNED deny message, got: {msgs}"
        )

    def test_fail_dockerfile_latest(self) -> None:
        """Dockerfile FROM with :latest tag (no digest) should be denied."""
        result = _run(
            [FIXTURES_DIR / "rule2_digest_pinned" / "fail_dockerfile_latest"],
            parser="dockerfile",
        )
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DIGEST-PINNED" in m for m in msgs), (
            f"Expected DIGEST-PINNED deny message, got: {msgs}"
        )

    def test_fail_k8s_no_digest(self) -> None:
        """K8s container image without @sha256: digest should be denied."""
        result = _run([FIXTURES_DIR / "rule2_digest_pinned" / "fail_k8s_no_digest.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DIGEST-PINNED" in m for m in msgs), (
            f"Expected DIGEST-PINNED deny message, got: {msgs}"
        )

    def test_fail_compose_no_digest(self) -> None:
        """Compose image without @sha256: digest should be denied."""
        result = _run([FIXTURES_DIR / "rule2_digest_pinned" / "fail_compose_no_digest.yaml"])
        msgs = _failure_messages(result)
        assert result.returncode != 0, f"Expected non-zero exit. stdout: {result.stdout}"
        assert any("DIGEST-PINNED" in m for m in msgs), (
            f"Expected DIGEST-PINNED deny message, got: {msgs}"
        )
