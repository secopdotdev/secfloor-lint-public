"""Integration tests for secfloor-lint — require conftest binary on PATH.

These tests are marked @pytest.mark.integration and are skipped when conftest
is not found on PATH. Run them with:
    uv run pytest tests/ -m integration -v
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import FIXTURES_DIR

pytestmark = pytest.mark.integration


def _conftest_available() -> bool:
    return shutil.which("conftest") is not None


@pytest.mark.skipif(not _conftest_available(), reason="conftest binary not on PATH")
class TestIntegration:
    """End-to-end integration tests invoking the real CLI."""

    def _run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        """Run secfloor-lint as a subprocess."""
        cmd = [sys.executable, "-m", "secfloor_lint.cli"] + args
        # Alternative: use the installed entry point if available
        entry = shutil.which("secfloor-lint")
        if entry:
            cmd = [entry] + args
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120)  # noqa: S603

    def test_clean_fixtures_exit_0(self) -> None:
        """Clean fixture tree should exit 0."""
        result = self._run_cli([str(FIXTURES_DIR / "clean")])
        assert result.returncode == 0, f"stderr: {result.stderr}"

    def test_bad_fixtures_exit_2(self) -> None:
        """Violation fixture tree should exit 2."""
        # Run against rule1 fail fixtures — should produce violations
        result = self._run_cli([str(FIXTURES_DIR / "rule1_non_root")])
        assert result.returncode == 2, (
            f"Expected exit 2 but got {result.returncode}"
            f"\nstdout: {result.stdout}\nstderr: {result.stderr}"
        )

    def test_sarif_output_valid(self) -> None:
        """--output sarif should produce parseable SARIF JSON."""
        result = self._run_cli([
            "--output", "sarif",
            str(FIXTURES_DIR / "rule1_non_root"),
        ])
        # May be exit 2 with violations — check stdout is valid SARIF
        try:
            doc = json.loads(result.stdout)
            assert doc["version"] == "2.1.0"
            assert "runs" in doc
        except json.JSONDecodeError as exc:
            pytest.fail(f"stdout is not valid JSON: {exc}\nstdout: {result.stdout[:500]}")

    def test_sarif_out_file_written(self, tmp_path: Path) -> None:
        """--sarif-out should write SARIF to a file."""
        out_file = tmp_path / "results.sarif"
        self._run_cli([
            "--output", "sarif",
            "--sarif-out", str(out_file),
            str(FIXTURES_DIR / "clean"),
        ])
        assert out_file.exists(), "SARIF output file was not created"
        content = json.loads(out_file.read_text(encoding="utf-8"))
        assert content["version"] == "2.1.0"

    def test_multiple_file_args(self) -> None:
        """CLI should accept multiple individual file arguments (pre-commit mode).

        Simulates exactly what pre-commit does with pass_filenames=true.
        Include all clean files so Rule 6 (default-deny-netpol) also passes.
        """
        dockerfile = str(FIXTURES_DIR / "clean" / "Dockerfile")
        deployment = str(FIXTURES_DIR / "clean" / "deployment.yaml")
        netpol = str(FIXTURES_DIR / "clean" / "default-deny-netpol.yaml")
        compose = str(FIXTURES_DIR / "clean" / "docker-compose.yaml")
        result = self._run_cli([dockerfile, deployment, netpol, compose])
        assert result.returncode == 0, (
            f"Expected exit 0\nstdout: {result.stdout}\nstderr: {result.stderr}"
        )
