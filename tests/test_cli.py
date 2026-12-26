"""Tests for secfloor_lint.cli module."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from typer.testing import CliRunner, Result

from secfloor_lint.cli import app
from secfloor_lint.models import ConftestResult, FileManifest, FileType
from secfloor_lint.runner import ToolNotFoundError
from tests.conftest import make_fail_result, make_pass_result

runner = CliRunner()


class TestCLIVersion:
    """Tests for --version flag."""

    def test_version_flag_exits_zero(self) -> None:
        result = runner.invoke(app, ["--version"])
        assert result.exit_code == 0

    def test_version_output_contains_version(self) -> None:
        result = runner.invoke(app, ["--version"])
        assert "0.1.0" in result.output


class TestCLIHelp:
    """Tests for --help flag."""

    def test_help_exits_zero(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert result.exit_code == 0

    def test_help_shows_paths_argument(self) -> None:
        result = runner.invoke(app, ["--help"])
        assert "PATHS" in result.output


class TestCLIExitCodes:
    """Tests for CLI exit code logic."""

    def _invoke_with_mocks(
        self,
        args: list[str],
        manifest: FileManifest,
        run_results: list[ConftestResult],
    ) -> Result:
        """Helper: invoke the CLI with mocked discovery and runner."""
        with (
            patch("secfloor_lint.cli.discover", return_value=manifest),
            patch("secfloor_lint.cli.run_conftest", side_effect=run_results),
            patch(
                "secfloor_lint.cli.resolve_conftest",
                return_value=Path("conftest"),
            ),
            patch("secfloor_lint.cli.aggregate"),
        ):
            return runner.invoke(app, args)

    def test_exit_0_when_all_pass(self, tmp_path: Path) -> None:
        manifest = FileManifest(dockerfiles=[str(tmp_path / "Dockerfile")])
        result = self._invoke_with_mocks(
            args=[str(tmp_path)],
            manifest=manifest,
            run_results=[make_pass_result()],
        )
        assert result.exit_code == 0

    def test_exit_2_when_violation(self, tmp_path: Path) -> None:
        manifest = FileManifest(dockerfiles=[str(tmp_path / "Dockerfile")])
        result = self._invoke_with_mocks(
            args=[str(tmp_path)],
            manifest=manifest,
            run_results=[make_fail_result(["NON-ROOT: violation"])],
        )
        assert result.exit_code == 2

    def test_exit_0_when_no_files_found(self, tmp_path: Path) -> None:
        manifest = FileManifest()  # empty
        with (
            patch("secfloor_lint.cli.discover", return_value=manifest),
            patch(
                "secfloor_lint.cli.resolve_conftest",
                return_value=Path("conftest"),
            ),
        ):
            result = runner.invoke(app, [str(tmp_path)])
        assert result.exit_code == 0

    def test_exit_1_when_conftest_not_found(self, tmp_path: Path) -> None:
        with (
            patch(
                "secfloor_lint.cli.resolve_conftest",
                side_effect=ToolNotFoundError("conftest not found"),
            ),
        ):
            result = runner.invoke(app, [str(tmp_path)])
        assert result.exit_code == 1

    def test_k8s_files_invoke_conftest_twice(self, tmp_path: Path) -> None:
        """K8s files should trigger two conftest invocations (per-file + combined)."""
        manifest = FileManifest(k8s=[str(tmp_path / "deployment.yaml")])
        pass_result = make_pass_result(FileType.K8S)
        invoke_count = 0

        def side_effect(*args: Any, **kwargs: Any) -> ConftestResult:
            nonlocal invoke_count
            invoke_count += 1
            return pass_result

        with (
            patch("secfloor_lint.cli.discover", return_value=manifest),
            patch("secfloor_lint.cli.run_conftest", side_effect=side_effect),
            patch(
                "secfloor_lint.cli.resolve_conftest",
                return_value=Path("conftest"),
            ),
            patch("secfloor_lint.cli.aggregate"),
        ):
            runner.invoke(app, [str(tmp_path)])

        assert invoke_count == 2  # per-file + combined

    def test_summary_written_to_output(self, tmp_path: Path) -> None:
        manifest = FileManifest(dockerfiles=[str(tmp_path / "Dockerfile")])
        with (
            patch("secfloor_lint.cli.discover", return_value=manifest),
            patch("secfloor_lint.cli.run_conftest", return_value=make_pass_result()),
            patch(
                "secfloor_lint.cli.resolve_conftest",
                return_value=Path("conftest"),
            ),
            patch("secfloor_lint.cli.aggregate"),
        ):
            result = runner.invoke(app, [str(tmp_path)])
        # Summary line should mention "secfloor-lint" and "files checked"
        assert "secfloor-lint" in result.output or "files checked" in result.output


# Suppress unused import warning — Result is used in type annotation above
_ = pytest
