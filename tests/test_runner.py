"""Tests for secfloor_lint.runner module."""

from __future__ import annotations

from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import MagicMock, patch

import pytest

from secfloor_lint.models import FileType
from secfloor_lint.runner import ToolNotFoundError, resolve_conftest, run_conftest

FAKE_SARIF = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"conftest"}},"results":[]}]}'


class TestResolveConftest:
    """Tests for the resolve_conftest() function."""

    def test_flag_path_takes_precedence(self, tmp_path: Path) -> None:
        flag = tmp_path / "conftest"
        flag.write_text("", encoding="utf-8")
        result = resolve_conftest(flag_path=flag)
        assert result == flag

    def test_env_var_used_when_no_flag(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("SECFLOOR_CONFTEST_PATH", "/custom/conftest")
        result = resolve_conftest(flag_path=None)
        assert result == Path("/custom/conftest")

    def test_shutil_which_fallback(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SECFLOOR_CONFTEST_PATH", raising=False)
        with patch("shutil.which", return_value="/usr/local/bin/conftest"):
            result = resolve_conftest(flag_path=None)
        assert result == Path("/usr/local/bin/conftest")

    def test_raises_tool_not_found(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("SECFLOOR_CONFTEST_PATH", raising=False)
        with patch("shutil.which", return_value=None):
            with pytest.raises(ToolNotFoundError):
                resolve_conftest(flag_path=None)

    def test_error_message_contains_version(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("SECFLOOR_CONFTEST_PATH", raising=False)
        with patch("shutil.which", return_value=None):
            with pytest.raises(ToolNotFoundError, match="0.68.2"):
                resolve_conftest(flag_path=None)

    def test_flag_path_takes_precedence_over_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        flag = tmp_path / "custom_conftest"
        flag.write_text("", encoding="utf-8")
        monkeypatch.setenv("SECFLOOR_CONFTEST_PATH", "/env/conftest")
        result = resolve_conftest(flag_path=flag)
        assert result == flag


class TestRunConftest:
    """Tests for run_conftest() function."""

    @pytest.fixture(autouse=True)
    def _inputs(self, tmp_path: Path) -> None:
        """run_conftest reads its inputs, so they have to exist."""
        (tmp_path / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        for name in ("deployment.yaml", "bad.yaml"):
            (tmp_path / name).write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")

    def _make_completed(
        self,
        returncode: int = 0,
        stdout: str = FAKE_SARIF,
        stderr: str = "",
    ) -> CompletedProcess[str]:
        mock: CompletedProcess[str] = MagicMock(spec=CompletedProcess)
        mock.returncode = returncode
        mock.stdout = stdout
        mock.stderr = stderr
        return mock

    def test_empty_files_returns_zero_result(self, tmp_path: Path) -> None:
        result = run_conftest(
            files=[],
            policy_dir=tmp_path,
            file_type=FileType.DOCKERFILE,
            conftest_path=Path("conftest"),
        )
        assert result.exit_code == 0
        assert result.stdout == ""

    def test_successful_run(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0, stdout=FAKE_SARIF)
        with patch("subprocess.run", return_value=completed) as mock_run:
            result = run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
            )
        assert result.exit_code == 0
        assert result.stdout == FAKE_SARIF
        # Verify subprocess was called
        mock_run.assert_called_once()

    def test_violation_exit_code_1(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=1, stdout=FAKE_SARIF)
        with patch("subprocess.run", return_value=completed):
            result = run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
            )
        assert result.exit_code == 1

    def test_dockerfile_parser_flag_added(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
            )
        call_args = mock_run.call_args[0][0]
        assert "--parser" in call_args
        assert "dockerfile" in call_args

    def test_k8s_no_parser_flag(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "deployment.yaml"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.K8S,
                conftest_path=Path("conftest"),
            )
        call_args = mock_run.call_args[0][0]
        assert "--parser" not in call_args

    def test_combine_flag_added_when_true(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "deployment.yaml"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.K8S,
                conftest_path=Path("conftest"),
                combine=True,
            )
        call_args = mock_run.call_args[0][0]
        assert "--combine" in call_args

    def test_combine_flag_absent_when_false(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "deployment.yaml"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.K8S,
                conftest_path=Path("conftest"),
                combine=False,
            )
        call_args = mock_run.call_args[0][0]
        assert "--combine" not in call_args

    def test_fail_on_warn_flag(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
                fail_on_warn=True,
            )
        call_args = mock_run.call_args[0][0]
        assert "--fail-on-warn" in call_args

    def test_stderr_captured(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=1, stderr="parse error: line 42")
        with patch("subprocess.run", return_value=completed):
            result = run_conftest(
                files=[tmp_path / "bad.yaml"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.K8S,
                conftest_path=Path("conftest"),
            )
        assert "parse error" in result.stderr

    def test_all_namespaces_flag_included(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
            )
        call_args = mock_run.call_args[0][0]
        assert "--all-namespaces" in call_args

    def test_sarif_output_format_requested(self, tmp_path: Path) -> None:
        completed = self._make_completed(returncode=0)
        with patch("subprocess.run", return_value=completed) as mock_run:
            run_conftest(
                files=[tmp_path / "Dockerfile"],
                policy_dir=tmp_path / "policies",
                file_type=FileType.DOCKERFILE,
                conftest_path=Path("conftest"),
            )
        call_args = mock_run.call_args[0][0]
        assert "--output" in call_args
        sarif_idx = call_args.index("--output")
        assert call_args[sarif_idx + 1] == "sarif"
