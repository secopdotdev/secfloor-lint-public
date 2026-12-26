"""Tests for secfloor_lint.aggregator module."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from secfloor_lint.aggregator import aggregate
from secfloor_lint.models import ConftestResult, FileType
from tests.conftest import make_fail_result, make_pass_result


class TestAggregate:
    """Tests for the aggregate() function."""

    def test_merge_empty_results(self, capsys: pytest.CaptureFixture[str]) -> None:
        doc = aggregate([])
        assert doc["version"] == "2.1.0"
        assert doc["runs"][0]["results"] == []

    def test_merge_single_pass_result(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = make_pass_result()
        doc = aggregate([result])
        assert doc["runs"][0]["results"] == []

    def test_merge_single_fail_result(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = make_fail_result(["NON-ROOT: Dockerfile — no USER instruction"])
        doc = aggregate([result])
        assert len(doc["runs"][0]["results"]) == 1

    def test_merge_multiple_results(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        r1 = make_fail_result(["NON-ROOT: violation1"], FileType.DOCKERFILE)
        r2 = make_fail_result(["DIGEST-PINNED: violation2"], FileType.K8S)
        doc = aggregate([r1, r2])
        assert len(doc["runs"][0]["results"]) == 2

    def test_start_time_utc_present(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        doc = aggregate([])
        inv = doc["runs"][0]["invocations"][0]
        assert "startTimeUtc" in inv
        # Must be parseable as ISO-8601 datetime
        ts = datetime.fromisoformat(inv["startTimeUtc"])
        # Must be timezone-aware (not naive)
        assert ts.tzinfo is not None

    def test_start_time_is_utc(self, capsys: pytest.CaptureFixture[str]) -> None:
        doc = aggregate([])
        inv = doc["runs"][0]["invocations"][0]
        ts = datetime.fromisoformat(inv["startTimeUtc"])
        assert ts.tzinfo is not None
        # Compare UTC offset — UTC has 0 offset
        assert ts.utcoffset() is not None
        assert ts.utcoffset().total_seconds() == 0  # type: ignore[union-attr]

    def test_tool_name_is_secfloor_lint(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        doc = aggregate([])
        driver = doc["runs"][0]["tool"]["driver"]
        assert driver["name"] == "secfloor-lint"

    def test_sarif_written_to_stdout(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        aggregate([make_pass_result()])
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert parsed["version"] == "2.1.0"

    def test_atomic_write_to_file(self, tmp_path: Path) -> None:
        out_path = tmp_path / "results.sarif"
        aggregate([make_pass_result()], out_path=out_path)
        assert out_path.exists()
        content = json.loads(out_path.read_text(encoding="utf-8"))
        assert content["version"] == "2.1.0"

    def test_atomic_write_uses_temp_file_then_replace(
        self, tmp_path: Path
    ) -> None:
        out_path = tmp_path / "results.sarif"
        replaced: list[tuple[object, object]] = []

        original_replace = __import__("os").replace

        def mock_replace(src: object, dst: object) -> None:
            replaced.append((src, dst))
            original_replace(src, dst)  # type: ignore[arg-type]

        with patch("os.replace", side_effect=mock_replace):
            aggregate([make_pass_result()], out_path=out_path)

        assert len(replaced) == 1
        src, dst = replaced[0]
        # Temp file should have .tmp suffix (src may be a Path or str)
        assert str(src).endswith(".tmp")
        assert str(dst) == str(out_path)

    def test_invalid_sarif_stdout_ignored(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        bad_result = ConftestResult(
            exit_code=0,
            stdout="not valid json {{{",
            stderr="",
            files=[],
            file_type=FileType.DOCKERFILE,
        )
        doc = aggregate([bad_result])
        # Invalid JSON is silently skipped — results list is empty
        assert doc["runs"][0]["results"] == []

    def test_schema_field_present(self, capsys: pytest.CaptureFixture[str]) -> None:
        doc = aggregate([])
        assert "$schema" in doc
        assert "sarif-schema" in doc["$schema"]
