"""Tests for secfloor_lint.discovery module."""

from __future__ import annotations

from pathlib import Path

import pytest

from secfloor_lint.discovery import discover, is_compose, is_dockerfile, is_k8s
from tests.conftest import FIXTURES_DIR


class TestIsDockerfile:
    """Tests for Dockerfile name detection."""

    def test_dockerfile_no_extension(self) -> None:
        assert is_dockerfile(Path("Dockerfile")) is True

    def test_dockerfile_with_suffix(self) -> None:
        assert is_dockerfile(Path("Dockerfile.prod")) is True

    def test_dockerfile_extension(self) -> None:
        assert is_dockerfile(Path("app.dockerfile")) is True

    def test_dockerfile_case_insensitive_ext(self) -> None:
        assert is_dockerfile(Path("app.Dockerfile")) is True

    def test_not_dockerfile(self) -> None:
        assert is_dockerfile(Path("deployment.yaml")) is False

    def test_any_suffix_after_dockerfile_counts(self) -> None:
        assert is_dockerfile(Path("Dockerfile.py")) is True

    def test_dockerignore_is_not_a_dockerfile(self) -> None:
        assert is_dockerfile(Path("Dockerfile.dockerignore")) is False


class TestIsCompose:
    """Tests for docker-compose name detection."""

    def test_docker_compose_yaml(self) -> None:
        assert is_compose(Path("docker-compose.yaml")) is True

    def test_docker_compose_yml(self) -> None:
        assert is_compose(Path("docker-compose.yml")) is True

    def test_docker_compose_prod(self) -> None:
        assert is_compose(Path("docker-compose.prod.yaml")) is True

    def test_compose_yaml(self) -> None:
        assert is_compose(Path("compose.yaml")) is True

    def test_compose_yml(self) -> None:
        assert is_compose(Path("compose.override.yml")) is True

    def test_not_compose(self) -> None:
        assert is_compose(Path("deployment.yaml")) is False

    def test_not_compose_generic(self) -> None:
        assert is_compose(Path("service.yaml")) is False


class TestIsK8s:
    """Tests for Kubernetes manifest detection."""

    def test_k8s_deployment(self, tmp_path: Path) -> None:
        f = tmp_path / "deployment.yaml"
        f.write_text("apiVersion: apps/v1\nkind: Deployment\n", encoding="utf-8")
        assert is_k8s(f) is True

    def test_k8s_pod(self, tmp_path: Path) -> None:
        f = tmp_path / "pod.yaml"
        f.write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")
        assert is_k8s(f) is True

    def test_generic_yaml_no_kind(self, tmp_path: Path) -> None:
        f = tmp_path / "config.yaml"
        f.write_text("name: myapp\nvalue: 42\n", encoding="utf-8")
        assert is_k8s(f) is False

    def test_generic_yaml_kind_only(self, tmp_path: Path) -> None:
        f = tmp_path / "partial.yaml"
        f.write_text("kind: SomeCustom\n", encoding="utf-8")
        assert is_k8s(f) is False

    def test_compose_yaml_not_k8s(self, tmp_path: Path) -> None:
        f = tmp_path / "docker-compose.yaml"
        f.write_text(
            "version: '3.9'\nservices:\n  app:\n    image: myapp\n",
            encoding="utf-8",
        )
        assert is_k8s(f) is False

    def test_not_yaml_extension(self, tmp_path: Path) -> None:
        f = tmp_path / "config.json"
        f.write_text('{"kind": "Pod"}', encoding="utf-8")
        assert is_k8s(f) is False


class TestDiscover:
    """Tests for the discover() function."""

    def test_discover_single_dockerfile(self, tmp_path: Path) -> None:
        df = tmp_path / "Dockerfile"
        df.write_text("FROM ubuntu:22.04\n", encoding="utf-8")
        manifest = discover([df])
        assert str(df) in manifest.dockerfiles
        assert manifest.k8s == []
        assert manifest.compose == []

    def test_discover_single_k8s_yaml(self, tmp_path: Path) -> None:
        f = tmp_path / "deployment.yaml"
        f.write_text("apiVersion: apps/v1\nkind: Deployment\n", encoding="utf-8")
        manifest = discover([f])
        assert str(f) in manifest.k8s
        assert manifest.dockerfiles == []
        assert manifest.compose == []

    def test_discover_single_compose(self, tmp_path: Path) -> None:
        f = tmp_path / "docker-compose.yaml"
        f.write_text("version: '3.9'\nservices:\n", encoding="utf-8")
        manifest = discover([f])
        assert str(f) in manifest.compose
        assert manifest.dockerfiles == []
        assert manifest.k8s == []

    def test_discover_directory(self, tmp_path: Path) -> None:
        df = tmp_path / "Dockerfile"
        df.write_text("FROM ubuntu:22.04\n", encoding="utf-8")
        ky = tmp_path / "deployment.yaml"
        ky.write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")
        co = tmp_path / "docker-compose.yaml"
        co.write_text("version: '3.9'\nservices:\n", encoding="utf-8")
        manifest = discover([tmp_path])
        assert str(df) in manifest.dockerfiles
        assert str(ky) in manifest.k8s
        assert str(co) in manifest.compose

    def test_discover_empty_directory(self, tmp_path: Path) -> None:
        manifest = discover([tmp_path])
        assert manifest.dockerfiles == []
        assert manifest.k8s == []
        assert manifest.compose == []

    def test_discover_unrecognised_files_skipped(self, tmp_path: Path) -> None:
        txt = tmp_path / "readme.txt"
        txt.write_text("hello\n", encoding="utf-8")
        py = tmp_path / "script.py"
        py.write_text("print('hello')\n", encoding="utf-8")
        manifest = discover([tmp_path])
        assert manifest.dockerfiles == []
        assert manifest.k8s == []
        assert manifest.compose == []

    def test_discover_multiple_paths(self, tmp_path: Path) -> None:
        df = tmp_path / "Dockerfile"
        df.write_text("FROM ubuntu:22.04\n", encoding="utf-8")
        ky = tmp_path / "app.yaml"
        ky.write_text("apiVersion: v1\nkind: Pod\n", encoding="utf-8")
        manifest = discover([df, ky])
        assert str(df) in manifest.dockerfiles
        assert str(ky) in manifest.k8s

    def test_discover_fixtures_clean_dir(self) -> None:
        """Discover should find the clean fixture files correctly."""
        clean_dir = FIXTURES_DIR / "clean"
        if not clean_dir.exists():
            pytest.skip("fixtures/clean directory not found")
        manifest = discover([clean_dir])
        assert len(manifest.dockerfiles) >= 1
        assert len(manifest.k8s) >= 1
        assert len(manifest.compose) >= 1
