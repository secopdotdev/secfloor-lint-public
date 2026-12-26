"""Regression tests: the real CLI, the bundled policies and a real conftest binary.

Skipped when conftest is not on PATH.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from secfloor_lint.cli import app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("conftest") is None, reason="conftest binary not on PATH"),
]

_PIN = "alpine@sha256:" + "a" * 64

_NETPOL = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""

_DEPLOYMENT = f"""\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: web
          image: {_PIN}
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
"""


def _lint(*args: str | Path) -> Result:
    return CliRunner().invoke(app, [str(a) for a in args])


def _write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _dockerfile(directory: Path, body: str) -> Path:
    return _write(directory, "Dockerfile", body)


def _compose(directory: Path, user: str) -> Path:
    return _write(
        directory,
        "compose.yaml",
        f"services:\n  web:\n    image: {_PIN}\n    user: {user}\n"
        "    read_only: true\n    cap_drop: [ALL]\n",
    )


# ── Dockerfile ──────────────────────────────────────────────────────────────


def test_switching_from_root_to_a_user_passes(tmp_path: Path) -> None:
    result = _lint(_dockerfile(tmp_path, f"FROM {_PIN}\nUSER root\nRUN true\nUSER app\n"))
    assert result.exit_code == 0, result.output


def test_switching_from_a_user_to_root_fails(tmp_path: Path) -> None:
    result = _lint(_dockerfile(tmp_path, f"FROM {_PIN}\nUSER zed\nUSER root\n"))
    assert result.exit_code == 2, result.output
    assert "NON-ROOT" in result.output


def test_user_in_an_unrelated_build_stage_does_not_count(tmp_path: Path) -> None:
    body = f"FROM {_PIN} AS build\nUSER app\nFROM {_PIN}\nRUN true\n"
    result = _lint(_dockerfile(tmp_path, body))
    assert result.exit_code == 2, result.output
    assert "NON-ROOT" in result.output


def test_final_stage_inherits_user_and_stage_name_needs_no_digest(tmp_path: Path) -> None:
    body = f"FROM {_PIN} AS base\nUSER app\nFROM base AS mid\nFROM mid\nRUN true\n"
    result = _lint(_dockerfile(tmp_path, body))
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("user", ["0:0", "root:root", "0:1000"])
def test_root_user_with_group_fails(tmp_path: Path, user: str) -> None:
    result = _lint(_dockerfile(tmp_path, f"FROM {_PIN}\nUSER {user}\n"))
    assert result.exit_code == 2, result.output
    assert "NON-ROOT" in result.output


def test_every_pair_of_a_multi_variable_env_is_checked(tmp_path: Path) -> None:
    body = f"FROM {_PIN}\nENV A=1 DB_PASSWORD=x\nUSER app\n"
    result = _lint(_dockerfile(tmp_path, body))
    assert result.exit_code == 2, result.output
    assert "DB_PASSWORD" in result.output


def test_buildkit_dockerignore_file_is_not_a_dockerfile(tmp_path: Path) -> None:
    _write(tmp_path, "Dockerfile.dockerignore", ".git\nnode_modules\n")
    _dockerfile(tmp_path, f"FROM {_PIN}\nUSER app\n")
    result = _lint(tmp_path)
    assert result.exit_code == 0, result.output


# ── Compose ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("user", ["0", '"0:0"', "root:root"])
def test_compose_root_user_forms_fail(tmp_path: Path, user: str) -> None:
    result = _lint(_compose(tmp_path, user))
    assert result.exit_code == 2, result.output
    assert "NON-ROOT" in result.output


def test_compose_numeric_non_root_user_passes(tmp_path: Path) -> None:
    result = _lint(_compose(tmp_path, "1000"))
    assert result.exit_code == 0, result.output


# ── Kubernetes ──────────────────────────────────────────────────────────────


def test_compliant_multi_document_file_passes(tmp_path: Path) -> None:
    result = _lint(_write(tmp_path, "app.yaml", _DEPLOYMENT + "---\n" + _NETPOL))
    assert result.exit_code == 0, result.output


def test_init_container_is_checked(tmp_path: Path) -> None:
    text = _DEPLOYMENT.replace(
        "      containers:\n",
        "      initContainers:\n"
        "        - name: setup\n"
        "          image: busybox:latest\n"
        "          securityContext:\n"
        "            privileged: true\n"
        "      containers:\n",
    )
    result = _lint(_write(tmp_path, "app.yaml", text + "---\n" + _NETPOL))
    assert result.exit_code == 2, result.output
    assert "setup" in result.output


def test_pod_level_run_as_non_root_is_inherited(tmp_path: Path) -> None:
    text = _DEPLOYMENT.replace("            runAsNonRoot: true\n", "")
    result = _lint(_write(tmp_path, "app.yaml", text + "---\n" + _NETPOL))
    assert result.exit_code == 0, result.output


def test_container_can_override_pod_level_run_as_non_root(tmp_path: Path) -> None:
    text = _DEPLOYMENT.replace(
        "            runAsNonRoot: true\n", "            runAsNonRoot: false\n"
    )
    result = _lint(_write(tmp_path, "app.yaml", text + "---\n" + _NETPOL))
    assert result.exit_code == 2, result.output
    assert "NON-ROOT" in result.output


def test_network_policy_in_another_namespace_does_not_count(tmp_path: Path) -> None:
    workload = _DEPLOYMENT.replace("  name: web\n", "  name: web\n  namespace: a\n")
    policy = _NETPOL.replace("metadata:\n", "metadata:\n  namespace: b\n")
    _write(tmp_path, "a.yaml", workload)
    _write(tmp_path, "np.yaml", policy)
    result = _lint(tmp_path)
    assert result.exit_code == 2, result.output
    assert "DEFAULT-DENY-NETWORKPOLICY" in result.output


@pytest.mark.parametrize("rule", ["ingress", "egress"])
def test_network_policy_that_allows_everything_is_not_default_deny(
    tmp_path: Path, rule: str
) -> None:
    _write(tmp_path, "a.yaml", _DEPLOYMENT)
    _write(tmp_path, "np.yaml", _NETPOL + f"  {rule}:\n    - {{}}\n")
    result = _lint(tmp_path)
    assert result.exit_code == 2, result.output
    assert "DEFAULT-DENY-NETWORKPOLICY" in result.output


# ── Reporting and exit codes ────────────────────────────────────────────────


def test_text_output_lists_each_violation_and_counts_them(tmp_path: Path) -> None:
    result = _lint(_dockerfile(tmp_path, "FROM alpine:3\nUSER root\n"))
    assert result.exit_code == 2, result.output
    assert "DIGEST-PINNED" in result.output
    assert "NON-ROOT" in result.output
    assert "Dockerfile" in result.output
    assert "2 violations found" in result.output


def test_sarif_document_uses_schema_key_and_only_real_findings(tmp_path: Path) -> None:
    out = tmp_path / "out.sarif"
    _lint("--sarif-out", out, _dockerfile(tmp_path, "FROM alpine:3\nUSER app\n"))
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert "sarif-schema" in doc["$schema"]
    results = doc["runs"][0]["results"]
    assert [r["level"] for r in results] == ["error"]
    assert "ruleIndex" not in results[0]


def test_unparseable_manifest_is_a_tool_error_not_a_violation(tmp_path: Path) -> None:
    path = _write(tmp_path, "pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata: [unclosed\n")
    result = _lint(path)
    assert result.exit_code == 1, result.output
    assert "cannot parse YAML" in result.output


def test_missing_path_is_an_error(tmp_path: Path) -> None:
    result = _lint(tmp_path / "does-not-exist")
    assert result.exit_code == 1, result.output
    assert "does-not-exist" in result.output


def test_bad_conftest_path_is_an_error_not_a_traceback(tmp_path: Path) -> None:
    result = _lint(
        "--conftest-path", tmp_path / "nope", _dockerfile(tmp_path, f"FROM {_PIN}\nUSER app\n")
    )
    assert result.exit_code == 1, result.output
    assert "could not run conftest" in result.output


def test_bundled_policies_are_inside_the_installed_package() -> None:
    import secfloor_lint
    from secfloor_lint.cli import BUNDLED_POLICIES

    assert BUNDLED_POLICIES.is_dir()
    assert Path(secfloor_lint.__file__).parent in BUNDLED_POLICIES.parents
