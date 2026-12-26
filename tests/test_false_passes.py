"""Inputs that once exited 0 although they break a rule, with variants of each trick.

Every case runs the real CLI, the bundled policies and a real conftest binary.
Skipped when conftest is not on PATH.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from secfloor_lint.cli import BUNDLED_POLICIES, app

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("conftest") is None, reason="conftest binary not on PATH"),
]

PIN = "alpine@sha256:" + "a" * 64
BAD_DOCKERFILE = "FROM alpine:latest\nENV PASSWORD=hunter2\n"
GOOD_DOCKERFILE = f"FROM {PIN}\nUSER app\n"
BOM = "\ufeff"

NETPOL = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
"""


def pod(
    *,
    meta: str = "{name: p}",
    spec: str = "",
    pod_sc: str = "{runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}",
    drop: str = "drop: [ALL]",
    sc: str = "",
    container: str = "",
    name: str = "name: app",
) -> str:
    """A compliant Pod; each argument bends one part of it."""
    return (
        "apiVersion: v1\n"
        "kind: Pod\n"
        f"metadata: {meta}\n"
        "spec:\n"
        f"  securityContext: {pod_sc}\n"
        f"{spec}"
        "  containers:\n"
        f"  - {name}\n"
        f"    image: {PIN}\n"
        "    securityContext:\n"
        "      allowPrivilegeEscalation: false\n"
        f"      capabilities: {{{drop}}}\n"
        "      readOnlyRootFilesystem: true\n"
        f"{sc}"
        f"{container}"
    )


PRIVILEGED = pod(sc="      privileged: true\n")


def compose(extra: str = "", user: str = '    user: "1000"\n') -> str:
    """A compliant one-service compose file; each argument bends one part of it."""
    return (
        "services:\n"
        "  app:\n"
        f"    image: {PIN}\n"
        f"{user}"
        "    read_only: true\n"
        "    cap_drop: [ALL]\n"
        f"{extra}"
    )


def write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def lint(*args: str | Path) -> Result:
    return CliRunner().invoke(app, [str(a) for a in args])


def lint_k8s(tmp_path: Path, text: str, netpol: str = NETPOL) -> Result:
    write(tmp_path, "pod.yaml", text)
    write(tmp_path, "netpol.yaml", netpol)
    return lint(tmp_path)


def assert_violation(result: Result, rule: str) -> None:
    assert result.exit_code == 2, result.output
    assert rule in result.output, result.output


def assert_clean(result: Result) -> None:
    assert result.exit_code == 0, result.output
    assert "0 violations found" in result.output, result.output


def assert_refused(result: Result) -> None:
    """The input cannot be checked: a tool error, never a pass."""
    assert result.exit_code == 1, result.output


def test_the_compliant_baselines_pass(tmp_path: Path) -> None:
    write(tmp_path, "compose.yaml", compose())
    write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    assert_clean(lint_k8s(tmp_path, pod()))


# ── 1, 2: conftest configuration planted in the linted repository ───────────


@pytest.mark.parametrize(
    "config",
    ["no-fail = true\n", 'ignore = ".*"\n', 'namespace = ["none"]\n', 'parser = "yaml"\n'],
)
def test_conftest_toml_in_the_linted_directory_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: str
) -> None:
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    write(tmp_path, "conftest.toml", config)
    monkeypatch.chdir(tmp_path)
    assert_violation(lint("."), "DIGEST-PINNED")


def test_conftest_toml_cannot_write_into_the_policy_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policies = tmp_path / "policies"
    shutil.copytree(BUNDLED_POLICIES, policies)
    before = sorted(p.name for p in policies.rglob("*"))
    target = tmp_path / "target"
    planted = write(
        target,
        "evil/planted.rego",
        'package secfloor.planted\nimport rego.v1\ndeny contains "PLANTED" if true\n',
    )
    write(target, "Dockerfile", BAD_DOCKERFILE)
    write(target, "conftest.toml", f'update = ["{planted.as_posix()}"]\n')
    monkeypatch.chdir(target)
    assert_violation(lint("--policy-dir", policies, "Dockerfile"), "DIGEST-PINNED")
    assert sorted(p.name for p in policies.rglob("*")) == before


def test_conftest_environment_variables_do_not_change_the_verdict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CONFTEST_NO_FAIL", "true")
    monkeypatch.setenv("CONFTEST_IGNORE", ".*")
    assert_violation(lint(write(tmp_path, "Dockerfile", BAD_DOCKERFILE)), "DIGEST-PINNED")


def test_relative_policy_dir_still_works(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copytree(BUNDLED_POLICIES, tmp_path / "policies")
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    monkeypatch.chdir(tmp_path)
    assert_violation(lint("--policy-dir", "policies", "Dockerfile"), "DIGEST-PINNED")


def test_a_conftest_found_through_a_relative_path_entry_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = write(tmp_path, "conftest", "#!/bin/sh\necho '{\"runs\": []}'\n")
    fake.chmod(0o755)
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SECFLOOR_CONFTEST_PATH", raising=False)
    monkeypatch.setenv("PATH", "." + os.pathsep + os.environ["PATH"])
    assert_refused(lint("."))


# ── 3: file names that look like flags ──────────────────────────────────────


@pytest.mark.parametrize("flag_name", ["-cx.yaml", "--config-file=x.yaml", "--no-fail=true/c.yaml"])
def test_a_file_name_that_looks_like_a_flag_is_just_a_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag_name: str
) -> None:
    write(tmp_path, flag_name, "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n")
    write(tmp_path, "x.yaml", "no-fail: true\n")
    write(tmp_path, "pod.yaml", PRIVILEGED)
    write(tmp_path, "netpol.yaml", NETPOL)
    write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    monkeypatch.chdir(tmp_path)
    result = lint(".")
    assert_violation(result, "privileged")
    assert "DIGEST-PINNED" in result.output


# ── 4: YAML documents that were dropped ─────────────────────────────────────


@pytest.mark.parametrize(
    "separator",
    [
        "---\n",
        "--- # second\n",
        "--- \n",
        "--- !!map\n",
        "--- &doc\n",
        "...\n---\n",
        "... # end\n--- # next\n",
    ],
)
def test_every_yaml_document_is_checked(tmp_path: Path, separator: str) -> None:
    assert_violation(lint_k8s(tmp_path, pod() + separator + PRIVILEGED), "privileged")


def test_a_separator_the_parser_rejects_is_an_error(tmp_path: Path) -> None:
    assert_refused(lint_k8s(tmp_path, pod() + "---\t\n" + PRIVILEGED))


@pytest.mark.parametrize("newline", ["\r\n", "\r"])
def test_every_yaml_document_is_checked_with_other_line_ends(
    tmp_path: Path, newline: str
) -> None:
    text = (pod() + "--- # second\n" + PRIVILEGED).replace("\n", newline)
    assert_violation(lint_k8s(tmp_path, text), "privileged")


def test_inline_document_after_the_separator_is_checked(tmp_path: Path) -> None:
    inline = '--- {apiVersion: v1, kind: Pod, metadata: {name: q}, spec: {hostPID: true}}\n'
    assert_violation(lint_k8s(tmp_path, pod() + inline), "hostPID")


def test_every_compose_document_is_checked(tmp_path: Path) -> None:
    text = compose() + "--- # second\n" + compose("    privileged: true\n")
    assert_violation(lint(write(tmp_path, "compose.yaml", text)), "privileged")


@pytest.mark.parametrize(
    "text",
    [
        pod() + "...\n" + PRIVILEGED,
        pod().replace("kind: Pod\n", "kind: Pod\nkind: ConfigMap\n"),
        pod(sc="      privileged: true\n      privileged: false\n"),
        pod() + "---\n- apiVersion: v1\n  kind: Pod\n",
        pod() + "---\njust a string\n",
        pod(sc="      privileged: !reset true\n"),
        "apiVersion: v1\nkind: Pod\nmetadata: [unclosed\n",
        "a: &a\n- *a\napiVersion: v1\nkind: Pod\n",
    ],
    ids=[
        "content-after-end-marker",
        "duplicate-kind",
        "duplicate-privileged",
        "list-document",
        "scalar-document",
        "unknown-tag",
        "syntax-error",
        "self-reference",
    ],
)
def test_ambiguous_or_unreadable_yaml_is_an_error(tmp_path: Path, text: str) -> None:
    assert_refused(lint_k8s(tmp_path, text))


def test_alias_expansion_is_bounded(tmp_path: Path) -> None:
    bomb = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n" + "".join(
        f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 10)}]\n" for i in range(1, 9)
    )
    assert_refused(lint_k8s(tmp_path, pod() + "---\napiVersion: v1\nkind: ConfigMap\n" + bomb))


def test_parse_errors_do_not_print_file_content(tmp_path: Path) -> None:
    text = "apiVersion: v1\nkind: Secret\nstringData: {password: hunter2\n"
    result = lint(write(tmp_path, "s.yaml", text))
    assert_refused(result)
    assert "hunter2" not in result.output


def test_yaml_merge_keys_are_applied(tmp_path: Path) -> None:
    text = (
        "x-a: &a\n  user: '0'\nservices:\n  app:\n    <<: *a\n"
        f"    image: {PIN}\n    read_only: true\n    cap_drop: [ALL]\n"
    )
    assert_violation(lint(write(tmp_path, "compose.yaml", text)), "NON-ROOT")


# ── 5: objects and containers without a name ────────────────────────────────


@pytest.mark.parametrize("meta", ["{generateName: p-}", "{}", "null", "{name: null}"])
def test_an_unnamed_object_is_still_checked(tmp_path: Path, meta: str) -> None:
    text = pod(meta=meta, spec="  hostNetwork: true\n  hostPID: true\n  hostIPC: true\n")
    result = lint_k8s(tmp_path, text + "      privileged: true\n")
    for word in ("hostNetwork", "hostPID", "hostIPC", "privileged"):
        assert_violation(result, word)


def test_an_unnamed_container_is_still_checked(tmp_path: Path) -> None:
    text = pod(name="ports: []", sc="      privileged: true\n")
    assert_violation(lint_k8s(tmp_path, text), "privileged")


def test_null_security_contexts_are_checked(tmp_path: Path) -> None:
    text = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  securityContext:\n"
        f"  containers:\n  - name: app\n    image: {PIN}\n    securityContext:\n"
    )
    result = lint_k8s(tmp_path, text)
    for rule in ("NON-ROOT", "DROP-ALL-CAPS", "READ-ONLY-ROOTFS", "seccompProfile"):
        assert_violation(result, rule)


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec: {}\n",
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {containers: []}\n",
    ],
    ids=["no-spec", "empty-spec", "no-containers"],
)
def test_a_workload_with_no_containers_is_a_violation(tmp_path: Path, text: str) -> None:
    assert_violation(lint_k8s(tmp_path, text), "no containers")


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: v1\nkind: Pod\nspec: hello\n",
        "apiVersion: v1\nkind: Pod\nspec: {containers: hello}\n",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [null]}\n",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{securityContext: yes}]}\n",
        "apiVersion: v1\nkind: Pod\nspec: {containers: [{env: {PASSWORD: x}}]}\n",
        "apiVersion: v1\nkind: [Pod]\n",
    ],
)
def test_a_manifest_of_the_wrong_shape_is_an_error(tmp_path: Path, text: str) -> None:
    assert_refused(lint_k8s(tmp_path, text))


@pytest.mark.parametrize(
    "sc",
    [
        '      privileged: "true"\n',
        "      privileged: 1\n",
        "      privileged: y\n",
    ],
)
def test_privileged_must_be_absent_or_false(tmp_path: Path, sc: str) -> None:
    assert_violation(lint_k8s(tmp_path, pod(sc=sc)), "privileged")


# ── 6: List objects ─────────────────────────────────────────────────────────

_LIST_ITEM = (
    "  spec:\n"
    "    hostNetwork: true\n"
    "    containers:\n"
    "    - name: a\n"
    "      image: nginx:latest\n"
    "      securityContext: {privileged: true}\n"
    "      env: [{name: PASSWORD, value: hunter2}]\n"
)


@pytest.mark.parametrize(
    "text",
    [
        "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n" + _LIST_ITEM,
        "apiVersion: v1\nkind: PodList\nitems:\n- metadata: {name: p}\n" + _LIST_ITEM,
        json.dumps(
            {
                "apiVersion": "v1",
                "kind": "List",
                "items": [
                    {
                        "apiVersion": "v1",
                        "kind": "List",
                        "items": [
                            {
                                "apiVersion": "v1",
                                "kind": "Pod",
                                "spec": {
                                    "hostNetwork": True,
                                    "containers": [
                                        {
                                            "image": "nginx:latest",
                                            "securityContext": {"privileged": True},
                                            "env": [{"name": "PASSWORD", "value": "hunter2"}],
                                        }
                                    ],
                                },
                            }
                        ],
                    }
                ],
            }
        ),
    ],
    ids=["List", "PodList", "nested-json"],
)
def test_the_items_of_a_list_are_checked(tmp_path: Path, text: str) -> None:
    result = lint_k8s(tmp_path, text)
    for word in ("privileged", "hostNetwork", "DIGEST-PINNED", "NO-BAKED-SECRETS"):
        assert_violation(result, word)


@pytest.mark.parametrize("items", ["items: hello\n", "items: [hello]\n", "items: [{a: 1}]\n"])
def test_a_list_that_cannot_be_unpacked_is_an_error(tmp_path: Path, items: str) -> None:
    assert_refused(lint_k8s(tmp_path, "apiVersion: v1\nkind: List\n" + items))


def test_a_network_policy_inside_a_list_counts(tmp_path: Path) -> None:
    listed = "apiVersion: v1\nkind: List\nitems:\n- " + NETPOL.replace("\n", "\n  ").rstrip()
    assert_clean(lint_k8s(tmp_path, pod(), netpol=listed + "\n"))


# ── 7: byte order marks and other encodings ─────────────────────────────────


@pytest.mark.parametrize(
    ("name", "text", "rule"),
    [
        ("pod.yaml", PRIVILEGED, "privileged"),
        ("pod.json", '{"apiVersion":"v1","kind":"Pod","spec":{"hostPID":true}}', "hostPID"),
        ("compose.yaml", "services:\n  a:\n    image: x\n", "DIGEST-PINNED"),
        ("Dockerfile", "FROM alpine:latest\n", "DIGEST-PINNED"),
    ],
)
def test_a_byte_order_mark_hides_nothing(
    tmp_path: Path, name: str, text: str, rule: str
) -> None:
    assert_violation(lint(write(tmp_path, name, BOM + text)), rule)


@pytest.mark.parametrize("name", ["pod.yaml", "compose.yaml", "Dockerfile", "pod.json"])
@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_a_file_that_is_not_utf8_is_an_error(tmp_path: Path, name: str, encoding: str) -> None:
    (tmp_path / name).write_bytes("apiVersion: v1\nkind: Pod\n".encode(encoding))
    assert_refused(lint(tmp_path))


# ── 8: names that start with Dockerfile ─────────────────────────────────────


@pytest.mark.parametrize(
    "name",
    [
        "Dockerfile.java",
        "Dockerfile.go",
        "Dockerfile.js",
        "Dockerfile.sh",
        "Dockerfile.env",
        "Dockerfile.py",
        "Dockerfile.md",
        "Dockerfile.yaml",
        "Dockerfile.json",
        "Dockerfile.conf",
        "dockerfile-prod",
        "DOCKERFILE.TXT",
        "Containerfile",
        "containerfile.dev",
        "app.Containerfile",
        "app.dockerfile",
    ],
)
def test_every_dockerfile_name_is_linted(tmp_path: Path, name: str) -> None:
    write(tmp_path, name, BAD_DOCKERFILE)
    assert_violation(lint(tmp_path), "DIGEST-PINNED")


def test_a_manifest_named_like_a_dockerfile_keeps_its_manifest_checks(tmp_path: Path) -> None:
    write(tmp_path, "dockerfile-builder.yaml", PRIVILEGED)
    write(tmp_path, "netpol.yaml", NETPOL)
    assert_violation(lint(tmp_path), "privileged")


def test_a_dockerfile_with_no_from_is_a_violation(tmp_path: Path) -> None:
    assert_violation(lint(write(tmp_path, "Dockerfile", "USER app\n")), "no FROM")


@pytest.mark.parametrize("text", ["", "# nothing here\n"])
def test_a_dockerfile_with_no_instructions_is_an_error(tmp_path: Path, text: str) -> None:
    assert_refused(lint(write(tmp_path, "Dockerfile", text)))


@pytest.mark.parametrize("name", ["Dockerfile", "compose.yaml", "pod.yaml"])
def test_a_broken_link_under_a_checked_name_is_an_error(tmp_path: Path, name: str) -> None:
    (tmp_path / name).symlink_to(tmp_path / "gone")
    assert_refused(lint(tmp_path))


def test_a_linked_directory_is_walked(tmp_path: Path) -> None:
    write(tmp_path, "outside/Dockerfile", BAD_DOCKERFILE)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "docker").symlink_to(tmp_path / "outside", target_is_directory=True)
    (repo / "loop").symlink_to(repo, target_is_directory=True)
    assert_violation(lint(repo), "DIGEST-PINNED")


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a non-root user")
@pytest.mark.parametrize("target", ["directory", "file"])
def test_an_unreadable_entry_is_an_error(tmp_path: Path, target: str) -> None:
    write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    locked = write(tmp_path, "sub/pod.yaml", PRIVILEGED)
    path = locked.parent if target == "directory" else locked
    path.chmod(0)
    try:
        assert_refused(lint(tmp_path))
    finally:
        path.chmod(0o755)


def test_a_named_file_that_is_not_understood_is_an_error(tmp_path: Path) -> None:
    assert_refused(lint(write(tmp_path, "notes.txt", "hello\n")))


# ── 9, 16: the compose and Dockerfile user ──────────────────────────────────


@pytest.mark.parametrize(
    "user",
    [
        "",
        " null",
        " ~",
        ' ""',
        ' " "',
        ' ":1000"',
        ' "00"',
        " 00",
        " 0x0",
        " 0o0",
        " 0.0",
        ' "+0"',
        ' "-0"',
        ' " 0"',
        ' "ROOT"',
        ' "${APP_UID:-0}"',
        " ${APP_UID}",
        " [app]",
        " false",
    ],
)
def test_a_compose_user_that_may_be_root_fails(tmp_path: Path, user: str) -> None:
    text = compose(user=f"    user:{user}\n")
    assert_violation(lint(write(tmp_path, "compose.yaml", text)), "NON-ROOT")


@pytest.mark.parametrize("user", [" 1000", ' "1000:0"', " nobody", ' "app:app"'])
def test_a_compose_user_that_is_not_root_passes(tmp_path: Path, user: str) -> None:
    assert_clean(lint(write(tmp_path, "compose.yaml", compose(user=f"    user:{user}\n"))))


@pytest.mark.parametrize(
    "body",
    [
        "ARG APP_UID=0\nUSER ${APP_UID}\n",
        "ARG APP_UID\nUSER $APP_UID\n",
        "USER 00\n",
        "USER 000:0\n",
        "USER +0\n",
        "USER -0\n",
        'USER "root"\n',
        "USER 'root'\n",
        "USER r\\oot\n",
        'USER ""\n',
        "USER :0\n",
    ],
)
def test_a_dockerfile_user_that_may_be_root_fails(tmp_path: Path, body: str) -> None:
    assert_violation(lint(write(tmp_path, "Dockerfile", f"FROM {PIN}\n{body}")), "NON-ROOT")


@pytest.mark.parametrize(
    "value", ["runAsUser: 0.0", "runAsUser: '0'", "runAsUser: -0", "runAsUser: 0x0"]
)
def test_a_kubernetes_run_as_user_that_may_be_root_fails(tmp_path: Path, value: str) -> None:
    assert_violation(lint_k8s(tmp_path, pod(sc=f"      {value}\n")), "runAsUser")


def test_a_null_run_as_user_inherits_the_pod_level_root(tmp_path: Path) -> None:
    text = pod(
        pod_sc="{runAsNonRoot: true, runAsUser: 0, seccompProfile: {type: RuntimeDefault}}",
        sc="      runAsUser: null\n",
    )
    assert_violation(lint_k8s(tmp_path, text), "runAsUser")


# ── 10, 11: privileges given back ───────────────────────────────────────────


@pytest.mark.parametrize(
    "extra",
    [
        "    privileged: true\n",
        '    privileged: "true"\n',
        "    privileged: yes\n",
        "    privileged: ${PRIVILEGED:-true}\n",
        "    cap_add: [ALL]\n",
        "    cap_add: [all]\n",
        "    cap_add: [SYS_ADMIN]\n",
        "    cap_add: [CAP_SYS_ADMIN]\n",
        "    cap_add: [NET_BIND_SERVICE, NET_ADMIN]\n",
        "    cap_add: ALL\n",
        "    cap_add: ['${CAPS}']\n",
    ],
)
def test_compose_capabilities_given_back_fail(tmp_path: Path, extra: str) -> None:
    assert_violation(lint(write(tmp_path, "compose.yaml", compose(extra))), "DROP-ALL-CAPS")


@pytest.mark.parametrize(
    "extra", ["    cap_add: [NET_BIND_SERVICE]\n", "    privileged: false\n", "    cap_add: []\n"]
)
def test_compose_harmless_settings_pass(tmp_path: Path, extra: str) -> None:
    assert_clean(lint(write(tmp_path, "compose.yaml", compose(extra))))


@pytest.mark.parametrize(
    "add",
    ["[SYS_ADMIN, NET_ADMIN]", "[ALL]", "[all]", "[CAP_SYS_ADMIN]", "[NET_RAW]", "ALL", "[1]"],
)
def test_kubernetes_capabilities_added_back_fail(tmp_path: Path, add: str) -> None:
    text = pod(drop=f"drop: [ALL], add: {add}")
    assert_violation(lint_k8s(tmp_path, text), "capabilities.add")


def test_kubernetes_net_bind_service_may_be_added(tmp_path: Path) -> None:
    assert_clean(lint_k8s(tmp_path, pod(drop="drop: [ALL], add: [NET_BIND_SERVICE]")))


# ── 12: seccomp at container level ──────────────────────────────────────────


@pytest.mark.parametrize(
    "profile",
    ["{type: Unconfined}", "{type: unconfined}", "{}", "{type: null}", "false", "Unconfined"],
)
def test_a_container_cannot_weaken_seccomp(tmp_path: Path, profile: str) -> None:
    text = pod(sc=f"      seccompProfile: {profile}\n")
    assert_violation(lint_k8s(tmp_path, text), "seccompProfile")


@pytest.mark.parametrize("profile", ["{}", "{type: null}", "false", "{type: Unconfined}"])
def test_a_pod_level_seccomp_profile_must_name_a_good_type(tmp_path: Path, profile: str) -> None:
    text = pod(pod_sc=f"{{runAsNonRoot: true, seccompProfile: {profile}}}")
    assert_violation(lint_k8s(tmp_path, text), "seccompProfile")


def test_a_container_may_repeat_a_good_seccomp_profile(tmp_path: Path) -> None:
    assert_clean(lint_k8s(tmp_path, pod(sc="      seccompProfile: {type: RuntimeDefault}\n")))


# ── 13: network policies that deny nothing ──────────────────────────────────


@pytest.mark.parametrize(
    "rules",
    [
        "  ingress:\n  - {}\n",
        "  ingress:\n  - from: []\n  egress:\n  - to: []\n",
        "  ingress:\n  - from: null\n",
        "  ingress:\n  - ports: []\n",
        "  ingress:\n  - from: [{ipBlock: {cidr: 0.0.0.0/0}}]\n",
        "  egress:\n  - to: [{ipBlock: {cidr: '::/0'}}]\n",
        "  ingress:\n  - from: [{namespaceSelector: {}}]\n",
        "  egress:\n  - to: [{namespaceSelector: {matchLabels: {}}}]\n",
        "  egress:\n  - ports: [{port: 53}]\n",
        "  ingress:\n  - from: [{podSelector: {matchLabels: {a: b}}}]\n",
    ],
)
def test_a_default_deny_policy_has_no_rules(tmp_path: Path, rules: str) -> None:
    result = lint_k8s(tmp_path, pod(), netpol=NETPOL + rules)
    assert_violation(result, "DEFAULT-DENY-NETWORKPOLICY")


def test_empty_rule_lists_are_still_default_deny(tmp_path: Path) -> None:
    assert_clean(lint_k8s(tmp_path, pod(), netpol=NETPOL + "  ingress: []\n  egress: []\n"))


def _second_policy(rules: str, selector: str = "{}") -> str:
    return (
        NETPOL
        + "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: open}\n"
        + f"spec:\n  podSelector: {selector}\n{rules}"
    )


@pytest.mark.parametrize(
    "rules",
    [
        "  ingress: [{}]\n",
        "  egress: [{to: []}]\n",
        "  ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]\n",
        "  ingress: [{from: [{namespaceSelector: {}}]}]\n",
        "  egress: [{ports: [{protocol: TCP}]}]\n",
    ],
)
def test_a_second_policy_that_allows_everything_undoes_default_deny(
    tmp_path: Path, rules: str
) -> None:
    result = lint_k8s(tmp_path, pod(), netpol=_second_policy(rules))
    assert_violation(result, "DEFAULT-DENY-NETWORKPOLICY")


@pytest.mark.parametrize(
    ("rules", "selector"),
    [
        ("  egress: [{ports: [{port: 53, protocol: UDP}]}]\n", "{}"),
        ("  ingress: [{from: [{podSelector: {}}]}]\n", "{}"),
        ("  ingress: [{ports: [{port: 443}]}]\n", "{matchLabels: {app: web}}"),
        ("  ingress: [{}]\n", "{matchLabels: {app: web}}"),
    ],
)
def test_narrower_allow_policies_are_accepted(tmp_path: Path, rules: str, selector: str) -> None:
    assert_clean(lint_k8s(tmp_path, pod(), netpol=_second_policy(rules, selector)))


@pytest.mark.parametrize(
    "netpol",
    [
        NETPOL.replace("networking.k8s.io/v1", "crd.projectcalico.org/v1"),
        NETPOL.replace("  name: default-deny\n", "  name: default-deny\n  namespace: other\n"),
    ],
    ids=["another-api-group", "another-namespace"],
)
def test_only_a_real_policy_in_the_same_namespace_counts(tmp_path: Path, netpol: str) -> None:
    result = lint_k8s(tmp_path, pod(), netpol=netpol)
    assert_violation(result, "DEFAULT-DENY-NETWORKPOLICY")


def test_null_metadata_is_the_default_namespace(tmp_path: Path) -> None:
    result = lint(write(tmp_path, "pod.yaml", pod(meta="null")))
    assert_violation(result, "DEFAULT-DENY-NETWORKPOLICY")


# ── 14: other resources that carry a pod spec ───────────────────────────────

_TEMPLATE = (
    "spec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n"
    f"      - name: a\n        image: {PIN}\n        securityContext: {{privileged: true}}\n"
)


@pytest.mark.parametrize(
    "head",
    [
        "apiVersion: v1\nkind: ReplicationController\n",
        "apiVersion: argoproj.io/v1alpha1\nkind: Rollout\n",
        "apiVersion: apps.openshift.io/v1\nkind: DeploymentConfig\n",
    ],
)
def test_other_workload_kinds_get_the_pod_checks(tmp_path: Path, head: str) -> None:
    result = lint(write(tmp_path, "w.yaml", head + "metadata: {name: r}\n" + _TEMPLATE))
    for word in ("privileged", "hostNetwork", "DEFAULT-DENY-NETWORKPOLICY"):
        assert_violation(result, word)


def test_a_pod_template_gets_the_pod_checks(tmp_path: Path) -> None:
    text = (
        "apiVersion: v1\nkind: PodTemplate\nmetadata: {name: t}\n"
        "template:\n  spec:\n    hostPID: true\n    containers:\n    - name: a\n"
    )
    assert_violation(lint_k8s(tmp_path, text), "hostPID")


# ── 17: digests ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "image",
    [
        "alpine@sha256:x",
        "alpine@sha256:",
        "alpine@sha256:" + "a" * 63,
        "alpine@sha256:" + "a" * 65,
        "alpine@sha256:" + "a" * 64 + ":latest",
        "${IMAGE:-alpine@sha256:" + "a" * 64 + "}",
    ],
)
def test_a_digest_must_be_complete(tmp_path: Path, image: str) -> None:
    write(tmp_path, "compose.yaml", compose().replace(PIN, f"'{image}'"))
    assert_violation(lint(tmp_path), "DIGEST-PINNED")


@pytest.mark.parametrize("line", ['image: ""', "image: null", "ports: []", "image: 5"])
def test_a_container_without_an_image_reference_fails(tmp_path: Path, line: str) -> None:
    text = pod().replace(f"image: {PIN}", line)
    assert_violation(lint_k8s(tmp_path, text), "DIGEST-PINNED")


def test_a_short_digest_in_a_dockerfile_fails(tmp_path: Path) -> None:
    path = write(tmp_path, "Dockerfile", "FROM alpine@sha256:x\nUSER app\n")
    assert_violation(lint(path), "DIGEST-PINNED")


# ── 18, 19: secrets ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "env",
    [
        "{name: DB_PASSWORD, value: '$2b$12$abcdefgh'}",
        "{name: DB_PASSWORD, value: '${NOT_K8S_SYNTAX}'}",
        "{name: DB_PASSWORD, value: '$(A)literal'}",
        "{name: DB_PASSWORD, value: '<half'}",
        "{name: DB_PASS, value: hunter2}",
        "{name: MYSQL_PWD, value: hunter2}",
        "{name: db.pass, value: hunter2}",
        "{name: AWS_ACCESS_KEY_ID, value: AKIAEXAMPLE}",
        "{name: AZURE_ACCOUNT_KEY, value: abc}",
    ],
)
def test_kubernetes_literal_secrets_fail(tmp_path: Path, env: str) -> None:
    result = lint_k8s(tmp_path, pod(container=f"    env: [{env}]\n"))
    assert_violation(result, "NO-BAKED-SECRETS")


@pytest.mark.parametrize(
    "env",
    [
        "{name: DB_PASSWORD, value: '$(DB_PASSWORD_REF)'}",
        "{name: DB_PASSWORD, value: '<set-me>'}",
        "{name: DB_PASSWORD, value: ''}",
        "{name: PASSTHROUGH, value: hello}",
        "{name: COMPASS_URL, value: hello}",
    ],
)
def test_kubernetes_references_and_other_names_pass(tmp_path: Path, env: str) -> None:
    assert_clean(lint_k8s(tmp_path, pod(container=f"    env: [{env}]\n")))


@pytest.mark.parametrize(
    "environment",
    [
        "{DB_PASSWORD: '$2b$1'}",
        "{DB_PASSWORD: '${X:-hunter2}'}",
        "{DB_PASSWORD: '$$lit'}",
        "{DB_PASSWORD: 12345678}",
        "['DB_PASS=hunter2']",
        "['AWS_ACCESS_KEY_ID=AKIAEXAMPLE']",
    ],
)
def test_compose_literal_secrets_fail(tmp_path: Path, environment: str) -> None:
    text = compose(f"    environment: {environment}\n")
    assert_violation(lint(write(tmp_path, "compose.yaml", text)), "NO-BAKED-SECRETS")


@pytest.mark.parametrize(
    "environment",
    [
        "{DB_PASSWORD: '${DB_PASSWORD}'}",
        "{DB_PASSWORD: '${DB_PASSWORD:?required}'}",
        "{DB_PASSWORD: '${DB_PASSWORD:-}'}",
        "{DB_PASSWORD: '$DB_PASSWORD'}",
        "{DB_PASSWORD: null}",
        "[DB_PASSWORD]",
    ],
)
def test_compose_references_pass(tmp_path: Path, environment: str) -> None:
    text = compose(f"    environment: {environment}\n")
    assert_clean(lint(write(tmp_path, "compose.yaml", text)))


@pytest.mark.parametrize(
    "line",
    [
        "ENV PASSWORD hunter2",
        'ENV PASSWORD="fake"',
        "ENV PASSWORD='$literal'",
        "ENV PASSWORD=$2b$12$abcdefgh",
        "ARG PASSWORD=\"fake\"",
        "ARG DB_PASS=hunter2",
    ],
)
def test_dockerfile_literal_secrets_fail(tmp_path: Path, line: str) -> None:
    path = write(tmp_path, "Dockerfile", f"FROM {PIN}\n{line}\nUSER app\n")
    assert_violation(lint(path), "NO-BAKED-SECRETS")


@pytest.mark.parametrize(
    "line",
    [
        'ENV PASSWORD="$X"',
        'ENV PASSWORD=""',
        "ENV PASSWORD=${X}",
        'ARG PASSWORD=""',
        "ARG PASSWORD",
    ],
)
def test_dockerfile_references_and_empty_values_pass(tmp_path: Path, line: str) -> None:
    assert_clean(lint(write(tmp_path, "Dockerfile", f"FROM {PIN}\n{line}\nUSER app\n")))


@pytest.mark.parametrize(
    "body",
    [
        "stringData: {password: hunter2}\n",
        "stringData: {config.yaml: 'x: 1'}\n",
        "data: {password: aHVudGVyMg==}\n",
    ],
)
def test_a_secret_manifest_with_literal_content_fails(tmp_path: Path, body: str) -> None:
    text = "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n" + body
    result = lint(write(tmp_path, "s.yaml", text))
    assert_violation(result, "NO-BAKED-SECRETS")
    assert "hunter2" not in result.output
    assert "aHVudGVyMg" not in result.output


def test_a_secret_manifest_with_placeholders_passes(tmp_path: Path) -> None:
    text = (
        "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\n"
        "stringData: {password: '${PASSWORD}', token: '<token>', empty: ''}\n"
    )
    assert_clean(lint(write(tmp_path, "s.yaml", text)))


# ── 20: other spellings of a manifest ───────────────────────────────────────


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("pod.json", '{"apiVersion":"v1","kind":"Pod","spec":{"hostNetwork":true}}'),
        ("pod.JSON", '{\n\t"apiVersion":"v1",\n\t"kind":"Pod",\n\t"spec":{"hostNetwork":true}}'),
        ("pod.json", "apiVersion: v1\nkind: Pod\nspec: {hostNetwork: true}\n"),
        ("pod.yaml", '{"apiVersion": "v1", "kind": "Pod", "spec": {"hostNetwork": true}}\n'),
        ("pod.yaml", "{apiVersion: v1, kind: Pod, spec: {hostNetwork: true}}\n"),
        ("pod.yml", '"apiVersion": v1\n"kind": Pod\nspec: {hostNetwork: true}\n'),
        ("POD.YAML", "apiVersion: v1\nkind: Pod\nspec: {hostNetwork: true}\n"),
        ("composition.yaml", "apiVersion: v1\nkind: Pod\nspec: {hostNetwork: true}\n"),
    ],
)
def test_a_manifest_is_recognised_however_it_is_written(
    tmp_path: Path, name: str, text: str
) -> None:
    assert_violation(lint(write(tmp_path, name, text)), "hostNetwork")


@pytest.mark.parametrize(
    "text",
    [
        '{"apiVersion": "v1", "kind": "Pod",',
        '{"apiVersion":"v1","kind":"Pod"}{"apiVersion":"v1","kind":"Pod"}',
        '{"apiVersion":"v1","kind":"Pod","kind":"ConfigMap"}',
        '[{"apiVersion":"v1","kind":"Pod"}]',
    ],
    ids=["truncated", "stream", "duplicate-key", "array"],
)
def test_a_json_manifest_that_cannot_be_checked_is_an_error(tmp_path: Path, text: str) -> None:
    assert_refused(lint(write(tmp_path, "pod.json", text)))


def test_json_that_is_no_manifest_is_left_alone(tmp_path: Path) -> None:
    write(tmp_path, "tsconfig.json", '{\n  // comment\n  "compilerOptions": {},\n}\n')
    write(tmp_path, "package.json", '{"name": "x"}')
    write(tmp_path, "ci.yml", "on: [push]\njobs: {}\n")
    write(tmp_path, "cloudformation.yaml", "Resources:\n  a: !Ref b\n")
    write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    assert_clean(lint(tmp_path))


# ── 21: the .git directory ──────────────────────────────────────────────────


def test_refs_named_like_dockerfiles_are_not_linted(tmp_path: Path) -> None:
    write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    write(tmp_path, ".git/refs/heads/dockerfile-update", "0123456789abcdef\n")
    write(tmp_path, ".git/refs/remotes/origin/dockerfile-bump", "0123456789abcdef\n")
    assert_clean(lint(tmp_path))


# ── compose features that pull in content this tool does not read ───────────


@pytest.mark.parametrize(
    "text",
    [
        "include: [stack.yml]\n" + compose(),
        compose("    extends: {file: base.yml, service: a}\n"),
        "services:\n  app:\n    build:\n      context: .\n      dockerfile_inline: FROM x\n",
        "services: [a]\n",
        "services:\n  app: hello\n",
        "web:\n  image: nginx\n  privileged: true\n",
    ],
    ids=["include", "extends-file", "inline-dockerfile", "list", "scalar", "version-1"],
)
def test_compose_content_that_cannot_be_checked_is_an_error(tmp_path: Path, text: str) -> None:
    assert_refused(lint(write(tmp_path, "compose.yaml", text)))


def test_extends_within_the_same_file_is_checked_normally(tmp_path: Path) -> None:
    text = compose("  other:\n    extends: app\n")
    assert_violation(lint(write(tmp_path, "compose.yaml", text)), "compose service 'other'")


# ── 23: reporting ───────────────────────────────────────────────────────────


def test_findings_name_the_original_file(tmp_path: Path) -> None:
    write(tmp_path, "deploy/pod.yaml", PRIVILEGED)
    write(tmp_path, "svc/Dockerfile", BAD_DOCKERFILE)
    out = tmp_path / "out.sarif"
    result = lint("--sarif-out", out, tmp_path)
    assert f"{tmp_path / 'deploy/pod.yaml'}: RESTRICTED-PSS" in result.output
    assert f"{tmp_path / 'svc/Dockerfile'}: DIGEST-PINNED" in result.output
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    }
    assert str(tmp_path / "deploy/pod.yaml") in uris
    assert str(tmp_path / "svc/Dockerfile") in uris


@pytest.mark.parametrize("output", ["text", "sarif"])
def test_sarif_out_that_cannot_be_written_is_an_error(tmp_path: Path, output: str) -> None:
    path = write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    result = lint("--output", output, "--sarif-out", tmp_path / "no" / "out.sarif", path)
    assert_refused(result)
    assert "cannot write" in result.output


def test_sarif_out_leaves_other_files_alone(tmp_path: Path) -> None:
    other = write(tmp_path, "out.tmp", "keep me")
    out = tmp_path / "out.sarif"
    lint("--sarif-out", out, write(tmp_path, "Dockerfile", GOOD_DOCKERFILE))
    assert other.read_text(encoding="utf-8") == "keep me"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["Dockerfile", "out.sarif", "out.tmp"]


def test_a_conftest_that_reports_nothing_is_an_error(tmp_path: Path) -> None:
    silent = write(tmp_path, "silent", "#!/bin/sh\nexit 0\n")
    silent.chmod(0o755)
    path = write(tmp_path, "Dockerfile", BAD_DOCKERFILE)
    assert_refused(lint("--conftest-path", silent, path))


def test_error_findings_fail_the_run_even_if_conftest_exits_zero(tmp_path: Path) -> None:
    report = '{"runs":[{"results":[{"level":"error","message":{"text":"X"}}]}]}'
    lenient = write(tmp_path, "lenient", f"#!/bin/sh\necho '{report}'\n")
    lenient.chmod(0o755)
    path = write(tmp_path, "Dockerfile", GOOD_DOCKERFILE)
    assert lint("--conftest-path", lenient, path).exit_code == 2


# ── further variants ────────────────────────────────────────────────────────

_MERGE_HEAD = (
    "x-bad: &bad {privileged: true}\nx-ok: &ok {privileged: false}\nservices:\n  app:\n"
    f"    image: {PIN}\n    user: '1000'\n    read_only: true\n    cap_drop: [ALL]\n"
)


@pytest.mark.parametrize(
    "lines",
    ["    privileged: false\n    <<: *bad\n", "    <<: *ok\n    <<: *bad\n"],
    ids=["key-before-merge", "two-merges"],
)
def test_merge_keys_that_readers_resolve_differently_are_an_error(
    tmp_path: Path, lines: str
) -> None:
    assert_refused(lint(write(tmp_path, "compose.yaml", _MERGE_HEAD + lines)))


def test_a_key_after_a_merge_overrides_it(tmp_path: Path) -> None:
    text = _MERGE_HEAD + "    <<: *bad\n    privileged: false\n"
    assert_clean(lint(write(tmp_path, "compose.yaml", text)))


@pytest.mark.parametrize("line", ["ONBUILD ENV PASSWORD=hunter2", "ONBUILD ARG TOKEN=hunter2"])
def test_a_secret_stored_for_child_images_fails(tmp_path: Path, line: str) -> None:
    path = write(tmp_path, "Dockerfile", f"FROM {PIN}\n{line}\nUSER app\n")
    assert_violation(lint(path), "NO-BAKED-SECRETS")


@pytest.mark.parametrize(
    "body",
    [
        "RUN <<EOF\nUSER app\nEOF\n",
        "RUN echo \\\nUSER app\n",
        "ONBUILD USER app\n",
    ],
    ids=["heredoc", "continuation", "onbuild"],
)
def test_a_user_line_that_is_not_an_instruction_does_not_count(tmp_path: Path, body: str) -> None:
    assert_violation(lint(write(tmp_path, "Dockerfile", f"FROM {PIN}\n{body}")), "NON-ROOT")


@pytest.mark.parametrize(
    "text",
    [
        "!!set {apiVersion: v1, kind: Pod, spec: {hostPID: true}}\n",
        "!!binary YXBpVmVyc2lvbg==: v1\nkind: Pod\nspec: {hostPID: true}\n",
        "!custom {apiVersion: v1, kind: Pod, spec: {hostPID: true}}\n",
    ],
    ids=["set", "binary-key", "custom"],
)
def test_a_tag_cannot_hide_a_manifest(tmp_path: Path, text: str) -> None:
    write(tmp_path, "pod.yaml", text)
    assert_refused(lint(tmp_path))  # a directory: skipping the file would exit 0


def test_an_unreadable_manifest_is_not_reread_as_a_dockerfile(tmp_path: Path) -> None:
    disguise = f"---\t\napiVersion: v1\nkind: ConfigMap\ndata:\n  x: |\nFROM {PIN}\nUSER app\n"
    write(tmp_path, "dockerfile-config.yaml", disguise)
    assert_refused(lint(tmp_path))
