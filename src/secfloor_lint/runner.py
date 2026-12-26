"""conftest subprocess runner for secfloor-lint.

Invocation strategy for K8s manifests:
- Rules 1/2/3/4/5/7 (per-file rules): conftest is called WITHOUT --combine so
  each object is evaluated independently.
- Rule 6 (DEFAULT-DENY-NETPOL, absence-detection): conftest is called WITH
  --combine so the policy sees all K8s manifests for a namespace as an array
  and can assert the absence of a NetworkPolicy across the whole set.

conftest never sees the linted tree. It runs in an empty temporary directory, so a
conftest.toml in the repository is not read, on copies with generated names, so a
file name cannot be taken for a flag. Each YAML or JSON document is its own JSON
file, so conftest does no document splitting.

Both use --output sarif. A non-zero conftest exit or any error finding means exit 2;
tool-level errors (conftest missing, unreadable input, no report) mean exit 1.
"""

from __future__ import annotations

import codecs
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from secfloor_lint.manifests import (
    compose_documents,
    kubernetes_objects,
    read_bytes,
    read_text,
)
from secfloor_lint.models import ConftestResult, FileType

_CONFTEST_VERSION = "0.68.2"
_INSTALL_URL = (
    "https://github.com/open-policy-agent/conftest/releases/download/"
    f"v{_CONFTEST_VERSION}/"
)
_INSTALL_MSG = (
    f"conftest v{_CONFTEST_VERSION} is required but not found.\n"
    f"Install: {_INSTALL_URL}conftest_{_CONFTEST_VERSION}_Linux_x86_64.tar.gz\n"
    f"  (or Windows: conftest_{_CONFTEST_VERSION}_Windows_x86_64.zip)\n"
    "Then place the binary on your PATH or set SECFLOOR_CONFTEST_PATH."
)
_EMPTY_REPORT = '{"version": "2.1.0", "runs": [{"results": []}]}'


class ToolNotFoundError(RuntimeError):
    """Raised when conftest binary cannot be located."""


def _on_path(name: str) -> Path | None:
    """PATH search that ignores matches relative to the current directory."""
    found = shutil.which(name)
    return Path(found) if found and os.path.isabs(found) else None


def resolve_conftest(flag_path: Path | str | None = None) -> Path:
    """Locate the conftest binary.

    Resolution order:
      1. --conftest-path CLI flag
      2. SECFLOOR_CONFTEST_PATH environment variable
      3. PATH search, absolute PATH entries only

    A bare name in 1 or 2 is looked up on PATH; anything with a directory part is
    taken relative to the current directory. The result is always absolute.

    Raises:
        ToolNotFoundError: if conftest cannot be found via any of the above.
    """
    given = str(flag_path) if flag_path is not None else os.environ.get("SECFLOOR_CONFTEST_PATH")
    if given:
        if os.path.basename(given) != given:
            return Path(os.path.abspath(given))
        found = _on_path(given)
    else:
        found = _on_path("conftest")
    if found:
        return found
    raise ToolNotFoundError(_INSTALL_MSG)


def _stage(files: list[Path], file_type: FileType, work: Path) -> dict[str, str]:
    """Write what conftest is to read into work; map each new name to its source."""
    names: dict[str, str] = {}

    def add(source: Path, suffix: str, content: bytes) -> None:
        name = f"{len(names):06d}{suffix}"
        (work / name).write_bytes(content)
        names[name] = str(source)

    for source in files:
        if file_type == FileType.DOCKERFILE:
            read_text(source)  # refuse anything but UTF-8
            add(source, ".Dockerfile", read_bytes(source).removeprefix(codecs.BOM_UTF8))
            continue
        load = compose_documents if file_type == FileType.COMPOSE else kubernetes_objects
        for document in load(source):
            add(source, ".json", json.dumps(document).encode("utf-8"))
    return names


def _restore_names(stdout: str, names: dict[str, str]) -> str:
    """Put the source paths back into a SARIF report."""
    restored: list[str] = []

    def restore(node: dict[str, Any]) -> dict[str, Any]:
        uri = node.get("uri")
        if isinstance(uri, str) and uri in names:
            node["uri"] = names[uri]
            restored.append(uri)
        return node

    try:
        report: Any = json.loads(stdout, object_hook=restore)
    except ValueError:
        return stdout  # not a report; the caller treats that as a failed run
    return json.dumps(report) if restored else stdout


def run_conftest(
    files: list[Path],
    policy_dir: Path,
    file_type: FileType,
    conftest_path: Path,
    fail_on_warn: bool = False,
    combine: bool = False,
) -> ConftestResult:
    """Run conftest against a list of files.

    Args:
        files: Files to lint.
        policy_dir: Directory containing Rego policy files.
        file_type: Classification of the files (for result metadata).
        conftest_path: Resolved path to the conftest binary.
        fail_on_warn: If True, pass --fail-on-warn to conftest.
        combine: If True, pass --combine (required for Rule 6).

    Returns:
        ConftestResult with exit_code, stdout (SARIF JSON), and stderr.

    Raises:
        InputError: a file cannot be read or checked.
    """
    if not files:
        return ConftestResult(
            exit_code=0,
            stdout="",
            stderr="",
            files=[],
            file_type=file_type,
        )

    cmd: list[str] = [
        str(conftest_path),
        "test",
        "--policy",
        str(policy_dir.resolve()),
        "--all-namespaces",  # evaluate all Rego packages (secfloor.*)
        "--show-builtin-errors",  # a value of the wrong type fails the run, not the rule
        "--output",
        "sarif",
    ]
    # Dockerfiles without a .dockerfile extension need an explicit parser hint.
    # conftest auto-detects YAML/HCL/etc. by extension but cannot auto-detect
    # "Dockerfile" as a filename without extension.
    if file_type == FileType.DOCKERFILE:
        cmd.extend(["--parser", "dockerfile"])
    if combine:
        cmd.append("--combine")
    if fail_on_warn:
        cmd.append("--fail-on-warn")

    # conftest also takes every flag from a CONFTEST_* environment variable.
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith("CONFTEST_")}
    sources = [str(f) for f in files]

    with tempfile.TemporaryDirectory(prefix="secfloor-") as directory:
        names = _stage(files, file_type, Path(directory))
        if not names:  # only empty documents
            return ConftestResult(0, _EMPTY_REPORT, "", sources, file_type)
        result = subprocess.run(  # noqa: S603
            [*cmd, *names],
            cwd=directory,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
        )

    return ConftestResult(
        exit_code=result.returncode,
        stdout=_restore_names(result.stdout, names),
        stderr=result.stderr,
        files=sources,
        file_type=file_type,
    )
