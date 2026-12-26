"""File discovery and classification for secfloor-lint.

A file is classified by its name and, for YAML and JSON, by what it parses to.
Anything that may hold a manifest and cannot be read raises InputError.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

from secfloor_lint.manifests import (
    InputError,
    as_list,
    as_mapping,
    is_manifest,
    load_documents,
    mentions_manifest,
)
from secfloor_lint.models import FileManifest

# Dockerfile, Dockerfile.java, dockerfile-prod, Containerfile, app.dockerfile ...
# Only BuildKit's per-Dockerfile ignore files are left out.
_DOCKERFILE_NAME_RE = re.compile(r"^(dockerfile|containerfile)", re.IGNORECASE)
_DOCKERFILE_EXT_RE = re.compile(r"\.(dockerfile|containerfile)$", re.IGNORECASE)
_DOCKERIGNORE_RE = re.compile(r"\.dockerignore$", re.IGNORECASE)

# Patterns for matching docker-compose filenames
_COMPOSE_NAME_RE = re.compile(
    r"^(docker-compose|compose).*\.(ya?ml)$",
    re.IGNORECASE,
)

_DATA_SUFFIXES = frozenset({".yaml", ".yml", ".json"})


def is_dockerfile(path: Path) -> bool:
    """Return True if the name of path is that of a Dockerfile."""
    name = path.name
    if _DOCKERIGNORE_RE.search(name):
        return False
    return bool(_DOCKERFILE_EXT_RE.search(name) or _DOCKERFILE_NAME_RE.match(name))


def is_compose(path: Path) -> bool:
    """Return True if path looks like a docker-compose file."""
    return bool(_COMPOSE_NAME_RE.match(path.name))


def is_k8s(path: Path) -> bool:
    """Return True if path is a YAML or JSON file containing Kubernetes manifests."""
    return _classify(path)[1]


def _classify(path: Path) -> tuple[bool, bool, bool]:
    """Return whether the file is a (Dockerfile, Kubernetes manifest, Compose file)."""
    suffix = path.suffix.lower()
    if _DOCKERFILE_EXT_RE.search(path.name) or suffix not in _DATA_SUFFIXES:
        return is_dockerfile(path), False, False
    try:
        documents = load_documents(path)
    except InputError:
        # A file that names both manifest keys may be a manifest that cannot be read.
        if not is_compose(path) and not mentions_manifest(path):
            if is_dockerfile(path):
                return True, False, False
            # Any tool may own a .json file.
            if suffix == ".json":
                return False, False, False
        raise

    for document in documents:
        if any(is_manifest(item) for item in as_list(document.data) or []):
            raise InputError(f"{path}: manifests in a top-level array cannot be checked")
    k8s = any(is_manifest(d.data) for d in documents)
    mappings = [m for d in documents if (m := as_mapping(d.data)) is not None]
    compose = is_compose(path) and (
        not k8s or any("services" in m or "include" in m for m in mappings)
    )
    dockerfile = not k8s and not compose and not mappings and is_dockerfile(path)
    return dockerfile, k8s, compose


def _classify_file(path: Path, manifest: FileManifest) -> bool:
    """Classify a single file, add it to its buckets and say whether it has any."""
    dockerfile, k8s, compose = _classify(path)
    for wanted, bucket in (
        (dockerfile, manifest.dockerfiles),
        (k8s, manifest.k8s),
        (compose, manifest.compose),
    ):
        if wanted:
            bucket.append(str(path))
    return dockerfile or k8s or compose


def _walk(root: Path) -> Iterator[Path]:
    """Yield the files under root, following links and skipping .git directories."""

    def unreadable(error: OSError) -> None:
        raise InputError(f"{error.filename}: cannot read: {error.strerror}")

    visited: set[str] = set()
    for directory, subdirectories, files in os.walk(root, onerror=unreadable, followlinks=True):
        real = os.path.realpath(directory)
        if real in visited:
            subdirectories.clear()
            continue
        visited.add(real)
        subdirectories[:] = sorted(d for d in subdirectories if d != ".git")
        for name in sorted(files):
            yield Path(directory) / name


def discover(paths: list[Path]) -> FileManifest:
    """Classify files into Dockerfile, K8s, and compose buckets.

    Accepts a list of files or directories.  For files, classifies directly.
    For directories, walks recursively.

    Args:
        paths: One or more file or directory paths to inspect.

    Returns:
        A FileManifest with three classified buckets.

    Raises:
        InputError: a file or directory cannot be read or checked, or a file
            named on the command line is of no supported type.
    """
    manifest = FileManifest()
    for path in paths:
        if path.is_dir():
            for child in _walk(path):
                _classify_file(child, manifest)
        elif not _classify_file(path, manifest):
            raise InputError(f"{path}: not a Dockerfile, Kubernetes manifest or Compose file")
    return manifest
