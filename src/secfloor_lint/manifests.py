"""Read input files strictly: what cannot be read or understood is an error.

YAML and JSON are parsed here, not by conftest. conftest splits YAML only on a bare
"---" line and silently drops whatever follows any other separator, so it is handed
one JSON document at a time instead.

Error messages name the file, the problem and the line. They never quote the file,
which may hold secrets.
"""

from __future__ import annotations

import base64
import json
import math
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import yaml

# Documents larger than this once aliases are expanded are refused.
_MAX_NODES = 2_000_000
_MAX_DEPTH = 100

_WORKLOAD_KINDS = frozenset(
    {
        "Pod", "PodTemplate", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
        "ReplicationController", "Job", "CronJob",
    }
)
# Where a pod spec can sit. The Rego helpers use the same paths.
_POD_SPEC_PATHS = (
    ("spec",),
    ("spec", "template", "spec"),
    ("spec", "jobTemplate", "spec", "template", "spec"),
    ("template", "spec"),
)
_CONTAINER_FIELDS = ("containers", "initContainers", "ephemeralContainers")


class InputError(Exception):
    """A file that cannot be checked."""


@dataclass(frozen=True)
class Document:
    """One YAML or JSON document."""

    data: Any
    # Why the document cannot be checked as a manifest (duplicate key, custom tag).
    problems: tuple[str, ...] = ()


# ── Reading ─────────────────────────────────────────────────────────────────


def read_bytes(path: Path) -> bytes:
    """Return the content of a regular file (links are followed)."""
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise InputError(f"{path}: not a regular file")
        return path.read_bytes()
    except OSError as exc:
        raise InputError(f"{path}: cannot read: {exc.strerror or exc}") from exc


def read_text(path: Path) -> str:
    """Return the content as text. Only UTF-8 is accepted, with or without a BOM."""
    try:
        text = read_bytes(path).decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path}: not UTF-8 text") from exc
    # UTF-16 without a BOM decodes as UTF-8 full of NUL characters.
    if "\0" in text:
        raise InputError(f"{path}: not UTF-8 text (contains NUL characters)")
    return text


# ── YAML and JSON ───────────────────────────────────────────────────────────

_MERGE_TAG = "tag:yaml.org,2002:merge"


class _Loader(yaml.SafeLoader):
    """SafeLoader that records what it cannot take at face value."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self.problems: list[str] = []
        self.checked: set[int] = set()

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        # Called for every mapping, before merge keys are folded into it.
        if id(node) in self.checked:
            super().flatten_mapping(node)
            return
        self.checked.add(id(node))
        pairs = list(node.value)
        merges = [i for i, (key, _) in enumerate(pairs) if key.tag == _MERGE_TAG]
        keys = [self._name(key) for key, _ in pairs if key.tag != _MERGE_TAG]
        if len(keys) != len(set(keys)) or len(merges) > 1:
            self._report("duplicate key", node)
        # A YAML 1.1 reader may let a later "<<" override a key written before it.
        earlier = {self._name(k) for k, _ in pairs[: max(merges, default=0)] if k.tag != _MERGE_TAG}
        super().flatten_mapping(node)
        merged = node.value[: len(node.value) - len(keys)]
        if earlier & {self._name(key) for key, _ in merged}:
            self._report("a key is written before the merge key that also sets it", node)

    def _name(self, key: yaml.Node) -> str:
        if isinstance(key, yaml.ScalarNode):
            return str(self.construct_object(key))  # pyright: ignore[reportUnknownMemberType]
        return f"node {id(key)}"

    def _report(self, problem: str, node: yaml.Node) -> None:
        self.problems.append(f"{problem} near line {node.start_mark.line + 1}")


def _unknown_tag(loader: _Loader, _suffix: str, node: yaml.Node) -> Any:
    """Keep the value under a custom tag, and note that the tag was not understood."""
    loader.problems.append(f"custom tag on line {node.start_mark.line + 1}")
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return loader.construct_scalar(node)  # pyright: ignore[reportArgumentType]


# PyYAML reads "1000:0" as a base-60 number, "0o0" as text and dates as date objects.
# Kubernetes and Compose do not, so those resolvers are replaced.
_REPLACED = {f"tag:yaml.org,2002:{name}" for name in ("int", "float", "timestamp", "value")}
_Loader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag not in _REPLACED]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_Loader.add_implicit_resolver(  # pyright: ignore[reportUnknownMemberType]
    "tag:yaml.org,2002:int",
    re.compile(
        r"^(?:[-+]?0b[0-1_]+|[-+]?0o[0-7_]+|[-+]?0x[0-9a-fA-F_]+|[-+]?0[0-7_]+"
        r"|[-+]?(?:0|[1-9][0-9_]*))$"
    ),
    list("-+0123456789"),
)
_Loader.add_implicit_resolver(  # pyright: ignore[reportUnknownMemberType]
    "tag:yaml.org,2002:float",
    re.compile(
        r"^(?:[-+]?[0-9][0-9_]*\.[0-9_]*(?:[eE][-+]?[0-9]+)?|[-+]?\.[0-9]+(?:[eE][-+]?[0-9]+)?"
        r"|[-+]?[0-9]+[eE][-+]?[0-9]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
    ),
    list("-+0123456789."),
)
def _foreign_type(loader: _Loader, node: yaml.Node) -> Any:
    """!!set and friends change the shape; Kubernetes reads what is underneath."""
    return _unknown_tag(loader, "", node)


def _binary(loader: _Loader, node: yaml.ScalarNode) -> str:
    """Read !!binary as the text it encodes, so that an encoded key is still seen."""
    loader.problems.append(f"!!binary value on line {node.start_mark.line + 1}")
    return base64.b64decode(str(loader.construct_scalar(node))).decode("utf-8", "replace")


_Loader.add_multi_constructor(None, _unknown_tag)  # pyright: ignore[reportUnknownMemberType, reportArgumentType]
for _name in ("set", "omap", "pairs"):
    _Loader.add_constructor(f"tag:yaml.org,2002:{_name}", _foreign_type)  # pyright: ignore[reportUnknownMemberType]
_Loader.add_constructor("tag:yaml.org,2002:binary", _binary)  # pyright: ignore[reportUnknownMemberType]


def _load_yaml(path: Path, text: str) -> list[Document]:
    documents: list[Document] = []
    try:
        loader = _Loader(text)
        try:
            while loader.check_data():  # pyright: ignore[reportUnknownMemberType]
                loader.problems, loader.checked = [], set()
                data: Any = loader.get_data()
                documents.append(Document(data, tuple(loader.problems)))
        finally:
            loader.dispose()
    except yaml.MarkedYAMLError as exc:
        where = f" on line {exc.problem_mark.line + 1}" if exc.problem_mark else ""
        raise InputError(f"{path}: cannot parse YAML: {exc.problem}{where}") from None
    except Exception as exc:  # any other failure also means the file was not read
        raise InputError(f"{path}: cannot parse YAML ({type(exc).__name__})") from None
    return documents


def _load_json(text: str) -> Document:
    """Parse one JSON value. Raises ValueError (or RecursionError) if it is not one."""
    problems: list[str] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result = dict(items)
        if len(result) != len(items):
            problems.append("duplicate key")
        return result

    data: Any = json.loads(text, object_pairs_hook=pairs)
    return Document(data, tuple(problems))


def mentions_manifest(path: Path) -> bool:
    """True when the raw bytes name both manifest keys, in any UTF encoding."""
    raw = read_bytes(path).replace(b"\0", b"")
    return b"apiVersion" in raw and b"kind" in raw


def load_documents(path: Path) -> list[Document]:
    """Parse every document of a YAML or JSON file."""
    text = read_text(path)
    if path.suffix.lower() == ".json":
        try:
            return [_load_json(text)]
        except (ValueError, RecursionError):
            pass  # kubectl also takes YAML under a .json name
    return _load_yaml(path, text)


def as_mapping(value: object) -> dict[str, Any] | None:
    """The value as a mapping, or None when it is something else."""
    return cast("dict[str, Any]", value) if isinstance(value, dict) else None


def as_list(value: object) -> list[Any] | None:
    """The value as a list, or None when it is something else."""
    return cast("list[Any]", value) if isinstance(value, list) else None


def is_manifest(data: object) -> bool:
    mapping = as_mapping(data)
    return mapping is not None and "apiVersion" in mapping and "kind" in mapping


# ── Documents as conftest will see them ─────────────────────────────────────


def _key(path: Path, key: Any) -> str:
    if isinstance(key, str):
        return key
    if key is None or isinstance(key, bool | int | float):
        return json.dumps(key)
    raise InputError(f"{path}: a mapping key that is not a scalar")


def _plain(path: Path, value: Any, budget: list[int], depth: int = 0) -> Any:
    """Copy a parsed value into JSON types, refusing anything that does not fit."""
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_DEPTH:
        raise InputError(f"{path}: document is too large or nests too deeply (check its aliases)")
    if (mapping := as_mapping(value)) is not None:
        result: dict[str, Any] = {}
        for key, item in mapping.items():
            name = _key(path, key)
            if name in result:
                raise InputError(f"{path}: duplicate key {name!r}")
            result[name] = _plain(path, item, budget, depth + 1)
        return result
    if (items := as_list(value)) is not None:
        return [_plain(path, item, budget, depth + 1) for item in items]
    if value is None or isinstance(value, bool | int | str):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise InputError(f"{path}: a value of type {type(value).__name__} cannot be checked")


def _mappings(path: Path) -> list[dict[str, Any]]:
    """Return the non-empty documents of a manifest file; each must be a mapping."""
    budget = [_MAX_NODES]
    result: list[dict[str, Any]] = []
    for document in load_documents(path):
        if document.data is None:
            continue
        if document.problems:
            raise InputError(f"{path}: cannot check: {document.problems[0]}")
        mapping = as_mapping(document.data)
        if mapping is None:
            raise InputError(f"{path}: a document that is not a mapping")
        result.append(_plain(path, mapping, budget))
    return result


def _mapping_or_unset(path: Path, value: object, what: str) -> dict[str, Any]:
    mapping = as_mapping(value)
    if mapping is None and value is not None:
        raise InputError(f"{path}: {what} is not a mapping")
    return mapping or {}


def _list_or_unset(path: Path, value: object, what: str) -> list[Any]:
    items = as_list(value)
    if items is None and value is not None:
        raise InputError(f"{path}: {what} is not a list")
    return items or []


def _mapping_entries(path: Path, value: object, what: str) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item in _list_or_unset(path, value, what):
        entry = as_mapping(item)
        if entry is None:
            raise InputError(f"{path}: an entry of {what} is not a mapping")
        entries.append(entry)
    return entries


def _check_pod_spec(path: Path, spec: dict[str, Any]) -> None:
    _mapping_or_unset(path, spec.get("securityContext"), "securityContext")
    for field in _CONTAINER_FIELDS:
        for container in _mapping_entries(path, spec.get(field), field):
            _mapping_or_unset(path, container.get("securityContext"), "securityContext")
            _mapping_entries(path, container.get("env"), "env")


def _check_shape(path: Path, manifest: dict[str, Any]) -> None:
    """Refuse shapes the rules would look past."""
    kind = manifest.get("kind")
    if kind == "Secret":
        for field in ("data", "stringData"):
            _mapping_or_unset(path, manifest.get(field), field)
    for keys in _POD_SPEC_PATHS:
        node: object = manifest
        for key in keys:
            parent = as_mapping(node)
            node = None if parent is None else parent.get(key)
            if as_mapping(node) is None:
                break
        spec = as_mapping(node)
        if spec is None:
            if node is not None and kind in _WORKLOAD_KINDS:
                raise InputError(f"{path}: {'.'.join(keys)} of a {kind} is not a mapping")
        elif kind in _WORKLOAD_KINDS or any(f in spec for f in _CONTAINER_FIELDS):
            _check_pod_spec(path, spec)


def _unpack(path: Path, manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the objects in a manifest, opening List and <Kind>List wrappers."""
    kind = manifest.get("kind")
    if kind is not None and not isinstance(kind, str):
        raise InputError(f"{path}: kind is not a string")
    items = manifest.get("items")
    wraps = kind is not None and (
        kind == "List" or (kind.endswith("List") and as_list(items) is not None)
    )
    if kind is None or not wraps:
        _check_shape(path, manifest)
        return [manifest]
    item_kind = kind.removesuffix("List")
    objects: list[dict[str, Any]] = []
    for item in _mapping_entries(path, items, "items"):
        if item_kind:
            item = {"apiVersion": manifest.get("apiVersion"), "kind": item_kind} | item
        if not is_manifest(item):
            raise InputError(f"{path}: a List item without apiVersion and kind")
        objects.extend(_unpack(path, item))
    return objects


def kubernetes_objects(path: Path) -> list[dict[str, Any]]:
    """Return every object a Kubernetes manifest file declares."""
    return [obj for manifest in _mappings(path) for obj in _unpack(path, manifest)]


def compose_documents(path: Path) -> list[dict[str, Any]]:
    """Return the documents of a Compose file, refusing content kept elsewhere."""
    documents = _mappings(path)
    for document in documents:
        if document.get("include"):
            raise InputError(f"{path}: 'include' is not followed; this file cannot be checked")
        if "services" not in document:
            for key, value in document.items():
                service = as_mapping(value)
                if service is None or key.startswith("x-"):
                    continue
                if "image" in service or "build" in service:
                    raise InputError(
                        f"{path}: services without a 'services' key are not supported"
                    )
            continue
        services = _mapping_or_unset(path, document["services"], "services")
        for name, value in services.items():
            service = as_mapping(value)
            if service is None:
                raise InputError(f"{path}: service {name!r} is not a mapping")
            extends = as_mapping(service.get("extends"))
            if extends is not None and "file" in extends:
                raise InputError(f"{path}: 'extends' from another file is not followed")
            build = as_mapping(service.get("build"))
            if build is not None and "dockerfile_inline" in build:
                raise InputError(f"{path}: 'dockerfile_inline' is not checked")
    return documents
