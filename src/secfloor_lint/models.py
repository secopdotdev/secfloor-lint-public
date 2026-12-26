"""Data models for secfloor-lint."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, TypedDict


class FileType(Enum):
    """Supported file types for linting."""

    DOCKERFILE = "dockerfile"
    K8S = "k8s"
    COMPOSE = "compose"


@dataclass
class ConftestResult:
    """Result from a single conftest invocation."""

    exit_code: int
    stdout: str
    stderr: str
    files: list[str] = field(default_factory=list[str])
    file_type: FileType = FileType.DOCKERFILE


@dataclass
class FileManifest:
    """Classified file lists returned by discovery."""

    dockerfiles: list[str] = field(default_factory=list[str])
    k8s: list[str] = field(default_factory=list[str])
    compose: list[str] = field(default_factory=list[str])


# SARIF 2.1.0 TypedDict shapes — all required (total=True) for strict type checking.
class SARIFDriver(TypedDict):
    name: str
    version: str


class SARIFTool(TypedDict):
    driver: SARIFDriver


class SARIFInvocation(TypedDict):
    executionSuccessful: bool
    startTimeUtc: str


class SARIFResult(TypedDict, total=False):
    ruleId: str
    message: dict[str, Any]
    locations: list[dict[str, Any]]
    level: str


class SARIFRun(TypedDict):
    tool: SARIFTool
    invocations: list[SARIFInvocation]
    results: list[SARIFResult]


SARIFDocument = TypedDict(
    "SARIFDocument",
    {"$schema": str, "version": str, "runs": list[SARIFRun]},
)
