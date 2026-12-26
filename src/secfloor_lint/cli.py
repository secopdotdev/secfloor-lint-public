"""CLI entry point for secfloor-lint."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Annotated, Any

import typer

from secfloor_lint import __version__
from secfloor_lint.aggregator import aggregate, collect_findings
from secfloor_lint.discovery import discover
from secfloor_lint.manifests import InputError, as_mapping
from secfloor_lint.models import ConftestResult, FileType, SARIFResult
from secfloor_lint.runner import ToolNotFoundError, resolve_conftest, run_conftest

app = typer.Typer(
    name="secfloor-lint",
    help="Container/IaC security floor linter — enforces 7 floor rules.",
    add_completion=False,
)

# The Rego policies ship inside the package, so they exist after any install.
BUNDLED_POLICIES = Path(__file__).parent / "policies"


def _is_report(stdout: str) -> bool:
    """True when conftest produced a result document rather than failing outright."""
    try:
        doc: Any = json.loads(stdout)
    except json.JSONDecodeError:
        return False
    report = as_mapping(doc)
    return report is not None and bool(report.get("runs"))


def _run(
    files: list[str],
    policy_dir: Path,
    file_type: FileType,
    conftest_path: Path,
    *,
    fail_on_warn: bool,
    combine: bool = False,
) -> ConftestResult:
    """Run conftest once; exit 1 if it could not evaluate the files at all."""
    try:
        result = run_conftest(
            [Path(f) for f in files],
            policy_dir,
            file_type,
            conftest_path,
            fail_on_warn=fail_on_warn,
            combine=combine,
        )
    except InputError as exc:
        typer.echo(f"secfloor-lint: {exc}", err=True)
        raise SystemExit(1) from exc
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        typer.echo(f"secfloor-lint: could not run conftest: {exc}", err=True)
        raise SystemExit(1) from exc
    if not _is_report(result.stdout):
        typer.echo(f"secfloor-lint: conftest failed: {result.stderr.strip()}", err=True)
        raise SystemExit(1)
    return result


def _describe(finding: SARIFResult) -> str:
    """Format one finding as 'file: message'."""
    message = finding.get("message", {}).get("text", "policy violation")
    locations = finding.get("locations") or [{}]
    uri = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
    # Findings from the --combine run have no file, only the placeholder "Combined"
    return f"{uri}: {message}" if uri and uri != "Combined" else str(message)


def version_callback(value: bool) -> None:
    if value:
        typer.echo(f"secfloor-lint {__version__}")
        raise typer.Exit()


@app.command()
def main(  # noqa: PLR0913
    paths: Annotated[
        list[Path],
        typer.Argument(help="Files or directories to lint (variadic)."),
    ] = [Path(".")],  # noqa: B006
    output: Annotated[
        str,
        typer.Option("--output", "-o", help="Output format: sarif | json | text"),
    ] = "text",
    sarif_out: Annotated[
        Path | None,
        typer.Option("--sarif-out", help="Write aggregated SARIF to this file."),
    ] = None,
    fail_on_warn: Annotated[
        bool,
        typer.Option("--fail-on-warn", help="Treat conftest warnings as failures."),
    ] = False,
    policy_dir: Annotated[
        Path | None,
        typer.Option("--policy-dir", help="Override the bundled policy directory."),
    ] = None,
    conftest_path: Annotated[
        str | None,
        typer.Option("--conftest-path", help="Override conftest binary location."),
    ] = None,
    version: Annotated[
        bool | None,
        typer.Option("--version", callback=version_callback, is_eager=True),
    ] = None,
) -> None:
    """Lint container/IaC files against the security floor rules."""
    # Resolve conftest binary
    try:
        resolved_conftest = resolve_conftest(conftest_path)
    except ToolNotFoundError as exc:
        typer.echo(str(exc), err=True)
        raise SystemExit(1) from exc

    # Resolve policy directory
    resolved_policy = policy_dir if policy_dir is not None else BUNDLED_POLICIES

    # A mistyped path must not pass as "nothing to check"
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        typer.echo(f"secfloor-lint: path not found: {', '.join(missing)}", err=True)
        raise SystemExit(1)

    # File discovery
    try:
        manifest = discover(paths)
    except InputError as exc:
        typer.echo(f"secfloor-lint: {exc}", err=True)
        raise SystemExit(1) from exc
    total_files = len({*manifest.dockerfiles, *manifest.k8s, *manifest.compose})
    if total_files == 0:
        typer.echo(
            "secfloor-lint: no supported files found under the given paths",
            err=True,
        )
        raise SystemExit(0)

    # Run conftest per bucket. K8s files are run twice: per file (rules 1-5, 7)
    # and with --combine (rule 6 needs to see all manifests at once).
    results: list[ConftestResult] = []
    for files, file_type, combine in (
        (manifest.dockerfiles, FileType.DOCKERFILE, False),
        (manifest.compose, FileType.COMPOSE, False),
        (manifest.k8s, FileType.K8S, False),
        (manifest.k8s, FileType.K8S, True),
    ):
        if files:
            results.append(
                _run(
                    files,
                    resolved_policy,
                    file_type,
                    resolved_conftest,
                    fail_on_warn=fail_on_warn,
                    combine=combine,
                )
            )

    findings = collect_findings(results)
    violations = sum(1 for f in findings if f.get("level") == "error")
    warnings = sum(1 for f in findings if f.get("level") == "warning")
    typer.echo(
        f"secfloor-lint: {total_files} files checked, {violations} violations found",
        err=True,
    )

    try:
        if output in ("sarif", "json"):
            aggregate(results, out_path=sarif_out)
        else:
            for finding in findings:
                typer.echo(_describe(finding))
            if sarif_out is not None:
                aggregate(results, out_path=sarif_out, emit_stdout=False)
    except OSError as exc:
        typer.echo(f"secfloor-lint: cannot write {sarif_out}: {exc.strerror}", err=True)
        raise SystemExit(1) from exc

    # The findings decide as well as conftest's exit code, which a setting can mute.
    failed = (
        violations > 0
        or (fail_on_warn and warnings > 0)
        or any(r.exit_code != 0 for r in results)
    )
    raise SystemExit(2 if failed else 0)

if __name__ == "__main__":
    app()
