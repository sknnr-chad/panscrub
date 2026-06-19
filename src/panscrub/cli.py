"""panscrub command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from .auditor import audit_bytes
from .sanitizer import sanitize_bytes


@click.command()
@click.argument("source", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "-l",
    "--level",
    type=click.IntRange(1, 2),
    default=1,
    show_default=True,
    help="1: strip secrets (keys/hashes/PSKs). 2: also anonymize IPs/hostnames (coming soon).",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write sanitized XML here. Defaults to <source>.sanitized.xml.",
)
@click.option("--in-place", is_flag=True, help="Overwrite SOURCE in place.")
@click.option(
    "--check",
    is_flag=True,
    help="Audit the sanitized output for residual secret-looking values "
    "(by content, not tag name). Exits non-zero if any are found.",
)
@click.option(
    "--report/--no-report",
    default=True,
    show_default=True,
    help="Print a summary of what was redacted to stderr.",
)
def main(
    source: Path,
    level: int,
    output: Path | None,
    in_place: bool,
    check: bool,
    report: bool,
) -> None:
    """Sanitize a PAN-OS XML config/snapshot so it's safe to share or send to AI."""
    if level >= 2:
        raise click.ClickException(
            "Level 2 (structural anonymization) is not implemented yet. Use --level 1."
        )

    data = source.read_bytes()
    result = sanitize_bytes(data, level=level)

    if in_place:
        dest = source
    elif output is not None:
        dest = output
    else:
        dest = source.with_suffix(source.suffix + ".sanitized.xml")

    dest.write_bytes(result.xml)

    if result.count == 0:
        click.echo(
            f"panscrub: WARNING - 0 secrets redacted from {source.name}. "
            "This may mean the wrong file, an already-sanitized file, or a "
            "ruleset gap. Inspect before trusting the output.",
            err=True,
        )

    if report:
        click.echo(f"panscrub: redacted {result.count} secret element(s) -> {dest}", err=True)
        by_reason: dict[str, int] = {}
        for f in result.findings:
            by_reason[f.reason] = by_reason.get(f.reason, 0) + 1
        for reason, n in sorted(by_reason.items(), key=lambda kv: -kv[1]):
            click.echo(f"  {n:>4}  {reason}", err=True)

    if check:
        suspicions = audit_bytes(result.xml)
        if suspicions:
            click.echo(
                f"panscrub --check: {len(suspicions)} residual secret-looking "
                "value(s) found. Review before sharing:",
                err=True,
            )
            for s in suspicions:
                click.echo(f"  ! {s.reason}: {s.path}  [{s.snippet}]", err=True)
            raise SystemExit(2)
        click.echo("panscrub --check: clean - no residual secrets detected.", err=True)


if __name__ == "__main__":
    sys.exit(main())
