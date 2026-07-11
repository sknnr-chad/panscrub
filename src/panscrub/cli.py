"""panscrub command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from .anonymizer import anonymize_bytes, restore_text
from .auditor import audit_bytes
from .mapping import Mapping
from .sanitizer import sanitize_bytes


def _default_map_path(source: Path) -> Path:
    return source.with_suffix(source.suffix + ".panscrub-map.json")


@click.command()
@click.argument("source", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "-l",
    "--level",
    type=click.IntRange(1, 2),
    default=1,
    show_default=True,
    help="1: strip secrets (keys/hashes/PSKs). 2: also anonymize IPs/FQDNs/hostnames.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write output here. Defaults to <source>.sanitized.xml (or stdout for --restore).",
)
@click.option("--in-place", is_flag=True, help="Overwrite SOURCE in place.")
@click.option(
    "--map",
    "map_path",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Mapping file. Defaults to <source>.panscrub-map.json when sanitizing; "
    "required for --restore. SENSITIVE - it reverses anonymization; never share it.",
)
@click.option(
    "--restore",
    is_flag=True,
    help="Reverse mode: translate anonymized values in SOURCE back to real ones "
    "using --map. Useful for mapping AI advice back onto your real network.",
)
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
    map_path: Path | None,
    restore: bool,
    check: bool,
    report: bool,
) -> None:
    """Sanitize a PAN-OS XML config/snapshot so it's safe to share or send to AI."""
    if restore:
        if in_place:
            raise click.ClickException(
                "--restore does not support --in-place; use -o/--output or stdout."
            )
        _run_restore(source, output, map_path)
        return

    map_file = map_path or _default_map_path(source)

    data = source.read_bytes()
    result = sanitize_bytes(data, level=level)
    xml = result.xml

    anon = None
    if level >= 2:
        mapping = Mapping.load(map_file) if map_file.exists() else Mapping.new()
        anon = anonymize_bytes(xml, mapping)
        xml = anon.xml
        mapping.save(map_file)

    if in_place:
        dest = source
    elif output is not None:
        dest = output
    else:
        dest = source.with_suffix(source.suffix + ".sanitized.xml")
    dest.write_bytes(xml)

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
        if anon is not None:
            click.echo(
                f"panscrub: anonymized {anon.replacements} value(s) "
                f"({anon.mapping.total} unique) -> mapping saved to {map_file}",
                err=True,
            )
            click.echo(
                "  NOTE: the mapping file is sensitive - it reverses "
                "anonymization. Keep it private.",
                err=True,
            )

    if check:
        suspicions = audit_bytes(xml)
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


def _run_restore(source: Path, output: Path | None, map_path: Path | None) -> None:
    if map_path is None:
        raise click.ClickException("--restore requires --map <mapping file>.")
    if not map_path.exists():
        raise click.ClickException(f"mapping file not found: {map_path}")
    mapping = Mapping.load(map_path)
    restored = restore_text(source.read_text(), mapping)
    if output is not None:
        output.write_text(restored)
        click.echo(f"panscrub: restored -> {output}", err=True)
    else:
        click.echo(restored, nl=False)


if __name__ == "__main__":
    sys.exit(main())
