"""Command-line interface for sec-header-audit with safe atomic output."""

from __future__ import annotations

import argparse
import contextlib
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .auditor import audit_url
from .reporters import format_json, format_markdown, format_terminal


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        lstat_res = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(lstat_res.st_mode):
        return True
    file_attrs = getattr(lstat_res, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(file_attrs & reparse_flag)


def _atomic_write_text(output_path: Path, content: str, *, force: bool = False) -> None:
    if _is_reparse_or_symlink(output_path):
        raise ValueError(f"Refusing to write report to a symbolic link or reparse point: {output_path}")
    if output_path.exists() and not force:
        raise FileExistsError(f"Output file already exists: {output_path}. Use --force to overwrite.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not force:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
        try:
            fd = os.open(str(output_path), flags, 0o644)
        except FileExistsError as exc:
            raise FileExistsError(f"Output file already exists: {output_path}. Use --force to overwrite.") from exc
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        return

    fd, tmp_name = tempfile.mkstemp(prefix=".sec_report_", suffix=".tmp", dir=str(output_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_name, output_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sec-header-audit",
        description="Defensive HTTP security headers and TLS configuration auditor for authorized targets.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("url", help="Target URL to audit (e.g., https://example.com)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Per-operation network timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--format",
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Report output format (default: terminal)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write the report",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow overwriting an existing --output report file",
    )
    parser.add_argument(
        "--no-tls",
        action="store_true",
        help="Skip TLS handshake inspection",
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="Do not follow HTTP redirects",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification for authorized diagnostics on broken/self-signed certs",
    )
    parser.add_argument(
        "--block-private-ips",
        action="store_true",
        help="Best-effort defense-in-depth guard blocking non-public IPv4/IPv6/CGNAT targets",
    )
    parser.add_argument(
        "--fail-under",
        type=int,
        default=None,
        help="Exit with code 2 if the header score is below this threshold",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        with contextlib.suppress(OSError, ValueError):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.output is not None and _is_reparse_or_symlink(args.output):
            raise ValueError(f"Refusing to write report to a symbolic link or reparse point: {args.output}")
        if args.output is not None and args.output.exists() and not args.force:
            raise FileExistsError(f"Output file already exists: {args.output}. Use --force to overwrite.")

        report = audit_url(
            args.url,
            timeout=args.timeout,
            check_tls=not args.no_tls,
            allow_redirects=not args.no_redirects,
            insecure=args.insecure,
            block_private_ips=args.block_private_ips,
        )
    except (ValueError, ConnectionError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_terminal(report)

    if args.output is not None:
        try:
            _atomic_write_text(args.output, rendered, force=args.force)
        except OSError as exc:
            print(f"Error writing output file: {exc}", file=sys.stderr)
            return 1
    else:
        print(rendered)

    if args.fail_under is not None and report.score < args.fail_under:
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
