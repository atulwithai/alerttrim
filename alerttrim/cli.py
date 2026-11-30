"""CLI entry point for alerttrim."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from alerttrim.triage import format_markdown, parse_window_seconds, trim_alerts


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="alerttrim",
        description="Deduplicate noisy alert bursts and rank high-signal incidents.",
    )
    parser.add_argument(
        "--input",
        "-i",
        type=Path,
        default=None,
        help="Path to JSONL or JSON alert file (reads from stdin if omitted).",
    )
    parser.add_argument(
        "--window",
        "-w",
        type=str,
        default=None,
        help="Deduplication time window (e.g. 30s, 5m, 1h, 1d).",
    )
    parser.add_argument(
        "--top",
        "-n",
        type=int,
        default=None,
        help="Return only the top N ranked alert clusters.",
    )
    parser.add_argument(
        "--format",
        "-f",
        choices=("json", "md"),
        default="json",
        help="Output format (default: json).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    window_seconds = None
    if args.window:
        try:
            window_seconds = parse_window_seconds(args.window)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if args.input is not None:
        if not args.input.exists():
            print(f"error: input file not found: {args.input}", file=sys.stderr)
            return 2
        raw_text = args.input.read_text(encoding="utf-8")
    else:
        raw_text = sys.stdin.read()

    report = trim_alerts(raw_text, window_seconds=window_seconds, top=args.top)
    if args.format == "md":
        print(format_markdown(report))
    else:
        print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
