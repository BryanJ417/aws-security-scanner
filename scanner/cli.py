"""CLI entry point for the AWS Security Configuration Scanner.

Usage examples
--------------
    python -m scanner.cli --input policy.json
    python -m scanner.cli --input template.yaml --format json --severity CRITICAL,HIGH
    python -m scanner.cli --input sg-rules.json --deep-scan --output report.json
    cat cloudtrail.json | python -m scanner.cli --format text
"""

from __future__ import annotations

import argparse
import io
import sys
from typing import List, Optional

# Ensure UTF-8 output on Windows (avoids cp1252 encoding errors)
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from scanner import __version__
from scanner.loader import load
from scanner.report import Finding, render_json, render_text
from scanner.detectors import get_all_checks


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="aws-scanner",
        description=(
            "AWS Security Configuration Scanner — "
            "analyze AWS configs for misconfigurations and output prioritized remediation reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  aws-scanner --input policy.json
  aws-scanner --input template.yaml --format json --severity CRITICAL,HIGH
  aws-scanner --input sg-rules.json --deep-scan --output report.json
  cat cloudtrail.json | aws-scanner --format text
        """,
    )

    parser.add_argument(
        "--input", "-i",
        metavar="FILE",
        help="Path to config file to scan (JSON, YAML, HCL, or plaintext). "
             "Reads from stdin if omitted.",
    )
    parser.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--severity", "-s",
        metavar="LEVELS",
        help="Comma-separated severity filter, e.g. CRITICAL,HIGH",
    )
    parser.add_argument(
        "--deep-scan",
        action="store_true",
        help="Enable attack path analysis: privilege escalation chains, "
             "cross-service exploit scenarios.",
    )
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Write report to file instead of stdout.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="(Not yet implemented) Perform live AWS API scanning via boto3.",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"aws-scanner {__version__}",
    )

    return parser.parse_args(argv)


def _parse_severity_filter(raw: Optional[str]) -> Optional[List[str]]:
    if not raw:
        return None
    levels = [s.strip().upper() for s in raw.split(",") if s.strip()]
    valid = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    unknown = set(levels) - valid
    if unknown:
        print(
            f"[!] Warning: unknown severity level(s): {', '.join(sorted(unknown))}. "
            f"Valid values: {', '.join(sorted(valid))}",
            file=sys.stderr,
        )
    return [l for l in levels if l in valid] or None


def run(argv: Optional[List[str]] = None) -> int:
    """Entry point. Returns exit code."""
    args = _parse_args(argv)

    if args.live:
        print("[!] --live flag is not yet implemented. Pass a config file with --input.", file=sys.stderr)
        return 1

    # ── load input ────────────────────────────────────────────────────────────
    try:
        data = load(args.input)
    except FileNotFoundError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    if "_raw" in data and len(data) == 1:
        print(
            "[!] Warning: input could not be parsed as JSON, YAML, or HCL. "
            "Detectors may produce no results.",
            file=sys.stderr,
        )

    # ── run detectors ─────────────────────────────────────────────────────────
    findings: List[Finding] = []
    for check_fn in get_all_checks():
        try:
            results = check_fn(data, deep_scan=args.deep_scan)
            if results:
                findings.extend(results)
        except Exception as exc:  # never let one detector crash the whole scan
            print(
                f"[!] Detector '{check_fn.__name__}' raised an error and was skipped: {exc}",
                file=sys.stderr,
            )

    # ── render output ─────────────────────────────────────────────────────────
    severity_filter = _parse_severity_filter(args.severity)

    if args.format == "json":
        report = render_json(findings, severity_filter)
    else:
        report = render_text(findings, severity_filter)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report)
            print(f"[+] Report written to: {args.output}", file=sys.stderr)
        except OSError as exc:
            print(f"[!] Could not write output file: {exc}", file=sys.stderr)
            return 1
    else:
        print(report)

    # Exit code: 1 if any CRITICAL or HIGH finding, 0 otherwise
    critical_high = sum(
        1 for f in findings
        if f.severity in ("CRITICAL", "HIGH")
        and (not severity_filter or f.severity in severity_filter)
    )
    return 1 if critical_high > 0 else 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
