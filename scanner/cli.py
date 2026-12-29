"""CLI entry point for the AWS Security Configuration Scanner.

Usage examples
--------------
    python -m scanner.cli --input policy.json
    python -m scanner.cli --input template.yaml --format json --severity CRITICAL,HIGH
    python -m scanner.cli --input sg-rules.json --deep-scan --format json --output report.json
    aws cloudtrail describe-trails | python -m scanner.cli

Exit codes
----------
    0  no CRITICAL or HIGH findings
    1  at least one CRITICAL or HIGH finding (after --severity, if given)
    2  the scan could not be completed: bad arguments, unreadable or unsupported input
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
from scanner.normalize import is_supported
from scanner.report import SEVERITY_ORDER, Finding, render_json, render_text
from scanner.detectors import get_all_checks


def _parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.cli",
        description=(
            "AWS Security Configuration Scanner — "
            "analyze AWS configs for misconfigurations and output prioritized remediation reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m scanner.cli --input policy.json
  python -m scanner.cli --input template.yaml --format json --severity CRITICAL,HIGH
  python -m scanner.cli --input sg-rules.json --deep-scan --format json --output report.json
  aws cloudtrail describe-trails | python -m scanner.cli

Exit codes: 0 = no CRITICAL/HIGH findings, 1 = CRITICAL/HIGH findings, 2 = scan not completed
        """,
    )

    parser.add_argument(
        "--input", "-i",
        metavar="FILE",
        help="Path to config file to scan (JSON, YAML or Terraform HCL). "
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
        "--version", "-v",
        action="version",
        version=f"aws-scanner {__version__}",
    )

    return parser.parse_args(argv)


def _parse_severity_filter(raw: Optional[str]) -> Optional[List[str]]:
    if raw is None:
        return None
    levels = [s.strip().upper() for s in raw.split(",") if s.strip()]
    unknown = sorted(set(levels) - set(SEVERITY_ORDER))
    if unknown or not levels:
        raise ValueError(
            f"Invalid --severity value: {', '.join(unknown) or '(empty)'}. "
            f"Valid values: {', '.join(SEVERITY_ORDER)}"
        )
    return levels


def _error(message: object) -> int:
    print(f"[!] {message}", file=sys.stderr)
    return 2


def run(argv: Optional[List[str]] = None) -> int:
    """Entry point. Returns exit code."""
    args = _parse_args(argv)

    # ── load input ────────────────────────────────────────────────────────────
    try:
        severity_filter = _parse_severity_filter(args.severity)
        data = load(args.input)
    except (OSError, ValueError) as exc:
        return _error(exc)

    for warning in data.pop("_warnings", []):
        print(f"[!] Warning: {warning}", file=sys.stderr)

    # ── run detectors ─────────────────────────────────────────────────────────
    findings: List[Finding] = []
    detector_failed = False
    for check_fn in get_all_checks():
        try:
            results = check_fn(data, deep_scan=args.deep_scan)
            if results:
                findings.extend(results)
        except Exception as exc:  # never let one detector crash the whole scan
            detector_failed = True
            print(
                f"[!] Detector '{check_fn.__name__}' raised an error and was skipped: {exc}",
                file=sys.stderr,
            )

    if not findings and not is_supported(data):
        return _error("Nothing in this input is covered by a detector, so no checks were run. "
                      "See 'Supported Input Types' in the README.")

    # ── render output ─────────────────────────────────────────────────────────
    if args.format == "json":
        report = render_json(findings, severity_filter)
    else:
        report = render_text(findings, severity_filter, color=not args.output and sys.stdout.isatty())

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report)
            print(f"[+] Report written to: {args.output}", file=sys.stderr)
        except OSError as exc:
            return _error(f"Could not write output file: {exc}")
    else:
        print(report)

    critical_high = sum(
        1 for f in findings
        if f.severity in ("CRITICAL", "HIGH")
        and (not severity_filter or f.severity in severity_filter)
    )
    if critical_high:
        return 1
    return 2 if detector_failed else 0


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
