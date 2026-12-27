"""CLI entrypoint for medsbom-fda-gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .parser import parse_sbom
from .reporter import format_markdown, format_text, format_vex_json
from .risk_engine import evaluate_sbom


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="medsbom-gate",
        description="Validate FDA 524B SBOMs and prioritize medical-device CVEs by patient safety.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ev_cmd = sub.add_parser("evaluate", help="Evaluate an SBOM against vulnerability feed & device risk profile.")
    ev_cmd.add_argument("sbom", help="Path to CycloneDX or SPDX JSON SBOM.")
    ev_cmd.add_argument("--vulns", required=True, help="Path to offline CVE/KEV/EPSS JSON feed.")
    ev_cmd.add_argument("--device-profile", required=True, help="Path to ISO 14971 device exposure/severity profile JSON.")
    ev_cmd.add_argument("--min-completeness", type=int, default=85, help="Minimum NTIA/FDA SBOM completeness percentage.")
    ev_cmd.add_argument("--format", choices=["text", "json", "markdown", "vex"], default="text")
    ev_cmd.add_argument("--output", help="Write formatted output to file.")
    ev_cmd.add_argument("--fail-on-stop-ship", action="store_true", help="Exit non-zero if gate fails.")

    args = parser.parse_args(argv)
    if args.command == "evaluate":
        sbom = parse_sbom(args.sbom)
        ev = evaluate_sbom(
            sbom=sbom,
            vuln_feed_path=args.vulns,
            device_profile_path=args.device_profile,
            min_sbom_completeness=args.min_completeness,
        )
        if args.format == "markdown":
            rendered = format_markdown(ev)
        elif args.format == "json":
            rendered = json.dumps(ev.to_dict(), indent=2)
        elif args.format == "vex":
            rendered = format_vex_json(ev)
        else:
            rendered = format_text(ev)

        if args.output:
            out = Path(args.output)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            print(
                f"Wrote {args.format} report to {out} "
                f"(Completeness: {ev.sbom_completeness_pct}%, Stop-Ship: {ev.stop_ship_count}, Gate: {'PASS' if ev.gate_passed else 'FAIL'})"
            )
        else:
            print(rendered)

        if args.fail_on_stop_ship and not ev.gate_passed:
            print("ERROR: FDA 524B release gate failed.", file=sys.stderr)
            return 2
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
