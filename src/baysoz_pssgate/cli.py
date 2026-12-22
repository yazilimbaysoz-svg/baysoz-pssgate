"""CLI entrypoint for baysoz-pssgate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __author__, __email__, __version__
from .analyzer import ScanResult, load_yaml_documents, scan_documents
from .policy import apply_policy, load_policy
from .report import render_json, render_sarif, render_text

PROFILES = ["privileged", "baseline", "restricted"]
FORMATS = ["text", "json", "sarif"]
FAIL_ON = ["none", "warning", "error"]
SEVERITY_RANK = {"note": 1, "warning": 2, "error": 3}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-pssgate",
        description=(
            "baysoz-pssgate — Offline Kubernetes Pod Security Standards conformance oracle. "
            f"Built by {__author__} <{__email__}>."
        ),
        epilog=(
            f"Baysöz Labs <{__email__}> | https://github.com/yazilimbaysoz-svg/baysoz-pssgate | "
            "Offline, deterministic, zero-telemetry."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"baysoz-pssgate {__version__} — Baysöz Labs <{__email__}>",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan Kubernetes YAML manifests against Pod Security Standards.",
        description=(
            "Evaluate Kubernetes Pod/PodTemplate manifests against PSS "
            "baseline/restricted profiles and emit deterministic CI gates. "
            f"Built by {__author__} <{__email__}>."
        ),
    )
    scan.add_argument("path", help="Path to a YAML file, directory, or '-' for stdin.")
    scan.add_argument(
        "--profile",
        choices=PROFILES,
        default="baseline",
        help="PSS profile to enforce (default: baseline).",
    )
    scan.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="Output format (default: text).",
    )
    scan.add_argument("--output", "-o", help="Write report to a file instead of stdout.")
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="error",
        help="Exit with code 2 when findings at or above this severity exist (default: error).",
    )
    scan.add_argument(
        "--policy",
        help="Path to a YAML policy file with ignore rules.",
    )
    return parser


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        files = [
            p
            for p in path.rglob("*")
            if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
        ]
        return sorted(files)
    raise FileNotFoundError(f"Path not found: {path}")


def _scan_path(target: str, profile: str) -> ScanResult:
    if target == "-":
        text = sys.stdin.read()
        docs = load_yaml_documents(text, "<stdin>")
        return scan_documents(docs, source="<stdin>", profile=profile)

    path = Path(target)
    files = _collect_files(path)
    merged = ScanResult(source=str(path), profile=profile)
    for f in files:
        text = f.read_text(encoding="utf-8")
        docs = load_yaml_documents(text, str(f))
        r = scan_documents(docs, source=str(f), profile=profile)
        # aggregate
        merged.objects_scanned += r.objects_scanned
        merged.pods_scanned += r.pods_scanned
        merged.errors.extend(r.errors)
        # Merge per-file results; source is carried on each finding for SARIF/JSON.
        for finding in r.findings:
            # annotate location with file origin for dir scans
            if path.is_dir():
                finding.location = f"{f.name}:{finding.location}"
            merged.findings.append(finding)
    merged.findings.sort(key=lambda x: x.sort_key())
    return merged


def _should_fail(findings: list, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = SEVERITY_RANK[fail_on]
    return any(SEVERITY_RANK.get(f.severity, 0) >= threshold for f in findings)


def _render(result: ScanResult, fmt: str, suppressed: list) -> str:
    if fmt == "json":
        return render_json(result, suppressed=suppressed)
    if fmt == "sarif":
        return render_sarif(result)
    return render_text(result, suppressed=suppressed)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        if args.profile == "privileged":
            # privileged profile means no enforcement; still scan/parse for validity
            pass
        try:
            ignores = []
            if args.policy:
                policy_text = Path(args.policy).read_text(encoding="utf-8")
                ignores = load_policy(policy_text, args.policy)
            result = _scan_path(args.path, args.profile)
        except (FileNotFoundError, ValueError, OSError) as e:
            print(f"baysoz-pssgate: error: {e}", file=sys.stderr)
            return 1

        suppressed: list = []
        if ignores:
            kept, suppressed = apply_policy(result.findings, ignores)
            result.findings = kept

        report = _render(result, args.format, suppressed)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as e:
                print(f"baysoz-pssgate: error: cannot write output: {e}", file=sys.stderr)
                return 1
        else:
            sys.stdout.write(report)

        if result.errors:
            return 1
        if _should_fail(result.findings, args.fail_on):
            return 2
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
