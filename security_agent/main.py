"""Command line entry point / orchestrator.

Examples
--------
    python -m security_agent.main --base origin/main --head HEAD     # PR-style review
    python -m security_agent.main --local                            # uncommitted work
    git diff main...feature > pr.diff && python -m security_agent.main --diff-file pr.diff

Exit codes: 0 ok | 1 findings at/above --fail-on | 2 fatal error | 3 no scanner could run.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __title__, __version__
from .analyzer import (SEVERITY_LEVELS, STATUS_FALSE_POSITIVE, AnalysisResult, FalsePositiveStore, SecurityAnalyzer)
from .pr_analyzer import (ChangeSet, GitError, analyze_diff_text, analyze_local, analyze_revisions, current_head_sha)
from .report_generator import build_report, write_reports
from .scanners import DEFAULT_SEMGREP_CONFIG, DEFAULT_TIMEOUT, ScanSummary, default_runner, find_executable, run_all_scanners

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "security_reports"
DEFAULT_FP_FILE = PACKAGE_ROOT / "false_positives.json"

EXIT_OK, EXIT_THRESHOLD, EXIT_FATAL, EXIT_NO_SCAN, EXIT_INCOMPLETE = 0, 1, 2, 3, 4


class ReviewError(RuntimeError):
    """A problem that makes the review impossible (bad arguments, git failure)."""


def load_env_file(path: Path) -> None:
    """Tiny .env reader (KEY=VALUE). Existing environment variables win."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security_agent", description=f"{__title__} v{__version__} - local, human-in-the-loop security review of Git changes.")
    source = parser.add_argument_group("what to review (choose one)")
    source.add_argument("--base", help="Base revision (e.g. origin/main). Reviews BASE...HEAD like a pull request.")
    source.add_argument("--head", default="HEAD", help="Head revision (default: HEAD).")
    source.add_argument("--local", action="store_true", help="Review uncommitted changes (staged + unstaged + untracked) against HEAD.")
    source.add_argument("--diff-file", help="Review a unified diff file ('-' reads stdin).")
    parser.add_argument("--repo", default=".", help="Path to the Git repository / project root to review (default: current directory).")
    parser.add_argument("--output-dir", default=os.environ.get("SECURITY_AGENT_OUTPUT_DIR"),
                        help=f"Where to write the reports (default: {DEFAULT_OUTPUT_DIR}).")
    parser.add_argument("--false-positives", default=os.environ.get("SECURITY_AGENT_FALSE_POSITIVES"),
                        help="Path to false_positives.json (default: the file inside the package).")
    parser.add_argument("--semgrep-config", default=os.environ.get("SECURITY_AGENT_SEMGREP_CONFIG"),
                        help="Semgrep rules file/config (default: bundled offline rules).")
    parser.add_argument("--timeout", type=int, default=int(os.environ.get("SECURITY_AGENT_TIMEOUT", DEFAULT_TIMEOUT)),
                        help=f"Seconds each scanner may run (default {DEFAULT_TIMEOUT}).")
    parser.add_argument("--fail-on", default=os.environ.get("SECURITY_AGENT_FAIL_ON", "none"),
                        choices=["none"] + [s.lower() for s in SEVERITY_LEVELS[1:]],
                        help="Exit with code 1 if a non-false-positive finding has at least this severity (default: none).")
    parser.add_argument("--no-untracked", action="store_true", help="With --local: ignore untracked files.")
    parser.add_argument("--exclude", action="append", default=[],
                        help="Exclude a changed path matching this glob (repeatable; e.g. security_agent/**).")
    parser.add_argument("--fail-on-incomplete", action="store_true",
                        help="Exit with code 4 when at least one scannable changed file exists but not all scanners completed.")
    return parser


def detect_changes(args, repo: Path) -> ChangeSet:
    chosen = [bool(args.base), bool(args.local), bool(args.diff_file)]
    if sum(chosen) != 1:
        raise ReviewError("Choose exactly one of --base, --local or --diff-file.")
    try:
        if args.base:
            change_set = analyze_revisions(repo, args.base, args.head)
            actual = current_head_sha(repo)
            if actual and change_set.head_sha and actual != change_set.head_sha:
                change_set.warnings.append(
                    f"Head revision {change_set.head_sha[:12]} is not checked out (HEAD is {actual[:12]}). Scanners read the working tree, "
                    "so results may not match the reviewed revision. Check out the head revision first.")
            return change_set
        if args.local:
            return analyze_local(repo, include_untracked=not args.no_untracked)
        if args.diff_file == "-":
            text, source = sys.stdin.read(), "stdin"
        else:
            text, source = Path(args.diff_file).read_text(encoding="utf-8", errors="replace"), args.diff_file
        change_set = analyze_diff_text(text, source)
        change_set.warnings.append("Diff-file mode: files are read from the working tree; make sure it matches the diff's head side.")
        return change_set
    except (GitError, OSError) as exc:
        raise ReviewError(str(exc)) from exc


def run_review(args, runner=default_runner, which=find_executable) -> Dict:
    """Execute the whole pipeline. Returns a dict with report, paths and exit code."""
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        raise ReviewError(f"Repository path does not exist: {repo}")

    change_set = detect_changes(args, repo)
    extra_warnings: List[str] = []

    # Exclusions are applied before scanners run, so agent implementation files
    # can live beside the application without being reviewed as application code.
    if args.exclude:
        patterns = [p.replace("\\\\", "/") for p in args.exclude]
        kept = []
        excluded = []
        for changed in change_set.files:
            path = changed.path.replace("\\\\", "/")
            if any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns):
                excluded.append(path)
            else:
                kept.append(changed)
        change_set.files = kept
        if excluded:
            extra_warnings.append("Excluded from application review by configuration: " + ", ".join(sorted(excluded)))

    scan: ScanSummary = run_all_scanners(change_set, repo, timeout=args.timeout, semgrep_config=args.semgrep_config,
                                         runner=runner, which=which)

    fp_path = Path(args.false_positives) if args.false_positives else DEFAULT_FP_FILE
    store, fp_warnings = FalsePositiveStore.load(fp_path)
    extra_warnings += fp_warnings

    try:
        analysis = SecurityAnalyzer(repo, change_set, store).analyze(scan.all_findings)
    except Exception as exc:  # keep going: report that analysis failed instead of crashing
        analysis = AnalysisResult(raw_alert_count=len(scan.all_findings))
        extra_warnings.append(f"Analysis failed unexpectedly ({type(exc).__name__}: {exc}). No findings could be validated; "
                              "raw scanner alerts were NOT turned into findings.")

    report = build_report(change_set, scan, analysis, extra_warnings)
    output_dir = Path(args.output_dir) if args.output_dir else DEFAULT_OUTPUT_DIR
    paths = write_reports(report, output_dir)

    exit_code = EXIT_OK
    if args.fail_on != "none":
        threshold = SEVERITY_LEVELS.index(args.fail_on.capitalize())
        if any(SEVERITY_LEVELS.index(f.severity) >= threshold and f.validation_status != STATUS_FALSE_POSITIVE
               for f in analysis.findings):
            exit_code = EXIT_THRESHOLD
    if change_set.scannable_files() and not scan.any_succeeded:
        exit_code = EXIT_NO_SCAN
    if args.fail_on_incomplete and change_set.scannable_files() and not scan.all_succeeded:
        exit_code = EXIT_INCOMPLETE
    return {"report": report, "paths": paths, "exit_code": exit_code, "analysis": analysis, "scan": scan}


def print_summary(outcome: Dict) -> None:
    report, paths = outcome["report"], outcome["paths"]
    s = report["summary"]
    print(f"\n=== {__title__} v{__version__} ===")
    print(f"Review: {report['review']['description']}")
    print(f"Changed files: {s['changed_files']} | scannable: {s['scannable_files']}")
    print("Scanners:")
    for run in report["scanners"]:
        extra = f" - {run['error']}" if run["error"] else ""
        print(f"  - {run['name']:8} {run['status']:14} alerts={run['raw_alert_count']}{extra}")
    print(f"Raw alerts: {s['raw_scanner_alerts']} | outside changed lines (ignored): {s['alerts_outside_changed_lines']} "
          f"| suppressed (approved FPs): {s['suppressed_false_positives']}")
    sev = ", ".join(f"{k}={v}" for k, v in s["findings_by_severity"].items() if v)
    print(f"Findings: {s['findings_total']}" + (f" ({sev})" if sev else ""))
    for finding in report["findings"]:
        print(f"  {finding['id']} [{finding['severity']}/{finding['confidence']}] {finding['title']} - "
              f"{finding['file']}:{finding['line_start']} ({finding['validation']['status']})")
    if s["scan_status"] != "complete":
        print("WARNING: scan is INCOMPLETE - some scanners did not finish; absence of findings is not proof of safety.")
    for warning in report["warnings"]:
        print(f"Warning: {warning}")
    print(f"Reports written to:\n  {paths['markdown']}\n  {paths['json']}")
    if outcome["exit_code"] == EXIT_INCOMPLETE:
        print("ERROR: scan incomplete; CI is configured to fail closed.")
    print("All findings require human review; the agent changed no source code.")


def main(argv: Optional[List[str]] = None) -> int:
    load_env_file(Path.cwd() / ".env")
    args = build_parser().parse_args(argv)
    try:
        outcome = run_review(args)
    except ReviewError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_FATAL
    except Exception as exc:  # last resort: never show a raw traceback to the user
        print(f"Unexpected error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FATAL
    print_summary(outcome)
    return outcome["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
