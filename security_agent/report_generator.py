"""Report generation: ``security_review.json`` and ``security_review.md``.

Reports are produced **only when the agent runs** (``write_reports`` is called by
``main.py``). Nothing in the repository is pre-generated.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from . import __analysis_method__, __title__, __version__
from .analyzer import (HUMAN_REVIEW_PENDING, SEVERITY_LEVELS, STATUS_ACTIONABLE, STATUS_FALSE_POSITIVE,
                       STATUS_UNCERTAIN, VALIDATION_LABELS, AnalysisResult)
from .pr_analyzer import ChangeSet
from .scanners import ScanSummary

REPORT_VERSION = "2.0"
JSON_NAME = "security_review.json"
MARKDOWN_NAME = "security_review.md"

STATIC_LIMITATIONS = [
    "This is an automated aid for human reviewers. Scanner alerts and the agent's decisions are NOT proof of a vulnerability; every finding needs human review.",
    f"Contextual validation is {__analysis_method__}: Python AST and regular-expression heuristics over the surrounding source code. No AI/LLM model was used.",
    "Only files changed in the diff are scanned, and only alerts on added/modified lines are reported. Vulnerabilities caused by unchanged code interacting with the change may be missed.",
    "Bandit analyzes Python files only; the bundled Semgrep rules target Python. Templates, JavaScript, configuration and dependencies (no pip-audit) are not analyzed in depth.",
    "Data-flow analysis is limited to a single function (agent) and a single file (Semgrep taint mode). Cross-file and cross-request flows are not tracked.",
    "Scanners read the files in the working tree. The head revision must be checked out for revision-based reviews.",
    "No dynamic testing is performed; exploitability is not demonstrated. Severity reflects potential impact, not proven risk.",
]


def _count_by(items: List[Dict], key_path) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        value = key_path(item)
        counts[value] = counts.get(value, 0) + 1
    return counts


def build_report(change_set: ChangeSet, scan: ScanSummary, analysis: AnalysisResult,
                 extra_warnings: Optional[List[str]] = None, generated_at: Optional[str] = None) -> Dict:
    """Assemble the complete report as a plain dictionary (JSON-serializable)."""
    findings = [f.to_dict() for f in analysis.findings]
    scanners = [run.to_dict() for run in scan.runs]
    has_scannable_files = bool(change_set.scannable_files())
    scan_complete = scan.all_succeeded
    scan_status = "not_applicable" if not has_scannable_files else ("complete" if scan_complete else "incomplete")
    warnings = list(change_set.warnings) + list(analysis.warnings) + list(extra_warnings or [])

    skipped = list(scan.skipped_files)
    for run in scan.runs:
        if not run.succeeded:
            skipped.append({"file": "(all changed files)", "scanner": run.name,
                            "reason": f"scanner status '{run.status}': {run.error or '; '.join(run.notes) or 'not run'}"})

    by_severity = {level: 0 for level in reversed(SEVERITY_LEVELS)}
    for finding in findings:
        by_severity[finding["severity"]] += 1
    return {
        "report_version": REPORT_VERSION,
        "generated_at": generated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "agent": {"name": __title__, "version": __version__, "analysis_method": __analysis_method__, "uses_llm": False},
        "review": change_set.to_dict() | {"human_review_required": True},
        "summary": {
            "changed_files": len(change_set.files),
            "scannable_files": len(change_set.scannable_files()),
            "raw_scanner_alerts": analysis.raw_alert_count,
            "alerts_outside_changed_lines": len(analysis.filtered_out),
            "findings_total": len(findings),
            "findings_by_severity": by_severity,
            "findings_by_validation_status": _count_by(findings, lambda f: f["validation"]["status"]),
            "suppressed_false_positives": len(analysis.suppressed),
            "scan_status": scan_status,
            "human_review_status": HUMAN_REVIEW_PENDING,
        },
        "changed_files": [f.to_dict() for f in change_set.files],
        "scanners": scanners,
        "skipped_analysis": skipped,
        "findings": findings,
        "false_positive_suppressions": list(analysis.suppressed),
        "invalid_false_positive_entries": list(analysis.invalid_false_positive_entries),
        "filtered_out_alerts": analysis.filtered_out[:200],
        "warnings": warnings,
        "limitations": list(STATIC_LIMITATIONS),
    }


def render_json(report: Dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


# --------------------------------------------------------------------------- markdown


def _cell(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def _fence(text: str) -> str:
    longest, run = 0, 0
    for ch in text:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    return "`" * max(3, longest + 1)


def _code_block(lines: List[Dict]) -> List[str]:
    rendered = []
    for item in lines:
        mark = ">" if item.get("flagged") else " "
        changed = "+" if item.get("changed") else " "
        rendered.append(f"{mark}{changed} {item['line']:>4} | {item['text']}")
    body = "\n".join(rendered)
    fence = _fence(body)
    return [f"{fence}text", body, fence]


def _finding_markdown(f: Dict) -> List[str]:
    span = f"{f['line_start']}" if f["line_start"] == f["line_end"] else f"{f['line_start']}-{f['line_end']}"
    out = [f"#### {f['id']} - {f['title']}", ""]
    out += ["| Field | Value |", "|---|---|",
            f"| Finding ID | {f['id']} (fingerprint `{f['fingerprint']}`) |",
            f"| File : lines | `{_cell(f['file'])}` : {span} |",
            f"| Severity | **{f['severity']}** |",
            f"| Confidence | **{f['confidence']}** |",
            f"| Category | {_cell(f['category'])}" + (f" ({', '.join(f['cwe'])})" if f["cwe"] else "") + " |",
            f"| STRIDE | {_cell(', '.join(s['category'] for s in f['stride']))} |",
            f"| Validation status | {_cell(f['validation']['label'])} |",
            f"| Human-review status | {_cell(f['human_review']['status'])} |"]
    if f["related_findings"]:
        out.append(f"| Related findings | {', '.join(f['related_findings'])} |")
    out += ["", "**Explanation:** " + f["explanation"], "",
            "**Validation decision:** " + f["validation"]["explanation"], ""]
    out.append("Validation checks performed:")
    out += [f"- {check}" for check in f["validation"]["checks"]] or ["- (none)"]
    out += ["", f"**Severity rationale:** {f['severity_rationale']}", "", f"**Confidence rationale:** {f['confidence_rationale']}", "",
            "**STRIDE mapping and reasoning:**"]
    out += [f"- **{s['category']}** - {s['reason']}" for s in f["stride"]]
    out += ["", "**Evidence - scanner alerts:**", "", "| Scanner | Rule | Reported severity | Reported confidence | Line | Signature |", "|---|---|---|---|---|---|"]
    for a in f["evidence"]["scanner_alerts"]:
        out.append(f"| {a['scanner']} | {_cell(a['rule_id'])} | {a['severity']} | {a['confidence']} | {a['line']} | `{a.get('signature') or 'n/a'}` |")
    if f["evidence"]["code_context"]:
        out += ["", "**Evidence - code context** (`>` flagged line, `+` line changed in this review):", ""]
        out += _code_block(f["evidence"]["code_context"])
    out += ["", "**Potential impact:** " + f["potential_impact"], "", "**Recommended remediation:** " + f["recommended_remediation"], "",
            "- [ ] Reviewed by a human  - Decision: ______  - Reviewer: ______", ""]
    return out


def render_markdown(report: Dict) -> str:
    s, review = report["summary"], report["review"]
    out: List[str] = [f"# Security Review Report", "",
                      "> **Automated aid - not a verdict.** Every item below needs human review and approval. "
                      "The agent never modifies, commits or merges code.", "",
                      f"*Generated:* {report['generated_at']}  |  *Agent:* {report['agent']['name']} v{report['agent']['version']}  |  "
                      f"*Analysis method:* {report['agent']['analysis_method']}", "",
                      "## 1. Review information", "",
                      "| Item | Value |", "|---|---|",
                      f"| Mode | {_cell(review['mode'])} |", f"| Description | {_cell(review['description'])} |",
                      f"| Base | {_cell(review.get('base'))} {('(' + review['base_sha'][:12] + ')') if review.get('base_sha') else ''} |",
                      f"| Head | {_cell(review.get('head'))} {('(' + review['head_sha'][:12] + ')') if review.get('head_sha') else ''} |",
                      f"| Scan status | **{s['scan_status']}** |", f"| Human-review status | {s['human_review_status']} |", "",
                      "## 2. Summary", "",
                      f"- Changed files: {s['changed_files']} (scannable: {s['scannable_files']})",
                      f"- Raw scanner alerts: {s['raw_scanner_alerts']} (outside changed lines, ignored: {s['alerts_outside_changed_lines']})",
                      f"- Findings after correlation: **{s['findings_total']}**",
                      f"- Suppressed by approved false positives: {s['suppressed_false_positives']}", ""]
    out += ["| Severity | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in s["findings_by_severity"].items()] + [""]
    if s["scan_status"] == "incomplete":
        out += ["> **Warning: the scan is INCOMPLETE.** At least one scanner did not finish. Absence of findings does not mean the code is safe. See section 4.", ""]

    out += ["## 3. Changed files and changed lines", ""]
    if report["changed_files"]:
        out += ["| File | Status | Changed lines |", "|---|---|---|"]
        for cf in report["changed_files"]:
            name = cf["path"] + (f" (from {cf['old_path']})" if cf.get("old_path") else "")
            ranges = ", ".join(cf["changed_line_ranges"]) or ("-" if cf["status"] != "deleted" else "(deleted)")
            out.append(f"| `{_cell(name)}` | {cf['status']}{' (binary)' if cf['is_binary'] else ''} | {_cell(ranges)} |")
    else:
        out.append("No changed files were detected.")
    out += ["", "## 4. Scanner execution", "", "| Scanner | Status | Version | Exit code | Raw alerts | Files scanned | Duration (s) |", "|---|---|---|---|---|---|---|"]
    for sc in report["scanners"]:
        out.append(f"| {sc['name']} | **{sc['status']}** | {_cell(sc['version'] or 'n/a')} | {_cell(sc['exit_code'])} | {sc['raw_alert_count']} | {sc['files_scanned_count']} | {sc['duration_seconds']} |")
    for sc in report["scanners"]:
        if sc["error"]:
            out.append(f"\n- **{sc['name']} error:** {sc['error']}")
        for note in sc["notes"]:
            out.append(f"- {sc['name']}: {note}")
    if s["scan_status"] == "not_applicable":
        out.append("No applicable changed files remained after exclusions; no security scanners were required.")
    out.append("")

    findings = report["findings"]
    groups = [(STATUS_ACTIONABLE, "Likely actionable"), (STATUS_UNCERTAIN, "Uncertain - needs investigation"),
              (STATUS_FALSE_POSITIVE, "Likely false positives (listed for transparency)")]
    out += ["## 5. Findings", ""]
    if not findings:
        out += ["No findings on changed lines." + (" (Scan was incomplete - see section 4.)" if s["scan_status"] == "incomplete" else ""), ""]
    for status, title in groups:
        subset = [f for f in findings if f["validation"]["status"] == status]
        if subset:
            out += [f"### {title} ({len(subset)})", ""]
            for f in subset:
                out += _finding_markdown(f)

    out += ["## 6. False-positive suppressions", ""]
    if report["false_positive_suppressions"]:
        out += ["| FP id | Scanner | Rule | File:line | Reason | Approved by | Approved on |", "|---|---|---|---|---|---|---|"]
        for sup in report["false_positive_suppressions"]:
            out.append(f"| {_cell(sup['false_positive_id'])} | {sup['scanner']} | {_cell(sup['rule_id'])} | `{_cell(sup['file'])}`:{sup['line']} | {_cell(sup['reason'])} | {_cell(sup['approved_by'])} | {_cell(sup['approved_on'])} |")
    else:
        out.append("No alerts were suppressed.")
    for bad in report["invalid_false_positive_entries"]:
        out.append(f"\n- Ignored invalid false-positive entry: {_cell(bad['problem'])}")
    out.append("")

    out += ["## 7. Scanner failures and skipped analysis", ""]
    if report["skipped_analysis"]:
        out += ["| File | Scanner | Reason |", "|---|---|---|"]
        out += [f"| `{_cell(item['file'])}` | {item['scanner']} | {_cell(item['reason'])} |" for item in report["skipped_analysis"]]
    else:
        out.append("Nothing was skipped.")
    out.append("")
    if report["warnings"]:
        out += ["### Warnings", ""] + [f"- {w}" for w in report["warnings"]] + [""]
    out += ["## 8. Limitations", ""] + [f"- {item}" for item in report["limitations"]] + [""]
    return "\n".join(out)


def write_reports(report: Dict, output_dir: Path) -> Dict[str, Path]:
    """Write both reports into ``output_dir`` (created if necessary)."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / JSON_NAME
    md_path = output_dir / MARKDOWN_NAME
    json_text = render_json(report)
    json.loads(json_text)  # sanity check: never write invalid JSON
    json_path.write_text(json_text, encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": md_path}
