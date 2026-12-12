import json

from security_agent.analyzer import AnalysisResult, Finding, SecurityAnalyzer
from security_agent.pr_analyzer import ChangedFile, ChangeSet
from security_agent.report_generator import (JSON_NAME, MARKDOWN_NAME, build_report, render_json, render_markdown,
                                             write_reports)
from security_agent.scanners import RawFinding, ScannerRun, ScanSummary, STATUS_COMPLETED, STATUS_NOT_INSTALLED

SOURCE = "import os\nfrom flask import request\n\ndef run():\n    os.system('ls ' + request.args.get('d | x'))\n"


def make_inputs(tmp_path, bandit_ok=True):
    (tmp_path / "app.py").write_text(SOURCE)
    cs = ChangeSet(files=[ChangedFile(path="app.py", status="added", added_lines=[1, 2, 3, 4, 5]),
                          ChangedFile(path="old.py", status="deleted")],
                   mode="revisions", description="Git revisions main...feat", base="main", head="feat",
                   base_sha="a" * 40, head_sha="b" * 40)
    alert = RawFinding(scanner="semgrep", rule_id="cr-command-injection-shell", title="t", message="shell command",
                       file="app.py", line=5, end_line=5, severity="high", confidence="high", cwe=["CWE-78"])
    bandit = ScannerRun(name="bandit", status=STATUS_COMPLETED if bandit_ok else STATUS_NOT_INSTALLED,
                        error=None if bandit_ok else "Bandit is not installed (pip install bandit).")
    semgrep = ScannerRun(name="semgrep", status=STATUS_COMPLETED, findings=[alert], files_scanned=["app.py"])
    scan = ScanSummary(runs=[bandit, semgrep], skipped_files=[{"file": "old.py", "scanner": "all", "reason": "file was deleted in this change"}])
    analysis = SecurityAnalyzer(tmp_path, cs).analyze(scan.all_findings)
    return cs, scan, analysis


def test_json_report_is_valid_and_complete(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path)
    report = build_report(cs, scan, analysis, ["extra warning"])
    data = json.loads(render_json(report))
    assert data["agent"]["uses_llm"] is False
    assert data["review"]["base_sha"] == "a" * 40
    assert {s["name"] for s in data["scanners"]} == {"bandit", "semgrep"}
    assert data["summary"]["scan_status"] == "complete" and data["summary"]["findings_total"] == 1
    f = data["findings"][0]
    for key in ("id", "file", "line_start", "severity", "confidence", "stride", "evidence", "potential_impact",
                "recommended_remediation", "validation", "human_review", "related_findings"):
        assert key in f
    assert f["human_review"]["status"] == "Pending human review"
    assert data["changed_files"][0]["changed_line_ranges"] == ["1-5"]
    assert data["limitations"] and "extra warning" in data["warnings"]


def test_markdown_report_contents(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path)
    md = render_markdown(build_report(cs, scan, analysis))
    for expected in ("# Security Review Report", "SR-001", "Severity", "Confidence", "STRIDE", "Evidence",
                     "Potential impact", "Recommended remediation", "Human-review status", "Limitations",
                     "False-positive suppressions", "Scanner execution", "app.py", "old.py", "no LLM"):
        assert expected in md, expected
    assert "Pending human review" in md


def test_markdown_escapes_pipes_in_tables(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path)
    cs.files[0].path = "weird|name.py"
    md = render_markdown(build_report(cs, scan, analysis))
    assert "weird\\|name.py" in md


def test_incomplete_scan_is_reported_clearly(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path, bandit_ok=False)
    report = build_report(cs, scan, analysis)
    assert report["summary"]["scan_status"] == "incomplete"
    assert any(item["scanner"] == "bandit" and "not_installed" in item["reason"] for item in report["skipped_analysis"])
    md = render_markdown(report)
    assert "INCOMPLETE" in md and "not_installed" in md


def test_no_findings_report(tmp_path):
    cs = ChangeSet(files=[], description="empty")
    report = build_report(cs, ScanSummary(), AnalysisResult())
    md = render_markdown(report)
    assert "No findings" in md and json.loads(render_json(report))["findings"] == []
    assert report["summary"]["scan_status"] == "not_applicable"  # no changed files: no scan was required


def test_write_reports_creates_both_files(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path)
    out = tmp_path / "reports" / "nested"
    paths = write_reports(build_report(cs, scan, analysis), out)
    assert sorted(p.name for p in out.iterdir()) == sorted([JSON_NAME, MARKDOWN_NAME])
    assert json.loads(paths["json"].read_text())["findings"]
    assert paths["markdown"].read_text().startswith("# Security Review Report")


def test_suppressions_appear_in_report(tmp_path):
    cs, scan, analysis = make_inputs(tmp_path)
    analysis.suppressed.append({"false_positive_id": "FP-001", "scanner": "bandit", "rule_id": "B608", "file": "app.py",
                                "line": 3, "signature": "abc", "reason": "constant", "approved_by": "alice",
                                "approved_on": "2026-01-01", "review_reference": ""})
    report = build_report(cs, scan, analysis)
    assert report["summary"]["suppressed_false_positives"] == 1
    md = render_markdown(report)
    assert "FP-001" in md and "alice" in md
