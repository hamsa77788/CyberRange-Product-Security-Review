import json
import shutil
import subprocess
from pathlib import Path

import pytest

from security_agent import scanners
from security_agent.pr_analyzer import ChangedFile, ChangeSet
from security_agent.scanners import (STATUS_COMPLETED, STATUS_FAILED, STATUS_INVALID_OUTPUT, STATUS_NOT_INSTALLED,
                                     STATUS_PARTIAL, STATUS_SKIPPED, STATUS_TIMEOUT, parse_bandit_output,
                                     parse_semgrep_output, run_all_scanners, run_bandit, run_semgrep)

BANDIT_JSON = json.dumps({
    "errors": [{"filename": "bad.py", "reason": "syntax error while parsing AST from file"}],
    "results": [{
        "code": "10 db.execute(query)\n", "filename": "./app/routes.py", "issue_confidence": "MEDIUM",
        "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
        "issue_severity": "MEDIUM", "issue_text": "Possible SQL injection vector through string-based query construction.",
        "line_number": 10, "line_range": [10, 11], "test_id": "B608", "test_name": "hardcoded_sql_expressions",
    }],
})

SEMGREP_JSON = json.dumps({
    "version": "1.99.0",
    "errors": [],
    "results": [{
        "check_id": "home.user.project.security_agent.cr-sql-injection-formatted-query",
        "path": "app/routes.py", "start": {"line": 10}, "end": {"line": 11},
        "extra": {"message": "SQL built with formatting", "severity": "ERROR", "lines": "requires login",
                  "metadata": {"category": "sql_injection", "cwe": ["CWE-89: Improper Neutralization"], "confidence": "HIGH"},
                  "dataflow_trace": {"taint_source": []}},
    }],
})


def proc(stdout="", returncode=0, stderr=""):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def fake_which(_name):
    return "/usr/bin/fake"


def make_runner(result=None, exc=None):
    def runner(cmd, cwd, timeout):
        if exc:
            raise exc
        return result
    return runner


def test_parse_bandit_output_normalizes_fields():
    findings, errors = parse_bandit_output(BANDIT_JSON, Path("."))
    assert len(findings) == 1
    f = findings[0]
    assert (f.scanner, f.rule_id, f.file, f.line, f.end_line) == ("bandit", "B608", "app/routes.py", 10, 11)
    assert f.severity == "medium" and f.confidence == "medium" and f.cwe == ["CWE-89"]
    assert errors and "bad.py" in errors[0]


def test_parse_semgrep_output_normalizes_fields():
    findings, errors, version = parse_semgrep_output(SEMGREP_JSON, Path("."))
    f = findings[0]
    assert f.rule_id == "cr-sql-injection-formatted-query"  # path prefix stripped
    assert (f.file, f.line, f.end_line, f.severity, f.confidence) == ("app/routes.py", 10, 11, "high", "high")
    assert f.cwe == ["CWE-89"] and f.category_hint == "sql_injection"
    assert f.code == "" and f.extra["dataflow_trace"] is True  # "requires login" placeholder removed
    assert version == "1.99.0" and errors == []


@pytest.mark.parametrize("parser", [parse_bandit_output, parse_semgrep_output])
@pytest.mark.parametrize("text", ["not json", "[]", '{"no_results": 1}', ""])
def test_parsers_reject_invalid_output(parser, text):
    with pytest.raises(ValueError):
        parser(text)


def test_run_bandit_success_and_exit_code_one_is_ok(tmp_path):
    run = run_bandit(["app/routes.py"], tmp_path, runner=make_runner(proc(BANDIT_JSON, 1)), which=fake_which)
    assert run.status == STATUS_PARTIAL  # JSON contained a file error
    assert len(run.findings) == 1 and run.exit_code == 1
    clean = json.dumps({"errors": [], "results": []})
    run = run_bandit(["a.py"], tmp_path, runner=make_runner(proc(clean, 0)), which=fake_which)
    assert run.status == STATUS_COMPLETED and run.findings == []


def test_missing_scanner_is_reported_not_faked(tmp_path):
    run = run_bandit(["a.py"], tmp_path, which=lambda n: None)
    assert run.status == STATUS_NOT_INSTALLED and run.findings == [] and "not installed" in run.error
    run = run_semgrep(["a.py"], tmp_path, which=lambda n: None)
    assert run.status == STATUS_NOT_INSTALLED and not run.succeeded


def test_executable_vanishes_at_runtime(tmp_path):
    run = run_semgrep(["a.py"], tmp_path, runner=make_runner(exc=FileNotFoundError("x")), which=fake_which)
    assert run.status == STATUS_NOT_INSTALLED


def test_timeout_is_handled(tmp_path):
    exc = subprocess.TimeoutExpired(cmd="semgrep", timeout=5)
    run = run_semgrep(["a.py"], tmp_path, timeout=5, runner=make_runner(exc=exc), which=fake_which)
    assert run.status == STATUS_TIMEOUT and "5 seconds" in run.error


def test_execution_error_exit_code(tmp_path):
    run = run_bandit(["a.py"], tmp_path, runner=make_runner(proc("", 2, "boom")), which=fake_which)
    assert run.status == STATUS_FAILED and "boom" in run.error and run.exit_code == 2


def test_unexpected_exception_is_contained(tmp_path):
    run = run_bandit(["a.py"], tmp_path, runner=make_runner(exc=PermissionError("denied")), which=fake_which)
    assert run.status == STATUS_FAILED and "denied" in run.error


def test_invalid_json_output(tmp_path):
    run = run_semgrep(["a.py"], tmp_path, runner=make_runner(proc("<html>", 0)), which=fake_which)
    assert run.status == STATUS_INVALID_OUTPUT and run.findings == []


def test_no_python_files_skips_bandit(tmp_path):
    run = run_bandit(["page.html"], tmp_path, which=fake_which)
    assert run.status == STATUS_SKIPPED


def test_run_all_scanners_skips_deleted_binary_and_missing_files(tmp_path):
    (tmp_path / "ok.py").write_text("x = 1\n")
    (tmp_path / "readme.md").write_text("hi\n")
    cs = ChangeSet(files=[
        ChangedFile(path="ok.py", status="added", added_lines=[1]),
        ChangedFile(path="readme.md", status="added", added_lines=[1]),
        ChangedFile(path="gone.py", status="deleted"),
        ChangedFile(path="logo.png", status="modified", is_binary=True),
        ChangedFile(path="absent.py", status="modified", added_lines=[1]),
    ])
    seen = {}

    def runner(cmd, cwd, timeout):
        seen[cmd[0]] = cmd
        return proc(json.dumps({"errors": [], "results": []}))

    summary = run_all_scanners(cs, tmp_path, runner=runner, which=fake_which)
    reasons = {(s["file"], s["scanner"]) for s in summary.skipped_files}
    assert ("gone.py", "all") in reasons and ("logo.png", "all") in reasons and ("absent.py", "all") in reasons
    assert ("readme.md", "bandit") in reasons
    assert "gone.py" not in seen["/usr/bin/fake"] and summary.all_succeeded


requires_tools = pytest.mark.skipif(
    not (scanners.find_executable("bandit") and scanners.find_executable("semgrep")),
    reason="Bandit and Semgrep are not installed")


@requires_tools
def test_real_scanners_on_a_vulnerable_file(tmp_path):
    (tmp_path / "vuln.py").write_text(
        "import subprocess\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        "app.secret_key = 'abc123456'\n\n@app.route('/')\ndef index():\n"
        "    subprocess.run('ls ' + request.args.get('d'), shell=True)\n    return 'ok'\n")
    cs = ChangeSet(files=[ChangedFile(path="vuln.py", status="added", added_lines=list(range(1, 10)))])
    summary = run_all_scanners(cs, tmp_path)
    assert summary.all_succeeded, [r.to_dict() for r in summary.runs]
    assert {f.scanner for f in summary.all_findings} == {"bandit", "semgrep"}



def test_non_python_only_change_is_not_treated_as_bandit_failure(tmp_path):
    (tmp_path / "page.html").write_text("<h1>hello</h1>\\n")
    cs = ChangeSet(files=[ChangedFile(path="page.html", status="added", added_lines=[1])])

    def runner(cmd, cwd, timeout):
        return proc(json.dumps({"version": "1.0", "errors": [], "results": []}))

    summary = run_all_scanners(cs, tmp_path, runner=runner, which=fake_which)
    assert summary.runs[0].status == STATUS_SKIPPED  # Bandit is Python-only
    assert summary.runs[1].status == STATUS_COMPLETED
    assert summary.all_succeeded and summary.any_succeeded
