import json
from pathlib import Path

import pytest

from security_agent.analyzer import (STATUS_ACTIONABLE, STATUS_FALSE_POSITIVE, STATUS_UNCERTAIN, FalsePositiveStore,
                                     SecurityAnalyzer, classify_category, compute_confidence, compute_severity,
                                     compute_signature, correlate, filter_to_changed_lines)
from security_agent.pr_analyzer import ChangedFile, ChangeSet
from security_agent.scanners import RawFinding


def alert(scanner="bandit", rule="B608", file="app.py", line=1, end=None, severity="medium", confidence="medium",
          cwe=None, hint=None, trace=False, message="msg"):
    return RawFinding(scanner=scanner, rule_id=rule, title=rule, message=message, file=file, line=line,
                      end_line=end or line, severity=severity, confidence=confidence, cwe=cwe or [],
                      category_hint=hint, extra={"dataflow_trace": trace})


def project(tmp_path, source, path="app.py"):
    full = tmp_path / path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(source)
    n = len(source.splitlines())
    return ChangeSet(files=[ChangedFile(path=path, status="added", added_lines=list(range(1, n + 1)))])


# ---------------------------------------------------------------- filtering


def test_filter_keeps_only_changed_lines():
    cs = ChangeSet(files=[ChangedFile(path="a.py", status="modified", added_lines=[5, 6]),
                          ChangedFile(path="gone.py", status="deleted")])
    alerts = [alert(file="a.py", line=5), alert(file="a.py", line=1), alert(file="a.py", line=4, end=5),
              alert(file="other.py", line=1), alert(file="gone.py", line=1)]
    kept, dropped = filter_to_changed_lines(alerts, cs)
    assert [(a.file, a.line) for a in kept] == [("a.py", 5), ("a.py", 4)]
    reasons = {d[1] for d in dropped}
    assert "alert is on lines that were not changed" in reasons and "file is not part of the change" in reasons
    assert "file was deleted" in reasons


def test_analyzer_ignores_unchanged_code(tmp_path):
    src = "import os\n\n\ndef old(x):\n    os.system('ls ' + x)\n\n\ndef new(x):\n    os.system('ls ' + x)\n"
    (tmp_path / "app.py").write_text(src)
    cs = ChangeSet(files=[ChangedFile(path="app.py", status="modified", added_lines=[8, 9])])
    result = SecurityAnalyzer(tmp_path, cs).analyze([alert(rule="B605", line=5, cwe=["CWE-78"]), alert(rule="B605", line=9, cwe=["CWE-78"])])
    assert [f.line_start for f in result.findings] == [9]
    assert len(result.filtered_out) == 1


# ---------------------------------------------------------------- classification / normalization


def test_classification_sources():
    assert classify_category(alert(rule="B608")) == "sql_injection"
    assert classify_category(alert(scanner="semgrep", rule="x", hint="xss")) == "xss"
    assert classify_category(alert(scanner="semgrep", rule="custom", cwe=["CWE-22"])) == "path_traversal"
    assert classify_category(alert(scanner="semgrep", rule="foo.bar.sqli-thing")) == "sql_injection"
    assert classify_category(alert(scanner="semgrep", rule="unknown-rule", message="nothing")) == "other"


# ---------------------------------------------------------------- correlation


def test_correlate_merges_scanners_on_same_issue():
    items = [(alert(rule="B608", line=12), "sql_injection"),
             (alert(scanner="semgrep", rule="cr-sql", line=13), "sql_injection"),
             (alert(scanner="semgrep", rule="cr-sql", line=13), "sql_injection"),  # exact duplicate
             (alert(rule="B608", line=40), "sql_injection"),
             (alert(rule="B602", line=12), "command_injection")]
    groups = correlate(items)
    sizes = sorted((cat, len(members)) for cat, members in groups)
    assert sizes == [("command_injection", 1), ("sql_injection", 1), ("sql_injection", 2)]


def test_correlate_keeps_adjacent_statements_of_same_scanner_apart():
    items = [(alert(rule="B602", line=14), "command_injection"), (alert(rule="B602", line=15), "command_injection")]
    assert len(correlate(items)) == 2


# ---------------------------------------------------------------- contextual validation


SQL_SRC = '''import sqlite3
from flask import request

def search():
    name = request.args.get("name")
    db = sqlite3.connect("x.db")
    db.execute(f"SELECT * FROM t WHERE n = '{name}'")

def static_query(db):
    db.execute("SELECT * FROM t")

def cast_only(db):
    user_id = 5
    db.execute(f"SELECT * FROM t WHERE id = {int(user_id)}")

def helper(db, q):
    db.execute("SELECT * FROM t WHERE n = '" + q + "'")
'''


def analyze_one(tmp_path, src, a, path="app.py"):
    cs = project(tmp_path, src, path)
    res = SecurityAnalyzer(tmp_path, cs).analyze([a])
    assert len(res.findings) == 1
    return res.findings[0]


def test_sql_with_request_input_is_actionable(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=7, cwe=["CWE-89"]))
    assert f.validation_status == STATUS_ACTIONABLE and f.severity == "High"
    assert any("name" in c for c in f.validation_checks)


def test_sql_constant_query_is_likely_false_positive(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=10, cwe=["CWE-89"]))
    assert f.validation_status == STATUS_FALSE_POSITIVE and f.severity == "Informational" and f.confidence == "Low"


def test_sql_int_cast_only_is_false_positive(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=14, cwe=["CWE-89"]))
    assert f.validation_status == STATUS_FALSE_POSITIVE


def test_sql_dynamic_without_known_input_is_uncertain(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=17, cwe=["CWE-89"]))
    assert f.validation_status == STATUS_UNCERTAIN and f.severity == "Medium"  # lowered from High
    assert f.confidence in ("Low", "Medium")


def test_sanitizer_makes_result_uncertain(tmp_path):
    src = ("import os\nfrom flask import request\nfrom werkzeug.utils import secure_filename\n\n"
           "def download():\n    name = secure_filename(request.args.get('f'))\n    return open(os.path.join('/data', name))\n")
    f = analyze_one(tmp_path, src, alert(scanner="semgrep", rule="x", hint="path_traversal", line=7))
    assert f.validation_status == STATUS_UNCERTAIN
    assert any("secure_filename" in c for c in f.validation_checks)


def test_command_injection_constant_list_is_false_positive(tmp_path):
    src = "import subprocess\n\ndef run():\n    subprocess.run(['ls', '-l'])\n"
    f = analyze_one(tmp_path, src, alert(rule="B603", line=4))
    assert f.category == "subprocess_usage" and f.validation_status == STATUS_FALSE_POSITIVE


def test_test_files_are_false_positives(tmp_path):
    src = "SECRET = 'abcdefghij'\n"
    f = analyze_one(tmp_path, src, alert(rule="B105", file="tests/test_x.py", line=1, cwe=["CWE-259"]), path="tests/test_x.py")
    assert f.validation_status == STATUS_FALSE_POSITIVE


def test_hardcoded_flask_secret_actionable_and_label_false_positive(tmp_path):
    src = "app.secret_key = 'my-very-secret-value'\nPASSWORD_FIELD = 'password'\n"
    cs = project(tmp_path, src)
    res = SecurityAnalyzer(tmp_path, cs).analyze([alert(rule="B105", line=1), alert(rule="B105", line=2)])
    by_line = {f.line_start: f for f in res.findings}
    assert by_line[1].validation_status == STATUS_ACTIONABLE
    assert by_line[2].validation_status == STATUS_FALSE_POSITIVE


def test_debug_mode_and_weak_hash_context(tmp_path):
    src = ("import hashlib\n\ndef hash_password(p):\n    return hashlib.md5(p.encode()).hexdigest()\n\n"
           "def etag(data):\n    return hashlib.md5(data).hexdigest()\n\napp.run(debug=True)\n")
    cs = project(tmp_path, src)
    res = SecurityAnalyzer(tmp_path, cs).analyze([alert(rule="B324", line=4), alert(rule="B324", line=7), alert(rule="B201", line=9)])
    by_line = {f.line_start: f for f in res.findings}
    assert by_line[4].validation_status == STATUS_ACTIONABLE
    assert by_line[7].validation_status == STATUS_UNCERTAIN
    assert by_line[9].validation_status == STATUS_ACTIONABLE and by_line[9].category == "debug_mode"


def test_unreadable_source_gives_uncertain_not_confirmed(tmp_path):
    cs = ChangeSet(files=[ChangedFile(path="ghost.py", status="added", added_lines=[1])])
    res = SecurityAnalyzer(tmp_path, cs).analyze([alert(file="ghost.py", rule="B608", line=1)])
    assert res.findings[0].validation_status == STATUS_UNCERTAIN


def test_never_claims_confirmed(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=7, cwe=["CWE-89"]))
    assert f.human_review_status == "Pending human review"
    assert "confirmed" not in (f.validation_explanation + f.explanation).lower().replace("needs human confirmation", "")


# ---------------------------------------------------------------- STRIDE, severity, confidence


def test_stride_mapping_has_reasons(tmp_path):
    f = analyze_one(tmp_path, SQL_SRC, alert(line=7, cwe=["CWE-89"]))
    names = {s["category"] for s in f.stride}
    assert {"Tampering", "Information Disclosure", "Elevation of Privilege"} <= names
    assert all(len(s["reason"]) > 20 for s in f.stride)


def test_secret_maps_to_spoofing(tmp_path):
    f = analyze_one(tmp_path, "app.secret_key = 'abcdefghijkl'\n", alert(rule="B105", line=1))
    assert "Spoofing" in {s["category"] for s in f.stride}


def test_severity_rules():
    a = [alert()]
    assert compute_severity("command_injection", STATUS_ACTIONABLE, a)[0] == "Critical"
    assert compute_severity("sql_injection", STATUS_UNCERTAIN, a)[0] == "Medium"
    assert compute_severity("sql_injection", STATUS_FALSE_POSITIVE, a)[0] == "Informational"
    assert compute_severity("other", STATUS_UNCERTAIN, [alert(severity="high")])[0] == "High"


def test_confidence_rules():
    both = [alert(confidence="high"), alert(scanner="semgrep", confidence="high")]
    assert compute_confidence(STATUS_ACTIONABLE, both, True)[0] == "High"
    assert compute_confidence(STATUS_ACTIONABLE, [alert(confidence="medium")], True)[0] == "Medium"
    assert compute_confidence(STATUS_UNCERTAIN, both, False)[0] == "Medium"  # capped when uncertain
    assert compute_confidence(STATUS_UNCERTAIN, [alert(confidence="low")], False)[0] == "Low"
    assert compute_confidence(STATUS_FALSE_POSITIVE, both, True)[0] == "Low"


# ---------------------------------------------------------------- false positives


def fp_file(tmp_path, entries):
    path = tmp_path / "fp.json"
    path.write_text(json.dumps({"false_positives": entries}))
    return path


def valid_entry(sig, **over):
    entry = {"id": "FP-001", "scanner": "bandit", "rule_id": "B608", "file": "app.py", "signature": sig,
             "reason": "constant table name", "approved_by": "alice", "approved_on": "2026-01-01"}
    entry.update(over)
    return entry


def test_initial_false_positive_file_is_valid_json():
    path = Path(__file__).resolve().parent.parent / "security_agent" / "false_positives.json"
    data = json.loads(path.read_text())
    assert data["false_positives"] == [] and data["schema_version"] == 1
    store, warnings = FalsePositiveStore.load(path)
    assert store.entries == [] and warnings == []


def test_false_positive_matching_is_narrow(tmp_path):
    src = "def f(db, t):\n    db.execute(f'SELECT * FROM {t}')\n\ndef g(db, t):\n    db.execute(f'SELECT * FROM {t}')\n"
    cs = project(tmp_path, src)
    a1 = alert(line=2, cwe=["CWE-89"])
    sig = compute_signature("bandit", "B608", "app.py", "    db.execute(f'SELECT * FROM {t}')")
    store, _ = FalsePositiveStore.load(fp_file(tmp_path, [valid_entry(sig)]))
    res = SecurityAnalyzer(tmp_path, cs, store).analyze([a1, alert(line=5, cwe=["CWE-89"])])
    assert len(res.suppressed) == 2  # identical code line + same file + same rule: suppressed (documented behaviour)
    # a different rule on the same line is NOT suppressed
    res = SecurityAnalyzer(tmp_path, cs, store).analyze([alert(rule="B610", line=2)])
    assert len(res.suppressed) == 0 and len(res.findings) == 1
    # a different file is NOT suppressed
    cs2 = project(tmp_path, src, path="other.py")
    res = SecurityAnalyzer(tmp_path, cs2, store).analyze([alert(file="other.py", line=2)])
    assert len(res.suppressed) == 0
    # changed code changes the signature -> alert comes back
    (tmp_path / "app.py").write_text(src.replace("SELECT * FROM", "DELETE FROM"))
    res = SecurityAnalyzer(tmp_path, cs, store).analyze([alert(line=2)])
    assert len(res.suppressed) == 0 and len(res.findings) == 1


def test_suppression_is_recorded_with_approval_info(tmp_path):
    cs = project(tmp_path, "def f(db, t):\n    db.execute(f'x {t}')\n")
    sig = compute_signature("bandit", "B608", "app.py", "    db.execute(f'x {t}')")
    store, _ = FalsePositiveStore.load(fp_file(tmp_path, [valid_entry(sig)]))
    res = SecurityAnalyzer(tmp_path, cs, store).analyze([alert(line=2)])
    assert res.findings == [] and res.suppressed[0]["approved_by"] == "alice" and res.suppressed[0]["false_positive_id"] == "FP-001"


@pytest.mark.parametrize("bad", [
    {"approved_by": ""}, {"status": "pending"}, {"file": "*.py"}, {"signature": ""}, {"approved_on": ""},
])
def test_invalid_or_unapproved_entries_never_suppress(tmp_path, bad):
    cs = project(tmp_path, "def f(db, t):\n    db.execute(f'x {t}')\n")
    sig = compute_signature("bandit", "B608", "app.py", "    db.execute(f'x {t}')")
    store, _ = FalsePositiveStore.load(fp_file(tmp_path, [valid_entry(sig, **bad)]))
    assert store.entries == [] and len(store.invalid) == 1
    res = SecurityAnalyzer(tmp_path, cs, store).analyze([alert(line=2)])
    assert len(res.findings) == 1 and res.suppressed == []


def test_missing_or_broken_false_positive_file_is_handled(tmp_path):
    store, warnings = FalsePositiveStore.load(tmp_path / "nope.json")
    assert store.entries == [] and warnings
    broken = tmp_path / "broken.json"
    broken.write_text("{not json")
    store, warnings = FalsePositiveStore.load(broken)
    assert store.entries == [] and "could not be read" in warnings[0]


def test_analyzer_never_modifies_false_positive_file(tmp_path):
    cs = project(tmp_path, "def f(db, t):\n    db.execute(f'x {t}')\n")
    path = fp_file(tmp_path, [])
    before = path.read_bytes()
    store, _ = FalsePositiveStore.load(path)
    SecurityAnalyzer(tmp_path, cs, store).analyze([alert(line=2)])
    assert path.read_bytes() == before
