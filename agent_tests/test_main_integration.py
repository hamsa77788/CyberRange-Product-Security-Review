"""End-to-end tests of the orchestrator using mock scanner output and a real temporary git repo."""
import json
import subprocess

import pytest

from security_agent.main import (EXIT_FATAL, EXIT_INCOMPLETE, EXIT_NO_SCAN, EXIT_OK, EXIT_THRESHOLD, build_parser, main, run_review)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "T")
    (tmp_path / "app.py").write_text("import os\n\ndef old(x):\n    os.system('ls ' + x)\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    git(tmp_path, "checkout", "-q", "-b", "feat")
    (tmp_path / "app.py").write_text("import os\n\ndef old(x):\n    os.system('ls ' + x)\n\ndef new(x):\n    os.system('ls ' + x)\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "feat")
    return tmp_path


def semgrep_alert(line):
    return {"version": "1.0", "errors": [], "results": [{
        "check_id": "x.cr-command-injection-shell", "path": "app.py", "start": {"line": line}, "end": {"line": line},
        "extra": {"message": "shell", "severity": "ERROR", "lines": "requires login",
                  "metadata": {"category": "command_injection", "cwe": ["CWE-78"], "confidence": "HIGH"}}}]}


def mock_runner(cmd, cwd, timeout):
    # both old (line 4) and new (line 7) code are reported by the "scanner"; only line 7 is in the PR
    if "semgrep" in cmd[0]:
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"version": "1.0", "errors": [], "results": [
            semgrep_alert(4)["results"][0], semgrep_alert(7)["results"][0]]}), "")
    return subprocess.CompletedProcess(cmd, 0, json.dumps({"errors": [], "results": []}), "")


def args_for(repo, out, *extra):
    return build_parser().parse_args(["--repo", str(repo), "--output-dir", str(out), *extra])


def test_full_run_filters_to_pr_lines_and_writes_reports(repo, tmp_path):
    out = tmp_path / "out"
    outcome = run_review(args_for(repo, out, "--base", "main", "--head", "feat"), runner=mock_runner, which=lambda n: "/x/" + n)
    report = json.loads((out / "security_review.json").read_text())
    assert (out / "security_review.md").is_file()
    assert [f["line_start"] for f in report["findings"]] == [7]
    assert report["summary"]["alerts_outside_changed_lines"] == 1
    assert outcome["exit_code"] == EXIT_OK


def test_fail_on_threshold(repo, tmp_path):
    outcome = run_review(args_for(repo, tmp_path / "o", "--base", "main", "--head", "feat", "--fail-on", "high"),
                         runner=mock_runner, which=lambda n: "/x/" + n)
    assert outcome["exit_code"] == EXIT_THRESHOLD


def test_no_scanner_installed_still_reports_and_flags_incomplete(repo, tmp_path):
    out = tmp_path / "o"
    outcome = run_review(args_for(repo, out, "--base", "main", "--head", "feat"), which=lambda n: None)
    report = json.loads((out / "security_review.json").read_text())
    assert report["summary"]["scan_status"] == "incomplete" and report["findings"] == []
    assert outcome["exit_code"] == EXIT_NO_SCAN


def test_local_mode_and_source_files_untouched(repo, tmp_path):
    (repo / "app.py").write_text((repo / "app.py").read_text() + "\ndef newer(x):\n    os.system('ls ' + x)\n")
    before = (repo / "app.py").read_bytes()
    log_before = subprocess.run(["git", "-C", str(repo), "log", "--oneline"], capture_output=True, text=True).stdout
    run_review(args_for(repo, tmp_path / "o", "--local"), runner=mock_runner, which=lambda n: "/x/" + n)
    assert (repo / "app.py").read_bytes() == before  # agent never edits source
    assert subprocess.run(["git", "-C", str(repo), "log", "--oneline"], capture_output=True, text=True).stdout == log_before
    assert not (repo / "security_reports").exists()


def test_diff_file_mode(repo, tmp_path):
    diff = subprocess.run(["git", "-C", str(repo), "diff", "main...feat"], capture_output=True, text=True).stdout
    diff_path = tmp_path / "pr.diff"
    diff_path.write_text(diff)
    outcome = run_review(args_for(repo, tmp_path / "o", "--diff-file", str(diff_path)), runner=mock_runner, which=lambda n: "/x/" + n)
    assert outcome["report"]["review"]["mode"] == "diff-file"
    assert [f["line_start"] for f in outcome["report"]["findings"]] == [7]


def test_bad_arguments_return_fatal_exit_code(repo, tmp_path, capsys):
    assert main(["--repo", str(repo), "--output-dir", str(tmp_path / "o")]) == EXIT_FATAL  # nothing chosen
    assert main(["--repo", str(repo), "--base", "nope", "--output-dir", str(tmp_path / "o")]) == EXIT_FATAL
    assert "Error" in capsys.readouterr().err



def test_exclude_patterns_keep_agent_code_out_of_application_review(repo, tmp_path):
    agent_dir = repo / "security_agent"
    agent_dir.mkdir()
    (agent_dir / "analyzer.py").write_text("import os\\nos.system('ls ' + user_input)\\n")
    (repo / "app.py").write_text((repo / "app.py").read_text() + "\\n# application change\\n")
    import subprocess as _subprocess
    _subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    _subprocess.run(["git", "-C", str(repo), "commit", "-qm", "add agent and app change"], check=True)

    out = tmp_path / "excluded"
    seen = []

    def capture_runner(cmd, cwd, timeout):
        seen.extend(cmd)
        return mock_runner(cmd, cwd, timeout)

    outcome = run_review(
        args_for(repo, out, "--base", "main", "--head", "HEAD", "--exclude", "security_agent/**"),
        runner=capture_runner, which=lambda n: "/x/" + n
    )
    report = json.loads((out / "security_review.json").read_text())
    assert "security_agent/analyzer.py" not in [f["path"] for f in report["changed_files"]]
    assert any("security_agent/analyzer.py" in warning for warning in report["warnings"])
    assert "security_agent/analyzer.py" not in " ".join(seen)
    assert outcome["exit_code"] == EXIT_OK


def test_fail_on_incomplete_when_any_scanner_is_unavailable(repo, tmp_path):
    outcome = run_review(
        args_for(repo, tmp_path / "incomplete", "--base", "main", "--head", "feat", "--fail-on-incomplete"),
        which=lambda name: "/x/bandit" if name == "bandit" else None
    )
    assert outcome["report"]["summary"]["scan_status"] == "incomplete"
    assert outcome["exit_code"] == EXIT_INCOMPLETE


def test_fail_on_incomplete_when_no_scanner_can_run(repo, tmp_path):
    outcome = run_review(
        args_for(repo, tmp_path / "none", "--base", "main", "--head", "feat", "--fail-on-incomplete"),
        which=lambda name: None
    )
    assert outcome["exit_code"] == EXIT_INCOMPLETE


def test_excluded_only_change_is_not_applicable_not_a_false_clean_scan(repo, tmp_path):
    agent_dir = repo / "security_agent"
    agent_dir.mkdir()
    (agent_dir / "only_agent.py").write_text("x = 1\\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-qm", "agent-only change"], check=True)

    outcome = run_review(
        args_for(repo, tmp_path / "not-applicable", "--base", "feat", "--head", "HEAD",
                 "--exclude", "security_agent/**", "--fail-on-incomplete"),
        which=lambda name: None
    )
    assert outcome["report"]["summary"]["scan_status"] == "not_applicable"
    assert outcome["exit_code"] == EXIT_OK
