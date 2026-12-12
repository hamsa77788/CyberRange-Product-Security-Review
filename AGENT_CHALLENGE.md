# AGENT_CHALLENGE - CyberRange Security Review Agent

This document describes what was **actually implemented and tested** for the Secure Code Review Agent challenge, and what is still missing. See `docs/security-agent/README.md` for usage (kept under `docs/` so the application's own root `README.md` is never overwritten).

## 1. Goal

Help human reviewers of CyberRange pull requests to **find, validate and prioritize** security issues in the *changed code*. The agent assists the reviewer; it does not replace the review and it never modifies, commits or merges source code.

## 2. Requirement checklist (honest status)

| # | Requirement from the assignment | Status | How / where |
|---|---|---|---|
| 1 | Review only files and lines changed in the PR | **Done, tested** | `pr_analyzer.py` parses `git diff -U0` (added/modified line numbers, deleted/renamed/binary files). `analyzer.filter_to_changed_lines` drops alerts outside changed lines and the report counts them. |
| 2 | Run at least two scanners | **Done, tested** | Bandit and Semgrep (`scanners.py`). pip-audit is **not** integrated. |
| 3 | Normalize results into one format and correlate duplicates | **Done, tested** | `RawFinding` common format; `analyzer.correlate` merges same-file/same-category alerts that overlap, or that two different scanners report within 2 lines. |
| 4 | Validate with code context; separate actionable from likely false positives | **Done (rule-based), tested** | `build_context` + `validate_category`: AST analysis of the dangerous call's argument (constant / int-cast / dynamic), request-data and tainted-variable detection inside the function, sanitizer detection, test-file detection, keyword hints for crypto/random. |
| 5 | Map to STRIDE and explain | **Done, tested** | Per-category STRIDE table in `analyzer.CATEGORIES`, each mapping with a written reason. |
| 6 | Severity and confidence with evidence | **Done, tested** | `compute_severity`, `compute_confidence`; rationale text, scanner alerts and code snippet in every finding. |
| 7 | Record of human-approved, narrowly scoped false positives | **Done, tested** | `false_positives.json` + `FalsePositiveStore`. Match = scanner + rule + exact file + code signature. The agent never writes the file. |
| 8 | Handle scanner errors/unavailable tools and report what was not scanned | **Done, tested** | Statuses: completed, partial, not_installed, timeout, failed, invalid_output, skipped. Reports show `scan_status: incomplete` and a "skipped analysis" table. |
| 9 | Markdown and JSON reports | **Done, tested** | `report_generator.py`. Real reports are written to `security_reports/` at runtime; a demo sample is in `security_reports/sample_demo/`. |
| 10 | GitHub Actions workflow on PR events + artifact upload (+ optional PR comment) | **Done in Version 2** | `.github/workflows/security-review.yml` runs on PRs, checks out the PR head, compares it with the base, excludes agent implementation/report paths, uploads reports, and publishes the Markdown summary. It uses read-only permissions and does not post comments or approve/merge PRs. |
| 11 | Human review and approval; no automatic code changes | **Done, tested** | Every finding has `human_review.status = "Pending human review"`. A test checks that source files, Git history and the false-positive file are untouched after a run. |
| 12 | README and completed AGENT_CHALLENGE.md | **Done** | This file (repo root) and `docs/security-agent/README.md`. |

## 3. How it works

1. **Change detection** (`pr_analyzer.py`): three input modes - `--base/--head` (PR semantics `base...head`), `--local` (uncommitted work incl. untracked files) and `--diff-file`. Only local `git` is needed.
2. **Scanning** (`scanners.py`): Bandit (`-f json`, Python files only) and Semgrep (`scan --json`, bundled offline rules in `semgrep_rules.yml`, metrics off) are run on the changed, existing files. Exit codes and JSON are checked; a scanner is "completed" only if it really ran and produced valid output.
3. **Filtering and false positives** (`analyzer.py`): alerts outside changed lines are dropped; alerts matching an approved entry are suppressed *and listed*.
4. **Classification and correlation**: each alert gets a vulnerability category (scanner metadata → Bandit test id → CWE → keywords); alerts about the same issue are merged into one finding with all scanner evidence.
5. **Contextual validation**: see table below.
6. **Scoring and mapping**: severity, confidence, STRIDE with reasons, impact and remediation text.
7. **Reporting** (`report_generator.py`): Markdown for people, JSON for tools; limitations are included in every report.

### What "contextual validation" checks

| Check | Effect |
|---|---|
| Argument of the dangerous call is a constant or only `int()`/`float()`/`len()` values | likely false positive |
| Request data or a variable derived from it (`request.args`, route parameters, `input()`) reaches the call, or Semgrep's taint trace shows it | likely actionable |
| A sanitizer-like call (`secure_filename`, `shlex.quote`, `escape`, `startswith` ...) exists in the function | uncertain (human must verify it works) |
| Dynamic argument but no attacker-controlled source found in the function | uncertain, severity lowered one level |
| Hardcoded value is a label such as `"password"`, or comes from `os.environ` | likely false positive |
| Weak hash / `random` used in a function that mentions password/token/flag/session... | likely actionable; otherwise uncertain / false positive |
| `debug=True`, `verify=False`, `autoescape=False` literally present | likely actionable |
| File is a test file; alert is only an `import` | likely false positive |
| Source file cannot be read | uncertain |

## 4. AI usage - stated plainly

The contextual analysis is **rule-based** (Python `ast` + regular expressions + lookup tables). **No LLM or AI model is used**, no API key is needed and no source code is sent anywhere. The reports state `"uses_llm": false`. An optional, explicitly configured LLM step could be added later without changing the report format, but it does not exist today.

## 5. Testing

`pytest -q agent_tests` result during package validation: **75 passed** with Bandit 1.9.4 and Semgrep 1.189.0 installed (the real-scanner tests are skipped automatically when the tools are missing):

| File | Covers |
|---|---|
| `agent_tests/test_pr_analyzer.py` | changed files/lines, renames, deletions, binary files, `---` content lines, real temporary Git repos, local mode with untracked files, bad revision |
| `agent_tests/test_scanners.py` | Bandit/Semgrep parsing and normalization, invalid output, missing scanner, timeout, execution error, partial results, skipped files; one test runs the **real** scanners (skipped if not installed) |
| `agent_tests/test_analyzer.py` | filtering to changed lines, classification, correlation, contextual validation cases, STRIDE, severity, confidence, false-positive matching/invalid entries/never-modified file |
| `agent_tests/test_report_generator.py` | JSON validity and required fields, Markdown content and escaping, incomplete scans, empty reports, file writing, suppressions |
| `agent_tests/test_main_integration.py` | whole pipeline with mock scanners in a temporary Git repo: only PR lines reported, exit codes, no-scanner case, source/Git history untouched, diff-file mode, fatal errors |

The agent was also run end to end with the real Bandit and Semgrep on a throw-away repository containing deliberately vulnerable demo code (command/SQL injection, `eval`, pickle/yaml, path traversal, SSTI, hardcoded secret, debug mode). Correlation merged duplicate alerts from both tools, an old issue on unchanged lines was ignored, and a missing/invalid Semgrep config and a file with a syntax error were reported as scanner failure / partial result without crashing. `security_reports/sample_demo/` contains the output of such a demo run (format example only). **The GitHub workflow has not yet been observed on the team's actual CyberRange repository or a real PR**, so no CyberRange findings are claimed here.

## 6. Limitations

* Heuristics can be wrong in both directions; "likely actionable" is not "exploitable" and "likely false positive" is not "safe". A human decides every finding.
* Bandit and the bundled Semgrep rules cover Python/Flask only. No dependency scanning (pip-audit), no Jinja/JS analysis, no secret scanning of non-Python files, no dynamic testing.
* Data flow is limited to one function (agent) or one file (Semgrep taint mode).
* Whole files are scanned and then filtered to changed lines, so a PR that changes a safe-looking line in a dangerous function may still be missed.
* Scanners read the working tree: the head revision must be checked out.
* No PR comments, approval, or merge automation. The workflow uploads artifacts and job summary only.
* The bundled Semgrep rules are small and written for this project; extend them when new vulnerability classes matter.

## 7. Operational validation still required

1. Run the workflow on real CyberRange PRs and review findings by hand.
2. Record only verified false positives in `security_agent/false_positives.json` through a reviewed PR.
3. Extend language/framework coverage only when the application requires it; the current rules focus on Python/Flask.
