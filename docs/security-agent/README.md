# CyberRange Security Review Agent

A small, local, **human-in-the-loop** security review helper for the CyberRange Flask application.
Given a Git change (a PR-style `base...head` range, your uncommitted work, or a diff file) it:

1. finds the files and **lines that changed**,
2. runs **Bandit** and **Semgrep** on those files,
3. keeps only alerts on **changed lines**,
4. merges duplicate / related alerts from both scanners,
5. checks each alert against the **surrounding source code** (is the input attacker-controlled? is the value a constant? is there a sanitizer?),
6. assigns **severity**, **confidence** and a **STRIDE** mapping with written reasons,
7. writes `security_reports/security_review.md` and `security_reports/security_review.json`.

It **never edits, commits or merges code**, and it never says a vulnerability is "confirmed": every finding stays *Pending human review*.

> **Is this AI?** The contextual analysis is **rule-based** (Python `ast` + regular expressions). It does **not** use an LLM or any AI API, and no source code leaves your machine. The report says so in its header (`"uses_llm": false`).

---

## 1. Architecture and workflow

```
          git diff / diff file
                  │
        ┌─────────▼─────────┐
        │  pr_analyzer.py   │  changed files + added/modified line numbers
        └─────────┬─────────┘
                  │ ChangeSet
        ┌─────────▼─────────┐
        │   scanners.py     │  run Bandit + Semgrep, parse JSON, normalize → RawFinding
        └─────────┬─────────┘     (records status: completed / not_installed / timeout / failed ...)
                  │ alerts + scanner statuses
        ┌─────────▼─────────┐
        │   analyzer.py     │  filter to changed lines → drop approved false positives →
        │                   │  classify → correlate → validate with code context →
        │                   │  STRIDE + severity + confidence
        └─────────┬─────────┘
                  │ findings
        ┌─────────▼─────────┐
        │ report_generator  │  security_review.md + security_review.json
        └───────────────────┘
        main.py orchestrates everything and prints a summary.
```

### Folder structure

```
CyberRange_Security_Review_Agent/
├── security_agent/
│   ├── __init__.py            package info (version, analysis method)
│   ├── main.py                CLI entry point / orchestrator
│   ├── pr_analyzer.py         changed files and changed lines (needs only local git)
│   ├── scanners.py            Bandit + Semgrep integration and normalization
│   ├── semgrep_rules.yml      bundled offline Semgrep rules for Flask/CTF code
│   ├── analyzer.py            correlation, validation, STRIDE, severity, confidence, false positives
│   ├── false_positives.json   human-approved false positives (starts empty)
│   └── report_generator.py    Markdown + JSON reports
├── agent_tests/               tests of the agent itself (pytest)
├── security_reports/          reports are written here when the agent runs (only .gitkeep and sample_demo/ are committed)
│   └── sample_demo/           example report from a demo PR (format only)
├── .github/workflows/         security-review.yml (PR review) + agent-tests.yml
├── requirements-agent.txt
├── .env.agent.example
├── docs/security-agent/README.md
└── AGENT_CHALLENGE.md
```

`semgrep_rules.yml` is the one extra file: it lets Semgrep run **offline** without a registry login.

## 2. Prerequisites

* Python 3.9 or newer (developed and tested on 3.12)
* Git (only for `--base/--head` and `--local` modes)
* Bandit and Semgrep (installed via `requirements-agent.txt`; Semgrep runs on Linux/macOS/WSL, native Windows support is limited)

## 3. Installation

Extract this integration package into the **root of the CyberRange repository**; see `INSTALLATION.md` so that the default report folder `security_reports/` also lands at the repo root.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-agent.txt      # installs bandit, semgrep, pytest
bandit --version && semgrep --version
```

Install the scanners individually if you prefer:

```bash
pip install bandit        # https://bandit.readthedocs.io
pip install semgrep       # https://semgrep.dev/docs/getting-started/ (or: pipx install semgrep)
```

The agent tests are isolated in `agent_tests/`, so they do not collide with the application's existing `tests/` folder or `conftest.py`. The agent dependencies are in `requirements-agent.txt` so the application's existing `requirements.txt` is preserved.

## 4. Running the agent

Run from the repository root:

```bash
# A) Pull-request style: changes introduced by HEAD relative to main  (git diff main...HEAD)
python -m security_agent.main --base origin/main --head HEAD --exclude 'security_agent/**' --fail-on-incomplete

# B) Everything you changed but have not committed yet (staged, unstaged, untracked)
python -m security_agent.main --local

# C) A saved unified diff
git diff main...my-branch > pr.diff
python -m security_agent.main --diff-file pr.diff
```

Important: scanners read the files **in your working tree**, so for mode A check out the head revision first (the agent warns you if it is not checked out).

Useful options:

| Option | Meaning |
|---|---|
| `--repo PATH` | Repository to review (default: current directory) |
| `--output-dir PATH` | Where reports go (default: `security_reports/` beside `security_agent/`) |
| `--false-positives PATH` | Alternative false-positive file |
| `--semgrep-config X` | Semgrep rules (default: bundled offline rules) |
| `--timeout N` | Seconds per scanner (default 120) |
| `--fail-on LEVEL` | `none` (default), `low`, `medium`, `high`, `critical`: exit code 1 if a finding that is not a likely false positive reaches that level (for CI) |
| `--no-untracked` | With `--local`, ignore untracked files |
| `--exclude GLOB` | Exclude changed paths from review (repeatable; used to skip the agent's own code) |
| `--fail-on-incomplete` | Exit with code 4 if any required scanner did not complete |

Settings can also be given as environment variables or the project `.env` file (see `.env.agent.example`; merge values rather than overwriting an existing app `.env`).

Exit codes: `0` finished, `1` `--fail-on` threshold reached, `2` fatal error, `3` no scanner could run, `4` incomplete scan when `--fail-on-incomplete` is enabled.

### Run the agent's own tests

```bash
pytest -q agent_tests
```

Tests use mock scanner output and temporary Git repositories; two tests also run the real Bandit/Semgrep when they are installed (otherwise they are skipped).

## 5. Reading the reports

Both reports are produced **only when the agent runs**. Delete or ignore them freely; they are not source files.

`security_review.md` sections: review information → summary → changed files/lines → scanner execution → findings → false-positive suppressions → scanner failures and skipped analysis → limitations.

`security_review.json` has the same content for tools: `review`, `summary`, `changed_files`, `scanners`, `skipped_analysis`, `findings[]`, `false_positive_suppressions`, `filtered_out_alerts`, `warnings`, `limitations`.

Each finding contains: ID (`SR-001`...), title, file and lines, severity + rationale, confidence + rationale, category/CWE, STRIDE categories **with reasons**, validation status + the list of checks performed, scanner alerts (rule, reported severity, signature), a code snippet (`>` = flagged line, `+` = changed in this review), potential impact, recommended remediation, related findings and the human-review status.

**Always check the "Scan status".** The status is `complete` when all applicable scanners finish, `incomplete` when a required scanner fails (so "no findings" does **not** mean "safe"), or `not_applicable` when the PR has no scannable application files after exclusions. `not_applicable` means the PR had no scannable application files after configured exclusions. Section 7 of the Markdown report lists everything that was skipped.

### Validation status (the agent's opinion, never a verdict)

| Status | Meaning |
|---|---|
| Likely actionable | Code context supports the alert (e.g. request data reaches a SQL call). Needs human confirmation. |
| Uncertain | Looks dangerous but the agent found no proof of attacker control, or could not read the source. Investigate. |
| Likely false positive | e.g. constant argument, test file, import only. Listed for transparency; a human decides. |

## 6. Severity, confidence and STRIDE

**Severity** (Critical / High / Medium / Low / Informational) = typical impact of the vulnerability category if exploitable (command/code injection → Critical; SQLi, SSTI, path traversal, deserialization, hardcoded secrets, debug mode → High; ...). The agent lowers it by one level when it finds no evidence that attacker input reaches the code, and shows Informational for likely false positives. The rationale is printed with every finding.

**Confidence** (High / Medium / Low) = how sure the agent is that the finding is a *real* issue. One point each for: two different scanners agree, concrete evidence in the code context, a scanner reports high confidence of its own. 2+ points → High, 1 → Medium, 0 → Low; capped at Medium when the status is *uncertain* and Low for likely false positives.

**STRIDE** (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege) is assigned per vulnerability category, always with a one-sentence reason written for a CTF platform (flags, scores, sessions, admin role). Example: hardcoded `SECRET_KEY` → *Spoofing* (forge session cookies) + *Elevation of Privilege* (forge an admin session). Alerts without a clear STRIDE threat (e.g. a bare `import`) are shown as "Not mapped".

## 7. False-positive approval process

The agent **only reads** `security_agent/false_positives.json`; it never adds entries. Suppressions are always listed in the report, so nothing disappears silently.

1. A reviewer decides that an alert is a false positive and writes down why.
2. Copy the alert's `signature` from the finding's "scanner alerts" table (or `evidence.scanner_alerts[].signature` in the JSON).
3. Add an entry to `false_positives.json` **in a pull request** so a teammate approves it:

```json
{
  "id": "FP-001",
  "scanner": "bandit",
  "rule_id": "B608",
  "file": "app/db.py",
  "signature": "0123456789abcdef",
  "reason": "Table name comes from a hard-coded allow-list, not from user input.",
  "approved_by": "Name of the human reviewer",
  "approved_on": "2026-12-11",
  "review_reference": "PR #12 (optional)"
}
```

An alert is suppressed **only if** scanner, rule ID, exact file path **and** signature all match. The signature is a hash of the flagged line(s), so editing that code (or moving it to another file) brings the alert back for a new review. Wildcards are rejected; entries with an empty reason/approver/date or `"status"` other than `"approved"` are ignored and reported as invalid.

## 8. Limitations and privacy

* Rule-based heuristics, **not** an AI model and not a proof of exploitability. False positives and false negatives are expected.
* Only changed files and changed lines are reviewed; risks created by interaction with unchanged code can be missed.
* Bandit and the bundled Semgrep rules cover **Python**; dependency manifests are not audited (pip-audit is not integrated), no template/JS/config analysis, no dynamic testing.
* Data flow is tracked inside one function (agent) or one file (Semgrep taint mode); not across modules.
* Binary files, deleted files and files missing from the working tree are skipped and listed.
* Very large PRs may hit the command-line length limit or the scanner timeout (reported as a scanner failure).
* **Privacy:** Bandit and Semgrep run locally; Semgrep is started with `--metrics=off` and the default rules are bundled, so no code is uploaded. If you choose a registry config (`--semgrep-config p/python`), Semgrep contacts semgrep.dev. Reports contain code snippets: treat them like source code and review them before sharing publicly.
* The reports are not committed by the agent; do not commit reports that contain sensitive snippets.

## 9. GitHub Actions integration (included)

The agent works without a GitHub token. Version 2 includes `.github/workflows/security-review.yml`, which runs on pull requests, scans the PR head against its base, excludes the agent's own implementation from application scanning, uploads reports, and fails closed when scanning is incomplete.

See `.github/workflows/security-review.yml` for the executable workflow. It uses read-only repository permissions, supports fork PRs through GitHub's pull-request head ref, uploads reports even when the scan fails, and adds the Markdown report to the Actions job summary.


Notes: the workflow does not post PR comments (optional requirement); it publishes the report as an artifact and in the job summary. `fetch-depth: 0` is needed so the merge base exists; `--fail-on high` can turn the job red (a human still decides to merge); a PR comment can be posted from `security_review.json` in a later step using the `GITHUB_TOKEN`. The agent itself never needs GitHub API access.
