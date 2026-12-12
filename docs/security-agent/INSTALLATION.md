# Integrating the Security Review Agent into CyberRange

This package is designed as an overlay on the **root of the CyberRange application repository**.

## 1. Extract

Extract the ZIP contents directly into the CyberRange repository root. The archive intentionally uses these root-level paths:

- `security_agent/`
- `agent_tests/`
- `.github/workflows/security-review.yml`
- `.github/workflows/agent-tests.yml`
- `requirements-agent.txt`
- `security_reports/`
- `docs/security-agent/` (README and installation notes)
- `AGENT_CHALLENGE.md`
- `.env.agent.example`

It does **not** replace the application's `requirements.txt`, `tests/`, `README.md`, `.env.example`, or existing `.github/workflows/tests.yml`.

## 2. Install and test locally

From the CyberRange repository root:

```powershell
python -m pip install -r requirements-agent.txt
python -m pytest -q agent_tests
```

Keep using the application's existing commands for its own regression tests, for example:

```powershell
python -m pytest -q tests
```

## 3. Run a local PR-style review

Check out the PR head branch first, then run:

```powershell
python -m security_agent.main --base origin/main --head HEAD --exclude "security_agent/**" --exclude "agent_tests/**" --exclude "security_reports/**" --exclude ".github/**" --fail-on-incomplete
```

The default reports are written to `security_reports/security_review.md` and `security_reports/security_review.json`.

## 4. GitHub Actions

- `agent-tests.yml` runs the Agent's own tests.
- `security-review.yml` runs on PRs targeting `main`, analyzes the PR head against the base branch, excludes the Agent's own source and workflow files from application scanning, publishes the Markdown report in the job summary, and uploads both reports as an artifact.
- The existing application test workflow (`tests.yml`) remains separate and unchanged.
- The Security Review workflow uses read-only repository permissions. It does not post PR comments, approve PRs, modify source code, or merge anything.

## 5. Optional ignore rules

If the CyberRange repository's existing `.gitignore` does not already ignore Python caches and generated reports, add these lines to it (merge them; do not replace the existing file):

```gitignore
__pycache__/
*.py[cod]
.pytest_cache/
.venv/
security_reports/*
!security_reports/.gitkeep
```

## Important limitations

The Agent currently focuses on Python/Flask static analysis using Bandit and the bundled Semgrep rules. It does not provide dynamic testing, cross-file taint analysis, dependency auditing with pip-audit, or automatic PR comments/approval. The workflow must still be observed on a real CyberRange PR before claiming the GitHub integration is verified.
