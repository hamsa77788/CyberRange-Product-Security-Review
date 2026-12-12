"""Security scanner integration (Bandit + Semgrep).

Responsibilities
----------------
* run the scanners as external processes and capture exit codes / output,
* parse their JSON output and normalize it into one :class:`RawFinding` format,
* report honestly what ran, what failed and what was not scanned.

Nothing here invents results: a scanner is only marked ``completed`` when it
really ran, exited with an expected code and produced parseable JSON.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from .pr_analyzer import ChangeSet, normalize_path

# Scanner run statuses
STATUS_COMPLETED = "completed"
STATUS_PARTIAL = "partial"  # ran, but some files/rules produced errors
STATUS_NOT_INSTALLED = "not_installed"
STATUS_TIMEOUT = "timeout"
STATUS_FAILED = "failed"
STATUS_INVALID_OUTPUT = "invalid_output"
STATUS_SKIPPED = "skipped"  # nothing to scan for this tool

SUCCESS_STATUSES = (STATUS_COMPLETED, STATUS_PARTIAL)

DEFAULT_TIMEOUT = 120
DEFAULT_SEMGREP_CONFIG = str(Path(__file__).with_name("semgrep_rules.yml"))
BANDIT_EXTENSIONS = (".py",)

# Signature of a function that runs a command: (cmd, cwd, timeout) -> CompletedProcess
Runner = Callable[[Sequence[str], str, int], "subprocess.CompletedProcess[str]"]


@dataclass
class RawFinding:
    """One scanner alert in the common (normalized) format."""

    scanner: str
    rule_id: str
    title: str
    message: str
    file: str
    line: int
    end_line: int
    severity: str = "unknown"  # critical|high|medium|low|info|unknown (as reported)
    confidence: str = "unknown"  # high|medium|low|unknown (as reported)
    cwe: List[str] = field(default_factory=list)
    code: str = ""
    category_hint: Optional[str] = None
    extra: Dict = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return {
            "scanner": self.scanner,
            "rule_id": self.rule_id,
            "title": self.title,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "end_line": self.end_line,
            "severity": self.severity,
            "confidence": self.confidence,
            "cwe": list(self.cwe),
        }


@dataclass
class ScannerRun:
    """What happened when one scanner was executed."""

    name: str
    status: str = STATUS_SKIPPED
    version: Optional[str] = None
    command: str = ""
    exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    error: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    files_scanned: List[str] = field(default_factory=list)
    findings: List[RawFinding] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        return self.status in SUCCESS_STATUSES

    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "status": self.status,
            "version": self.version,
            "command": self.command,
            "exit_code": self.exit_code,
            "duration_seconds": round(self.duration_seconds, 2),
            "raw_alert_count": len(self.findings),
            "files_scanned_count": len(self.files_scanned),
            "error": self.error,
            "notes": list(self.notes),
        }


@dataclass
class ScanSummary:
    runs: List[ScannerRun] = field(default_factory=list)
    skipped_files: List[Dict[str, str]] = field(default_factory=list)  # {file, scanner, reason}

    @property
    def all_findings(self) -> List[RawFinding]:
        return [f for run in self.runs for f in run.findings]

    @property
    def any_succeeded(self) -> bool:
        return any(run.succeeded for run in self.runs)

    @property
    def all_succeeded(self) -> bool:
        # A scanner skipped because the change contains no files in its supported
        # language is not a failure. `any_succeeded` remains stricter and is
        # used to detect the case where no scanner actually ran.
        return bool(self.runs) and all(run.succeeded or run.status == STATUS_SKIPPED for run in self.runs)


# --------------------------------------------------------------------------- process helpers


def default_runner(cmd: Sequence[str], cwd: str, timeout: int) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        list(cmd), cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout, check=False,
    )


def find_executable(name: str) -> Optional[str]:
    """Find a scanner on PATH, or next to the running Python (virtualenv ``bin``)."""
    found = shutil.which(name)
    if found:
        return found
    for candidate in (Path(sys.executable).parent / name, Path(sys.executable).parent / f"{name}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


def _installed_version(package: str) -> Optional[str]:
    try:
        from importlib import metadata

        return metadata.version(package)
    except Exception:  # package metadata unavailable
        return None


def _short(text: str, limit: int = 600) -> str:
    text = (text or "").strip()
    return text if len(text) <= limit else text[:limit] + " ...[truncated]"


def _normalize_scanner_path(path: str, repo_root: Path) -> str:
    path = path.replace("\\", "/")
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            path = candidate.resolve().relative_to(Path(repo_root).resolve()).as_posix()
        except (ValueError, OSError):
            path = candidate.as_posix()
    return normalize_path(path)


def _cwe_ids(value) -> List[str]:
    """Extract ``CWE-123`` identifiers from the many shapes scanners use."""
    if value is None:
        return []
    if isinstance(value, dict):  # bandit: {"id": 78, "link": "..."}
        value = value.get("id")
    values = value if isinstance(value, list) else [value]
    found: List[str] = []
    for item in values:
        match = re.search(r"(\d+)", str(item))
        if match:
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in found:
                found.append(cwe)
    return found


def _to_int(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- parsing


def parse_bandit_output(text: str, repo_root: Path = Path(".")) -> "tuple[List[RawFinding], List[str]]":
    """Parse ``bandit -f json`` output. Raises ``ValueError`` on invalid output."""
    try:
        data = json.loads(text)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Bandit output is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Bandit JSON has no 'results' list")

    findings: List[RawFinding] = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        line = _to_int(item.get("line_number"), 0)
        line_range = [n for n in (item.get("line_range") or []) if isinstance(n, int)]
        end_line = max(line_range) if line_range else line
        start_line = min(line_range) if line_range else line
        test_id = str(item.get("test_id", "UNKNOWN"))
        findings.append(
            RawFinding(
                scanner="bandit",
                rule_id=test_id,
                title=str(item.get("test_name", test_id)).replace("_", " "),
                message=str(item.get("issue_text", "")),
                file=_normalize_scanner_path(str(item.get("filename", "")), repo_root),
                line=start_line or line,
                end_line=end_line,
                severity=str(item.get("issue_severity", "unknown")).lower(),
                confidence=str(item.get("issue_confidence", "unknown")).lower(),
                cwe=_cwe_ids(item.get("issue_cwe")),
                code=str(item.get("code", "")),
                extra={"more_info": item.get("more_info")},
            )
        )
    errors = []
    for err in data.get("errors") or []:
        if isinstance(err, dict):
            errors.append(f"{err.get('filename', '?')}: {err.get('reason', 'unknown error')}")
        else:
            errors.append(str(err))
    return findings, errors


_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical",
                     "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INVENTORY": "info", "EXPERIMENT": "info"}


def _clean_semgrep_rule_id(check_id: str) -> str:
    """Local rule files make Semgrep prefix ids with the file path; strip that prefix."""
    parts = check_id.split(".")
    for index, part in enumerate(parts):
        if part.startswith("cr-"):
            return ".".join(parts[index:])
    return check_id


def parse_semgrep_output(text: str, repo_root: Path = Path(".")) -> "tuple[List[RawFinding], List[str], Optional[str]]":
    """Parse ``semgrep --json`` output. Returns (findings, errors, version)."""
    try:
        data = json.loads(text)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Semgrep output is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("Semgrep JSON has no 'results' list")

    findings: List[RawFinding] = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        extra = item.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start = (item.get("start") or {}).get("line")
        end = (item.get("end") or {}).get("line")
        line = _to_int(start, 0)
        rule_id = _clean_semgrep_rule_id(str(item.get("check_id", "UNKNOWN")))
        lines = extra.get("lines") or ""
        if lines.strip().lower() == "requires login":  # Semgrep OSS hides code without login
            lines = ""
        category = metadata.get("category")
        findings.append(
            RawFinding(
                scanner="semgrep",
                rule_id=rule_id,
                title=rule_id.split(".")[-1].replace("-", " "),
                message=str(extra.get("message", "")).strip(),
                file=_normalize_scanner_path(str(item.get("path", "")), repo_root),
                line=line,
                end_line=_to_int(end, line),
                severity=_SEMGREP_SEVERITY.get(str(extra.get("severity", "")).upper(), "unknown"),
                confidence=str(metadata.get("confidence", "unknown")).lower(),
                cwe=_cwe_ids(metadata.get("cwe")),
                code=lines,
                category_hint=str(category) if category else None,
                extra={"dataflow_trace": bool(extra.get("dataflow_trace"))},
            )
        )
    errors: List[str] = []
    for err in data.get("errors") or []:
        if isinstance(err, dict):
            where = (err.get("path") or "")
            errors.append(f"{where}: {err.get('type', 'error')} - {_short(str(err.get('message') or err.get('long_msg') or ''), 200)}")
        else:
            errors.append(str(err))
    return findings, errors, data.get("version")


# --------------------------------------------------------------------------- running


def _execute(run: ScannerRun, cmd: List[str], repo_root: Path, timeout: int, runner: Runner):
    """Run ``cmd`` and fill ``run``; returns the CompletedProcess or ``None`` on failure."""
    run.command = " ".join(cmd)
    started = time.monotonic()
    try:
        proc = runner(cmd, str(repo_root), timeout)
    except FileNotFoundError:
        run.status = STATUS_NOT_INSTALLED
        run.error = f"Executable not found: {cmd[0]}"
        return None
    except subprocess.TimeoutExpired:
        run.status = STATUS_TIMEOUT
        run.error = f"{run.name} timed out after {timeout} seconds"
        return None
    except Exception as exc:  # any other OS/permission problem
        run.status = STATUS_FAILED
        run.error = f"{run.name} could not be executed: {exc}"
        return None
    finally:
        run.duration_seconds = time.monotonic() - started
    run.exit_code = proc.returncode
    return proc


def run_bandit(files: List[str], repo_root: Path, timeout: int = DEFAULT_TIMEOUT,
               runner: Runner = default_runner,
               which: Callable[[str], Optional[str]] = find_executable) -> ScannerRun:
    run = ScannerRun(name="bandit")
    targets = [f for f in files if f.lower().endswith(BANDIT_EXTENSIONS)]
    if not targets:
        run.status = STATUS_SKIPPED
        run.notes.append("No changed Python files to scan.")
        return run
    exe = which("bandit")
    if not exe:
        run.status = STATUS_NOT_INSTALLED
        run.error = "Bandit is not installed (pip install bandit)."
        return run
    run.version = _installed_version("bandit")
    proc = _execute(run, [exe, "-f", "json", "-q", *targets], repo_root, timeout, runner)
    if proc is None:
        return run
    if proc.returncode not in (0, 1):  # 0 = clean, 1 = issues found
        run.status = STATUS_FAILED
        run.error = f"Bandit exited with code {proc.returncode}: {_short(proc.stderr or proc.stdout)}"
        return run
    try:
        findings, errors = parse_bandit_output(proc.stdout, repo_root)
    except ValueError as exc:
        run.status = STATUS_INVALID_OUTPUT
        run.error = f"{exc}. stderr: {_short(proc.stderr, 300)}"
        return run
    run.findings = findings
    run.files_scanned = list(targets)
    run.status = STATUS_COMPLETED
    if errors:
        run.status = STATUS_PARTIAL
        run.notes.extend(f"Bandit could not fully analyze: {e}" for e in errors)
    return run


def run_semgrep(files: List[str], repo_root: Path, timeout: int = DEFAULT_TIMEOUT,
                config: Optional[str] = None, runner: Runner = default_runner,
                which: Callable[[str], Optional[str]] = find_executable) -> ScannerRun:
    run = ScannerRun(name="semgrep")
    if not files:
        run.status = STATUS_SKIPPED
        run.notes.append("No changed files to scan.")
        return run
    exe = which("semgrep")
    if not exe:
        run.status = STATUS_NOT_INSTALLED
        run.error = "Semgrep is not installed (pip install semgrep)."
        return run
    config = config or DEFAULT_SEMGREP_CONFIG
    if config.lower() in ("auto", "p/default") or config.startswith(("p/", "r/", "http")):
        run.notes.append("Semgrep config is a registry config: this needs network access and sends metadata/rule requests to semgrep.dev.")
    cmd = [exe, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
           "--no-git-ignore", "--config", config, *files]
    proc = _execute(run, cmd, repo_root, timeout, runner)
    if proc is None:
        return run
    if proc.returncode not in (0, 1):
        run.status = STATUS_FAILED
        run.error = f"Semgrep exited with code {proc.returncode}: {_short(proc.stderr or proc.stdout)}"
        return run
    try:
        findings, errors, version = parse_semgrep_output(proc.stdout, repo_root)
    except ValueError as exc:
        run.status = STATUS_INVALID_OUTPUT
        run.error = f"{exc}. stderr: {_short(proc.stderr, 300)}"
        return run
    run.version = version or _installed_version("semgrep")
    run.findings = findings
    run.files_scanned = list(files)
    run.status = STATUS_COMPLETED
    if errors:
        run.status = STATUS_PARTIAL
        run.notes.extend(f"Semgrep reported: {e}" for e in errors)
    return run


def run_all_scanners(change_set: ChangeSet, repo_root: Path, timeout: int = DEFAULT_TIMEOUT,
                     semgrep_config: Optional[str] = None, runner: Runner = default_runner,
                     which: Callable[[str], Optional[str]] = find_executable) -> ScanSummary:
    """Run Bandit and Semgrep on the changed, existing, text files only."""
    repo_root = Path(repo_root)
    summary = ScanSummary()
    existing: List[str] = []
    for changed in change_set.files:
        if changed.is_deleted:
            summary.skipped_files.append({"file": changed.path, "scanner": "all", "reason": "file was deleted in this change"})
        elif changed.is_binary:
            summary.skipped_files.append({"file": changed.path, "scanner": "all", "reason": "binary file"})
        elif not (repo_root / changed.path).is_file():
            summary.skipped_files.append({"file": changed.path, "scanner": "all",
                                          "reason": "file not found in the working tree (is the head revision checked out?)"})
        else:
            existing.append(changed.path)

    bandit = run_bandit(existing, repo_root, timeout, runner, which)
    semgrep = run_semgrep(existing, repo_root, timeout, semgrep_config, runner, which)
    summary.runs = [bandit, semgrep]

    for path in existing:
        if not path.lower().endswith(BANDIT_EXTENSIONS):
            summary.skipped_files.append({"file": path, "scanner": "bandit", "reason": "Bandit only analyzes .py files"})
    return summary
