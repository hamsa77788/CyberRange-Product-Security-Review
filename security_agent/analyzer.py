"""Security analysis: filtering, correlation, contextual validation, STRIDE, severity.

IMPORTANT - how "AI-assisted" is implemented here
-------------------------------------------------
This module uses **rule-based contextual analysis** (Python ``ast`` + regular
expressions over the surrounding source code). It does **not** call an LLM.
Every decision is written down in the finding (``validation.checks``) so a human
reviewer can see why the agent decided what it decided.

The agent never says a vulnerability is "confirmed": the best validation status
is ``likely_actionable`` and every finding stays ``Pending human review``.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .pr_analyzer import ChangeSet, normalize_path
from .scanners import RawFinding

# --------------------------------------------------------------------------- constants

SEVERITY_LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]
CONFIDENCE_LEVELS = ["Low", "Medium", "High"]

STATUS_ACTIONABLE = "likely_actionable"
STATUS_UNCERTAIN = "uncertain"
STATUS_FALSE_POSITIVE = "likely_false_positive"
VALIDATION_LABELS = {
    STATUS_ACTIONABLE: "Likely actionable (needs human confirmation)",
    STATUS_UNCERTAIN: "Uncertain (needs human investigation)",
    STATUS_FALSE_POSITIVE: "Likely false positive (needs human confirmation)",
}

HUMAN_REVIEW_PENDING = "Pending human review"
CORRELATION_LINE_TOLERANCE = 2

SPOOFING = "Spoofing"
TAMPERING = "Tampering"
REPUDIATION = "Repudiation"
INFO_DISCLOSURE = "Information Disclosure"
DENIAL_OF_SERVICE = "Denial of Service"
ELEVATION = "Elevation of Privilege"

SECURITY_WORDS = re.compile(
    r"password|passwd|pwd|token|secret|session|auth|login|flag|salt|credential|signature|hmac|otp|reset|csrf|nonce|apikey|api_key",
    re.IGNORECASE,
)
REQUEST_DATA_RE = re.compile(
    r"\brequest\.(args|form|values|json|data|files|cookies|headers|get_json|view_args|get_data|stream)\b|\binput\s*\(|\bsys\.argv\b"
)
SANITIZER_RE = re.compile(
    r"\b(secure_filename|safe_join|realpath|abspath|commonpath|shlex\.quote|html\.escape|escape|bleach\.clean|"
    r"url_for|urlparse|is_safe_url|quote|literal_eval)\s*\(|\.startswith\s*\("
)

# --------------------------------------------------------------------------- category knowledge base

# kind "call": validated by analysing the dangerous call's argument and input evidence.
CATEGORIES: Dict[str, Dict] = {
    "sql_injection": dict(
        title="Possible SQL injection (dynamically built query)", base=3, kind="call",
        stride=[(TAMPERING, "A attacker-controlled SQL fragment can modify or delete data such as users, scores or challenge records."),
                (INFO_DISCLOSURE, "Injected SQL can read data the user must not see (password hashes, challenge flags, other teams' submissions)."),
                (ELEVATION, "SQL injection in login/lookup queries can bypass authentication or change a role to admin.")],
        impact="An attacker could read or alter the database (accounts, flags, scores) and possibly gain administrator access.",
        remediation="Use parameterized queries (placeholders such as '?' with a parameter tuple) or the ORM; never build SQL with f-strings, '+', '%' or str.format().",
    ),
    "command_injection": dict(
        title="Possible OS command injection", base=4, kind="call",
        stride=[(TAMPERING, "Injected shell commands can change files, data or configuration on the server."),
                (INFO_DISCLOSURE, "Commands can read secrets, source code, the database and environment variables."),
                (ELEVATION, "Commands run with the privileges of the web application, giving the attacker code execution on the host."),
                (DENIAL_OF_SERVICE, "Commands can stop services or exhaust resources.")],
        impact="Remote code execution on the CyberRange server: full compromise of the platform, challenge files, flags and database.",
        remediation="Avoid shell=True/os.system; call subprocess with an argument list and shell=False, validate input against an allow-list, or use a Python library instead of a command.",
    ),
    "code_injection": dict(
        title="Possible code injection (eval/exec)", base=4, kind="call",
        stride=[(TAMPERING, "Evaluated input can change application state and data."),
                (INFO_DISCLOSURE, "Evaluated code can read secrets and files."),
                (ELEVATION, "eval()/exec() on attacker-controlled text is remote code execution inside the application process.")],
        impact="Arbitrary Python code execution inside the web application.",
        remediation="Remove eval()/exec(). Use ast.literal_eval() for literals, json.loads() for data, or explicit dispatch tables.",
    ),
    "insecure_deserialization": dict(
        title="Possible insecure deserialization", base=3, kind="call",
        stride=[(TAMPERING, "Crafted serialized data can change application objects and state."),
                (ELEVATION, "pickle/marshal/yaml.load can execute code while loading attacker-controlled bytes.")],
        impact="Code execution or object tampering when untrusted data is deserialized.",
        remediation="Use JSON for data from users; use yaml.safe_load(); never unpickle data that an attacker can influence (sign data with HMAC if it must round-trip).",
    ),
    "template_injection": dict(
        title="Possible server-side template injection", base=3, kind="call",
        stride=[(INFO_DISCLOSURE, "Template expressions can read application config such as SECRET_KEY."),
                (ELEVATION, "Jinja2 expression evaluation can be escalated to code execution."),
                (TAMPERING, "Rendered output and server state can be manipulated.")],
        impact="Disclosure of secrets and potentially remote code execution through attacker-controlled template text.",
        remediation="Never pass user input into render_template_string(); use render_template() with a fixed template file and pass user data as template variables.",
    ),
    "xss": dict(
        title="Possible cross-site scripting (output escaping disabled)", base=2, kind="call",
        stride=[(SPOOFING, "Injected script can act as the victim user (session riding, forged actions)."),
                (TAMPERING, "Injected script can change what other users see on the page."),
                (INFO_DISCLOSURE, "Injected script can read page content and tokens of other users.")],
        impact="Script execution in other players'/admins' browsers: session abuse and page defacement.",
        remediation="Keep Jinja2 autoescaping on; do not wrap user-controlled text in Markup()/mark_safe()/|safe; sanitize with a library such as bleach when HTML must be allowed.",
    ),
    "path_traversal": dict(
        title="Possible path traversal / unsafe file access", base=3, kind="call",
        stride=[(INFO_DISCLOSURE, "'../' sequences can expose files such as the database, source code or other challenges' files."),
                (TAMPERING, "Unsafe upload/save paths can overwrite application files."),
                (ELEVATION, "Overwriting code or templates can lead to code execution.")],
        impact="Unauthorized read or write of files outside the intended challenge/upload directory.",
        remediation="Use werkzeug.utils.secure_filename(), send_from_directory()/safe_join(), and verify the resolved path stays inside the allowed base directory.",
    ),
    "open_redirect": dict(
        title="Possible open redirect", base=1, kind="call",
        stride=[(SPOOFING, "A trusted CyberRange link can send users to an attacker-controlled site (phishing)."),
                (INFO_DISCLOSURE, "Redirects can leak tokens or referrers to third-party sites.")],
        impact="Phishing and credential theft using the platform's trusted domain.",
        remediation="Only redirect to relative paths or an allow-list of hosts; prefer url_for() and validate the 'next' parameter.",
    ),
    "xxe": dict(
        title="Possible XML external entity / XML parsing weakness", base=3, kind="call",
        stride=[(INFO_DISCLOSURE, "External entities can read local files or reach internal services."),
                (DENIAL_OF_SERVICE, "Entity expansion ('billion laughs') can exhaust memory.")],
        impact="File disclosure and denial of service through malicious XML.",
        remediation="Use defusedxml for untrusted XML and disable external entity resolution.",
    ),
    "subprocess_usage": dict(
        title="Subprocess usage to review", base=1, kind="call",
        stride=[(ELEVATION, "If an argument is attacker-controlled, the attacker may influence which program or options run.")],
        impact="Limited unless attacker-controlled data reaches the command or its arguments.",
        remediation="Use absolute paths, constant arguments or an allow-list; never include raw user input in subprocess arguments.",
    ),
    "hardcoded_secret": dict(
        title="Hardcoded secret or credential", base=3, kind="misc",
        stride=[(SPOOFING, "Anyone who can read the code can forge sessions/tokens or log in with the embedded credential."),
                (ELEVATION, "A leaked SECRET_KEY or admin password allows privilege escalation (e.g. forged admin session)."),
                (INFO_DISCLOSURE, "Secrets committed to Git remain in the repository history.")],
        impact="Session/token forgery or credential reuse by anyone with repository access.",
        remediation="Load secrets from environment variables or a secrets manager, rotate the exposed value, and keep it out of Git history.",
    ),
    "weak_crypto": dict(
        title="Weak cryptographic primitive", base=2, kind="misc",
        stride=[(INFO_DISCLOSURE, "Fast/broken hashes let attackers recover passwords or secrets from leaked data."),
                (SPOOFING, "Collisions/forgeable tokens allow impersonation.")],
        impact="Credentials, flags or tokens protected with weak algorithms can be recovered or forged.",
        remediation="Use bcrypt/scrypt/argon2 (werkzeug.security) for passwords, SHA-256+ or HMAC for integrity, and the secrets module for tokens.",
    ),
    "insecure_random": dict(
        title="Predictable random number generator", base=1, kind="misc",
        stride=[(SPOOFING, "Predictable tokens/session ids can be guessed to impersonate users."),
                (INFO_DISCLOSURE, "Predictable values (e.g. dynamic flags) can be computed by attackers.")],
        impact="Guessable tokens, reset links or flags if the random module is used for security purposes.",
        remediation="Use the secrets module (secrets.token_urlsafe, secrets.choice) for anything security related.",
    ),
    "debug_mode": dict(
        title="Debug mode enabled", base=3, kind="misc",
        stride=[(INFO_DISCLOSURE, "Debug pages expose stack traces, source code and configuration."),
                (ELEVATION, "The Werkzeug interactive debugger allows code execution when reachable.")],
        impact="Information leaks and possible remote code execution if the debugger is exposed.",
        remediation="Never run with debug=True outside local development; control it with an environment variable that defaults to off.",
    ),
    "tls_verification_disabled": dict(
        title="TLS certificate verification disabled", base=2, kind="misc",
        stride=[(SPOOFING, "Without certificate validation the peer can be impersonated."),
                (TAMPERING, "Traffic can be modified by a man-in-the-middle."),
                (INFO_DISCLOSURE, "Traffic can be read by a man-in-the-middle.")],
        impact="Man-in-the-middle attacks on outgoing connections.",
        remediation="Remove verify=False / CERT_NONE and fix the certificate chain instead.",
    ),
    "bind_all_interfaces": dict(
        title="Service bound to all network interfaces", base=1, kind="misc",
        stride=[(INFO_DISCLOSURE, "The service becomes reachable from other machines on the network, widening the attack surface.")],
        impact="Unintended network exposure of the application (depends on deployment).",
        remediation="Bind to 127.0.0.1 for local use; in containers/production expose it deliberately behind a reverse proxy and firewall.",
    ),
    "insecure_temp_file": dict(
        title="Insecure temporary file/directory usage", base=1, kind="misc",
        stride=[(TAMPERING, "Predictable temp paths can be pre-created or replaced by another local user."),
                (INFO_DISCLOSURE, "Temp files in shared locations may be readable by other users.")],
        impact="Local attackers may read or tamper with temporary data.",
        remediation="Use tempfile.mkstemp()/NamedTemporaryFile()/TemporaryDirectory() instead of fixed /tmp paths or mktemp().",
    ),
    "swallowed_exception": dict(
        title="Exception silently ignored", base=1, kind="misc",
        stride=[(REPUDIATION, "Errors and security-relevant failures disappear without a log record, so actions cannot be traced.")],
        impact="Security failures can go unnoticed and unlogged.",
        remediation="Catch specific exceptions and log them (logging.exception) or handle them explicitly.",
    ),
    "assert_used": dict(
        title="assert used in application code", base=0, kind="misc",
        stride=[(ELEVATION, "assert statements are removed with 'python -O', so access checks written as assert disappear.")],
        impact="Only a problem if assert protects authorization or validation logic.",
        remediation="Replace assert with explicit checks that raise exceptions or return HTTP 403/400.",
    ),
    "risky_import": dict(
        title="Import of a module that needs careful use", base=0, kind="misc",
        stride=[],
        impact="An import alone has no direct security impact.",
        remediation="Review how the imported module is used; see call-level findings for the same file.",
    ),
    "other": dict(
        title="Security scanner alert", base=1, kind="misc",
        stride=[],
        impact="Unknown: the agent has no specific knowledge for this rule. A human must assess the impact.",
        remediation="Read the scanner rule documentation and decide whether the code needs to change.",
    ),
}

# Bandit test id -> category
_BANDIT: Dict[str, str] = {"B101": "assert_used", "B102": "code_injection", "B104": "bind_all_interfaces",
                           "B105": "hardcoded_secret", "B106": "hardcoded_secret", "B107": "hardcoded_secret",
                           "B108": "insecure_temp_file", "B110": "swallowed_exception", "B112": "swallowed_exception",
                           "B201": "debug_mode", "B202": "path_traversal", "B301": "insecure_deserialization",
                           "B302": "insecure_deserialization", "B303": "weak_crypto", "B304": "weak_crypto",
                           "B305": "weak_crypto", "B306": "insecure_temp_file", "B307": "code_injection",
                           "B308": "xss", "B311": "insecure_random", "B323": "tls_verification_disabled",
                           "B324": "weak_crypto", "B501": "tls_verification_disabled", "B506": "insecure_deserialization",
                           "B508": "weak_crypto", "B509": "weak_crypto", "B601": "command_injection",
                           "B602": "command_injection", "B603": "subprocess_usage", "B604": "command_injection",
                           "B605": "command_injection", "B606": "subprocess_usage", "B607": "subprocess_usage",
                           "B608": "sql_injection", "B609": "command_injection", "B610": "sql_injection",
                           "B611": "sql_injection", "B701": "xss", "B702": "xss", "B703": "xss", "B704": "xss"}
for _n in range(313, 321):
    _BANDIT[f"B{_n}"] = "xxe"
for _n in list(range(401, 416)):
    _BANDIT.setdefault(f"B{_n}", "risky_import")
for _n in range(502, 508):
    _BANDIT.setdefault(f"B{_n}", "weak_crypto")

_CWE_CATEGORY = {"CWE-89": "sql_injection", "CWE-78": "command_injection", "CWE-77": "command_injection",
                 "CWE-94": "code_injection", "CWE-95": "code_injection", "CWE-502": "insecure_deserialization",
                 "CWE-798": "hardcoded_secret", "CWE-259": "hardcoded_secret", "CWE-321": "hardcoded_secret",
                 "CWE-327": "weak_crypto", "CWE-328": "weak_crypto", "CWE-326": "weak_crypto", "CWE-916": "weak_crypto",
                 "CWE-330": "insecure_random", "CWE-338": "insecure_random", "CWE-22": "path_traversal",
                 "CWE-23": "path_traversal", "CWE-79": "xss", "CWE-80": "xss", "CWE-1336": "template_injection",
                 "CWE-601": "open_redirect", "CWE-611": "xxe", "CWE-295": "tls_verification_disabled",
                 "CWE-489": "debug_mode"}

_KEYWORD_CATEGORY = [("sql", "sql_injection"), ("command", "command_injection"), ("eval", "code_injection"),
                     ("pickle", "insecure_deserialization"), ("deserial", "insecure_deserialization"),
                     ("path-traversal", "path_traversal"), ("path traversal", "path_traversal"),
                     ("ssti", "template_injection"), ("template", "template_injection"), ("xss", "xss"),
                     ("redirect", "open_redirect"), ("hardcoded", "hardcoded_secret"), ("secret", "hardcoded_secret"),
                     ("debug", "debug_mode"), ("md5", "weak_crypto"), ("sha1", "weak_crypto"), ("xxe", "xxe")]

# --------------------------------------------------------------------------- data classes


@dataclass
class Finding:
    id: str = ""
    fingerprint: str = ""
    title: str = ""
    category: str = "other"
    file: str = ""
    line_start: int = 0
    line_end: int = 0
    severity: str = "Low"
    severity_rationale: str = ""
    confidence: str = "Low"
    confidence_rationale: str = ""
    stride: List[Dict[str, str]] = field(default_factory=list)
    validation_status: str = STATUS_UNCERTAIN
    validation_explanation: str = ""
    validation_checks: List[str] = field(default_factory=list)
    alerts: List[Dict] = field(default_factory=list)
    code_context: List[Dict] = field(default_factory=list)
    explanation: str = ""
    potential_impact: str = ""
    remediation: str = ""
    cwe: List[str] = field(default_factory=list)
    related_findings: List[str] = field(default_factory=list)
    human_review_status: str = HUMAN_REVIEW_PENDING

    def to_dict(self) -> Dict:
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "category": self.category,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "severity": self.severity,
            "severity_rationale": self.severity_rationale,
            "confidence": self.confidence,
            "confidence_rationale": self.confidence_rationale,
            "cwe": list(self.cwe),
            "stride": [dict(s) for s in self.stride],
            "validation": {
                "status": self.validation_status,
                "label": VALIDATION_LABELS.get(self.validation_status, self.validation_status),
                "explanation": self.validation_explanation,
                "checks": list(self.validation_checks),
            },
            "evidence": {"scanner_alerts": [dict(a) for a in self.alerts], "code_context": [dict(c) for c in self.code_context]},
            "explanation": self.explanation,
            "potential_impact": self.potential_impact,
            "recommended_remediation": self.remediation,
            "related_findings": list(self.related_findings),
            "human_review": {"status": self.human_review_status, "reviewer": None, "decision": None},
        }


@dataclass
class AnalysisResult:
    findings: List[Finding] = field(default_factory=list)
    suppressed: List[Dict] = field(default_factory=list)
    filtered_out: List[Dict] = field(default_factory=list)
    invalid_false_positive_entries: List[Dict] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    raw_alert_count: int = 0


@dataclass
class Validation:
    status: str = STATUS_UNCERTAIN
    explanation: str = ""
    checks: List[str] = field(default_factory=list)
    strong_evidence: bool = False  # concrete evidence that supports "real issue"


# --------------------------------------------------------------------------- false positives


class FalsePositiveStore:
    """Reads human-approved false positives. The agent NEVER writes to this file."""

    REQUIRED = ("id", "scanner", "rule_id", "file", "signature", "reason", "approved_by", "approved_on")

    def __init__(self, entries: Optional[List[Dict]] = None, invalid: Optional[List[Dict]] = None):
        self.entries = entries or []
        self.invalid = invalid or []

    @classmethod
    def load(cls, path: Optional[Path]) -> Tuple["FalsePositiveStore", List[str]]:
        """Load the JSON file. Returns (store, warnings). Never raises."""
        warnings: List[str] = []
        if path is None or not Path(path).is_file():
            if path is not None:
                warnings.append(f"False-positive file not found: {path} (no suppressions applied).")
            return cls(), warnings
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            warnings.append(f"False-positive file could not be read ({exc}); no suppressions applied.")
            return cls(), warnings
        raw_entries = data.get("false_positives") if isinstance(data, dict) else None
        if not isinstance(raw_entries, list):
            warnings.append("False-positive file has no 'false_positives' list; no suppressions applied.")
            return cls(), warnings
        valid: List[Dict] = []
        invalid: List[Dict] = []
        for entry in raw_entries:
            problem = cls._validate(entry)
            if problem:
                invalid.append({"entry": entry if isinstance(entry, dict) else str(entry), "problem": problem})
            else:
                valid.append(entry)
        return cls(valid, invalid), warnings

    @classmethod
    def _validate(cls, entry) -> Optional[str]:
        if not isinstance(entry, dict):
            return "entry is not an object"
        missing = [k for k in cls.REQUIRED if not str(entry.get(k, "")).strip()]
        if missing:
            return "missing/empty required field(s): " + ", ".join(missing)
        if str(entry.get("status", "approved")).lower() != "approved":
            return "status is not 'approved'"
        if any(ch in str(entry["file"]) for ch in "*?[]"):
            return "'file' must be one exact path (no wildcards)"
        return None

    def match(self, scanner: str, rule_id: str, file: str, signature: Optional[str]) -> Optional[Dict]:
        """An alert is suppressed only if scanner, rule, file AND code signature all match."""
        if not signature:
            return None
        for entry in self.entries:
            if (str(entry["scanner"]).lower() == scanner.lower() and str(entry["rule_id"]) == rule_id
                    and normalize_path(str(entry["file"])) == normalize_path(file)
                    and str(entry["signature"]) == signature):
                return entry
        return None


def compute_signature(scanner: str, rule_id: str, file: str, code_text: str) -> str:
    """Stable signature of an alert: scanner + rule + file + whitespace-normalized flagged code."""
    normalized = " ".join(code_text.split())
    digest = hashlib.sha256(f"{scanner.lower()}|{rule_id}|{normalize_path(file)}|{normalized}".encode("utf-8"))
    return digest.hexdigest()[:16]


# --------------------------------------------------------------------------- source context


class SourceCache:
    """Reads source files once and keeps their AST."""

    def __init__(self, repo_root: Path):
        self.repo_root = Path(repo_root)
        self._lines: Dict[str, Optional[List[str]]] = {}
        self._trees: Dict[str, Optional[ast.AST]] = {}

    def lines(self, path: str) -> Optional[List[str]]:
        if path not in self._lines:
            try:
                text = (self.repo_root / path).read_text(encoding="utf-8", errors="replace")
                self._lines[path] = text.splitlines()
            except OSError:
                self._lines[path] = None
        return self._lines[path]

    def tree(self, path: str) -> Optional[ast.AST]:
        if path not in self._trees:
            lines = self.lines(path)
            tree = None
            if lines is not None and path.lower().endswith(".py"):
                try:
                    tree = ast.parse("\n".join(lines))
                except SyntaxError:
                    tree = None
            self._trees[path] = tree
        return self._trees[path]


@dataclass
class CallInfo:
    name: str = ""
    arg_kind: str = "unknown"  # constant | safe_only | dynamic_formatted | dynamic_other | unknown
    shell_true: bool = False
    note: str = ""


@dataclass
class CodeContext:
    available: bool = False
    path: str = ""
    start: int = 0
    end: int = 0
    flagged_text: str = ""
    function_name: Optional[str] = None
    function_source: str = ""
    is_route_handler: bool = False
    is_test_file: bool = False
    direct_request_use: bool = False
    tainted_use: List[str] = field(default_factory=list)
    request_in_function: bool = False
    sanitizers: List[str] = field(default_factory=list)
    call: Optional[CallInfo] = None
    snippet: List[Dict] = field(default_factory=list)


_SINK_NAMES = {
    "sql_injection": {"execute", "executemany", "executescript", "raw", "text"},
    "command_injection": {"system", "popen", "run", "call", "check_call", "check_output", "popen", "getoutput", "getstatusoutput"},
    "subprocess_usage": {"run", "call", "check_call", "check_output", "popen"},
    "code_injection": {"eval", "exec"},
    "insecure_deserialization": {"loads", "load", "unsafe_load"},
    "template_injection": {"render_template_string"},
    "xss": {"markup", "mark_safe", "environment"},
    "path_traversal": {"open", "send_file", "save", "join", "remove", "extractall", "extract"},
    "open_redirect": {"redirect"},
    "xxe": {"parse", "fromstring", "xml", "parsestring"},
}
_SAFE_CASTS = {"int", "float", "len", "bool"}


def _call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr.lower()
    if isinstance(func, ast.Name):
        return func.id.lower()
    return ""


def _enclosing_function(tree: ast.AST, line: int):
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.lineno <= line <= (node.end_lineno or node.lineno):
                if best is None or node.lineno >= best.lineno:
                    best = node
    return best


def _innermost_statement(tree: ast.AST, line: int):
    best = None
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt) and node.lineno <= line <= (node.end_lineno or node.lineno):
            span = (node.end_lineno or node.lineno) - node.lineno
            if best is None or span <= best[0]:
                best = (span, node)
    return best[1] if best else None


def _is_route(func: ast.AST) -> bool:
    for deco in getattr(func, "decorator_list", []):
        text = ast.unparse(deco) if hasattr(ast, "unparse") else ""
        if re.search(r"\.(route|get|post|put|delete|patch)\(", text):
            return True
    return False


def _expr_uses_request(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id == "request":
            return True
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "input":
            return True
    return False


def _tainted_names(func: Optional[ast.AST]) -> Set[str]:
    """Names in a function that (transitively) receive request data or route parameters."""
    if func is None:
        return set()
    tainted: Set[str] = set()
    if _is_route(func):
        tainted |= {a.arg for a in func.args.args if a.arg not in ("self", "cls")}
    for _ in range(5):  # small fixed-point loop
        changed = False
        for node in ast.walk(func):
            targets, value = [], None
            if isinstance(node, ast.Assign):
                targets, value = node.targets, node.value
            elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value is not None:
                targets, value = [node.target], node.value
            if value is None:
                continue
            uses = _expr_uses_request(value) or any(isinstance(n, ast.Name) and n.id in tainted for n in ast.walk(value))
            if uses:
                for target in targets:
                    for name in ast.walk(target):
                        if isinstance(name, ast.Name) and name.id not in tainted:
                            tainted.add(name.id)
                            changed = True
        if not changed:
            break
    return tainted


def _last_assignment(scope: ast.AST, name: str, before_line: int):
    found = None
    extras = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and node.lineno < before_line:
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                if found is None or node.lineno >= found.lineno:
                    found = node
        elif isinstance(node, ast.AugAssign) and node.lineno < before_line:
            if isinstance(node.target, ast.Name) and node.target.id == name:
                extras.append(node.value)
    return found, extras


def _classify_expr(node: ast.AST, scope: Optional[ast.AST], line: int, depth: int = 0) -> str:
    """constant | safe_only | dynamic_formatted | dynamic_other"""
    def merge(kinds: List[str]) -> str:
        if any(k == "dynamic_formatted" for k in kinds):
            return "dynamic_formatted"
        if any(k == "dynamic_other" for k in kinds):
            return "dynamic_other"
        if any(k == "safe_only" for k in kinds):
            return "safe_only"
        return "constant"

    if isinstance(node, ast.Constant):
        return "constant"
    if isinstance(node, ast.JoinedStr):
        kinds = []
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                inner = _classify_expr(part.value, scope, line, depth + 1)
                kinds.append("dynamic_formatted" if inner in ("dynamic_other", "dynamic_formatted") else inner)
        return merge(kinds)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        kinds = []
        for side in (node.left, node.right):
            kind = _classify_expr(side, scope, line, depth + 1)
            kinds.append("dynamic_formatted" if kind in ("dynamic_other", "dynamic_formatted") else kind)
        return merge(kinds)
    if isinstance(node, ast.Call):
        name = _call_name(node)
        if isinstance(node.func, ast.Name) and node.func.id in _SAFE_CASTS:
            return "safe_only"
        if name == "format" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Constant):
            kinds = [_classify_expr(a, scope, line, depth + 1) for a in list(node.args) + [k.value for k in node.keywords]]
            kinds = ["dynamic_formatted" if k in ("dynamic_other", "dynamic_formatted") else k for k in kinds]
            return merge(kinds or ["constant"])
        return "dynamic_other"
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return merge([_classify_expr(e, scope, line, depth + 1) for e in node.elts] or ["constant"])
    if isinstance(node, ast.Name):
        if node.id.isupper():
            return "constant"  # module-level constant by convention
        if scope is not None and depth < 3:
            assign, extras = _last_assignment(scope, node.id, line)
            if assign is not None:
                kinds = [_classify_expr(assign.value, scope, assign.lineno, depth + 1)]
                kinds += [_classify_expr(e, scope, line, depth + 1) for e in extras]
                kinds = ["dynamic_formatted" if (k == "dynamic_other" and extras) else k for k in kinds]
                return merge(kinds)
        return "dynamic_other"
    return "dynamic_other"


def _find_call(stmt: ast.AST, category: str, start: int, end: int) -> Optional[ast.Call]:
    wanted = _SINK_NAMES.get(category, set())
    calls = [n for n in ast.walk(stmt) if isinstance(n, ast.Call)
             and n.lineno <= end and (n.end_lineno or n.lineno) >= start]
    for call in calls:
        if _call_name(call) in wanted:
            return call
    return calls[0] if calls else None


def build_context(cache: SourceCache, path: str, start: int, end: int, category: str,
                  change_set: ChangeSet, context_lines: int = 5) -> CodeContext:
    ctx = CodeContext(path=path, start=start, end=end)
    norm = path.replace("\\", "/")
    ctx.is_test_file = bool(re.search(r"(^|/)(tests?|testing)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$", norm))
    lines = cache.lines(path)
    if lines is None or start < 1:
        return ctx
    ctx.available = True
    end = max(start, min(end, len(lines)))
    ctx.flagged_text = "\n".join(lines[start - 1:end])
    first, last = max(1, start - context_lines), min(len(lines), end + context_lines)
    ctx.snippet = [{"line": n, "text": lines[n - 1], "flagged": start <= n <= end,
                    "changed": change_set.is_line_changed(path, n)} for n in range(first, last + 1)]
    tree = cache.tree(path)
    if tree is None:
        ctx.request_in_function = bool(REQUEST_DATA_RE.search(ctx.flagged_text))
        ctx.direct_request_use = ctx.request_in_function
        ctx.sanitizers = sorted(set(m.group(0).strip("( ") for m in SANITIZER_RE.finditer(ctx.flagged_text)))
        return ctx

    func = _enclosing_function(tree, start)
    stmt = _innermost_statement(tree, start)
    if func is not None:
        ctx.function_name = func.name
        ctx.function_source = "\n".join(lines[func.lineno - 1:(func.end_lineno or func.lineno)])
        ctx.is_route_handler = _is_route(func)
    ctx.request_in_function = bool(REQUEST_DATA_RE.search(ctx.function_source)) or ctx.is_route_handler
    scope = func if func is not None else tree

    if stmt is not None and not hasattr(stmt, "body"):
        ctx.flagged_text = "\n".join(lines[stmt.lineno - 1:(stmt.end_lineno or stmt.lineno)])
        stmt_node: ast.AST = stmt
    else:
        stmt_node = ast.parse("pass")  # compound statement header: fall back to line text only
    ctx.direct_request_use = _expr_uses_request(stmt_node) or bool(REQUEST_DATA_RE.search(ctx.flagged_text))
    tainted = _tainted_names(func)
    used = {n.id for n in ast.walk(stmt_node) if isinstance(n, ast.Name)} if stmt_node is not None else set()
    if not used:
        used = set(re.findall(r"[A-Za-z_]\w*", ctx.flagged_text))
    ctx.tainted_use = sorted(tainted & used)
    haystack = ctx.flagged_text + "\n" + (ctx.function_source if func is not None else "")
    ctx.sanitizers = sorted({m.group(0).rstrip("( ").strip() for m in SANITIZER_RE.finditer(haystack)})

    if _SINK_NAMES.get(category) and not isinstance(stmt_node, ast.Pass):
        call = _find_call(stmt_node, category, start, end)
        if call is not None:
            info = CallInfo(name=_call_name(call))
            info.shell_true = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                                  for k in call.keywords)
            if call.args:
                info.arg_kind = _classify_expr(call.args[0], scope, call.lineno)
                info.note = f"first argument classified as {info.arg_kind.replace('_', ' ')}"
            ctx.call = info
    return ctx


# --------------------------------------------------------------------------- classification & validation


def classify_category(alert: RawFinding) -> str:
    hint = alert.category_hint
    if hint and hint in CATEGORIES:
        return hint
    if alert.scanner == "bandit" and alert.rule_id in _BANDIT:
        return _BANDIT[alert.rule_id]
    for cwe in alert.cwe:
        if cwe in _CWE_CATEGORY:
            return _CWE_CATEGORY[cwe]
    text = f"{alert.rule_id} {alert.message}".lower()
    for needle, category in _KEYWORD_CATEGORY:
        if needle in text:
            return category
    return "other"


def _result(status: str, explanation: str, checks: List[str], strong: bool = False) -> Validation:
    return Validation(status=status, explanation=explanation, checks=checks, strong_evidence=strong)


def _scope_text(ctx: CodeContext) -> str:
    """Text used for keyword hints: the enclosing function if known, else the nearby lines."""
    if ctx.function_name:
        return ctx.function_name + " " + ctx.function_source
    return ctx.flagged_text + " " + " ".join(item["text"] for item in ctx.snippet)


def validate_category(category: str, alerts: List[RawFinding], ctx: CodeContext) -> Validation:
    """Decide whether the alert looks actionable, uncertain or a likely false positive."""
    checks: List[str] = []
    spec = CATEGORIES[category]
    if not ctx.available:
        return _result(STATUS_UNCERTAIN, "The source file could not be read, so the alert could not be validated against its code context.",
                       ["Source file not readable at analysis time."])
    where = f"function '{ctx.function_name}'" if ctx.function_name else "module level"
    checks.append(f"Code location: {where}" + (" (HTTP route handler)." if ctx.is_route_handler else "."))
    if ctx.is_test_file:
        checks.append("File is a test file (not deployed application code).")
        return _result(STATUS_FALSE_POSITIVE, "The alert is in a test file, which is normally not part of the running application.", checks)
    flagged = ctx.flagged_text

    if category == "risky_import":
        checks.append("The alert refers to an import statement only.")
        return _result(STATUS_FALSE_POSITIVE, "An import alone is not a vulnerability. Any real risk would appear as a call-level finding.", checks)

    if category == "assert_used":
        if re.search(r"admin|auth|permission|role|login|owner|csrf|token|is_staff|can_", flagged, re.I):
            checks.append("The assert statement mentions an authorization/validation term.")
            return _result(STATUS_ACTIONABLE, "assert appears to guard authorization or validation; it is skipped when Python runs with -O.", checks, True)
        checks.append("No authorization or validation term found in the assert statement.")
        return _result(STATUS_FALSE_POSITIVE, "assert looks like an internal sanity check, not a security control.", checks)

    if category == "hardcoded_secret":
        literals = re.findall(r"""["']([^"']*)["']""", flagged)
        if re.search(r"os\.environ|getenv|environ\.get|config\(", flagged):
            checks.append("The value is read from the environment/config, not hardcoded.")
            return _result(STATUS_FALSE_POSITIVE, "The secret is loaded from configuration at runtime.", checks)
        labels = {"", "password", "passwd", "pwd", "token", "secret", "secret_key", "bearer", "api_key", "apikey", "username", "user"}
        non_empty = [v for v in literals if v.lower() not in labels and len(v) > 0]
        if not non_empty:
            checks.append(f"String value(s) {literals or []} look like field names/labels, not a real secret.")
            return _result(STATUS_FALSE_POSITIVE, "The literal is a label (e.g. a form field name), not a credential value.", checks)
        checks.append("A non-trivial string literal is assigned to a secret/credential variable in source code.")
        is_flask_secret = bool(re.search(r"secret_key", flagged, re.I))
        if is_flask_secret:
            checks.append("The variable is a Flask SECRET_KEY: it signs session cookies.")
        return _result(STATUS_ACTIONABLE, "A literal value is stored in source code for a secret/credential.", checks, is_flask_secret or len(non_empty[0]) >= 8)

    if category == "weak_crypto":
        if re.search(r"usedforsecurity\s*=\s*False", flagged):
            checks.append("usedforsecurity=False is set explicitly.")
            return _result(STATUS_FALSE_POSITIVE, "The weak hash is explicitly marked as not used for security.", checks)
        words = SECURITY_WORDS.findall(_scope_text(ctx))
        if words:
            checks.append(f"Security-related terms near the call: {sorted(set(w.lower() for w in words))}.")
            return _result(STATUS_ACTIONABLE, "A weak algorithm is used close to security-sensitive code (passwords/tokens/flags).", checks, True)
        checks.append("No security-related terms found near the call (could be a checksum or cache key).")
        return _result(STATUS_UNCERTAIN, "A weak algorithm is used, but nothing shows it protects a security-sensitive value.", checks)

    if category == "insecure_random":
        words = SECURITY_WORDS.findall(_scope_text(ctx))
        if words:
            checks.append(f"Security-related terms near random usage: {sorted(set(w.lower() for w in words))}.")
            return _result(STATUS_ACTIONABLE, "random is used near token/flag/password logic where unpredictability matters.", checks, True)
        checks.append("No security-related terms found near the random call.")
        return _result(STATUS_FALSE_POSITIVE, "random seems to be used for non-security purposes (e.g. shuffling or sampling).", checks)

    if category == "debug_mode":
        if re.search(r"debug\s*=\s*True", flagged):
            checks.append("debug=True is a literal in the code.")
            return _result(STATUS_ACTIONABLE, "The application is started with debug mode hardcoded on.", checks, True)
        if re.search(r"environ|getenv|config", flagged):
            checks.append("Debug flag comes from environment/configuration.")
            return _result(STATUS_FALSE_POSITIVE, "Debug mode is configurable rather than hardcoded.", checks)
        return _result(STATUS_UNCERTAIN, "Debug mode may be enabled; the source does not show the value.", checks)

    if category == "tls_verification_disabled":
        if re.search(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False", flagged):
            checks.append("Certificate verification is disabled with a literal value.")
            return _result(STATUS_ACTIONABLE, "TLS verification is explicitly turned off.", checks, True)
        return _result(STATUS_UNCERTAIN, "TLS verification may be weakened; the exact setting is not visible.", checks)

    if category == "bind_all_interfaces":
        checks.append("Binding to 0.0.0.0 is common inside containers; exposure depends on deployment.")
        return _result(STATUS_UNCERTAIN, "The service listens on all interfaces. Whether this is a risk depends on how it is deployed.", checks)

    if category == "insecure_temp_file":
        checks.append("Temporary file handling needs a look at how the path is used.")
        return _result(STATUS_UNCERTAIN, "A predictable temporary path may be used; impact depends on the environment.", checks)

    if category == "swallowed_exception":
        words = SECURITY_WORDS.findall((ctx.function_name or "") + " " + ctx.function_source[:400])
        if words:
            checks.append(f"The function deals with security-related terms: {sorted(set(w.lower() for w in words))}.")
            return _result(STATUS_UNCERTAIN, "Errors are ignored inside security-related code; failures could go unnoticed.", checks)
        checks.append("No security-related terms in the enclosing function.")
        return _result(STATUS_FALSE_POSITIVE, "An ignored exception in non-security code is a code-quality issue rather than a vulnerability.", checks)

    if category == "xss" and re.search(r"autoescape\s*=\s*False", flagged):
        checks.append("autoescape=False is set explicitly.")
        return _result(STATUS_ACTIONABLE, "Template auto-escaping is explicitly disabled.", checks, True)

    if category == "other":
        checks.append("No category-specific validation rule exists for this alert.")
        return _result(STATUS_UNCERTAIN, "The agent does not know this rule well enough to validate it; a human must triage it.", checks)

    return _validate_call(category, alerts, ctx, checks)


def _validate_call(category: str, alerts: List[RawFinding], ctx: CodeContext, checks: List[str]) -> Validation:
    call = ctx.call
    taint_trace = any(a.extra.get("dataflow_trace") for a in alerts)
    if call is not None:
        checks.append(f"Dangerous call '{call.name}': {call.note or 'argument not analysed'}" + (" (shell=True)." if call.shell_true else "."))
    else:
        checks.append("The dangerous call could not be located in the syntax tree (analysis limited to text matching).")

    if call is not None and call.arg_kind in ("constant", "safe_only"):
        what = "a constant" if call.arg_kind == "constant" else "only values cast with int()/float()/len()"
        return _result(STATUS_FALSE_POSITIVE, f"The value passed to the call is {what}, so attacker-controlled text cannot reach it here.", checks)

    if taint_trace:
        checks.append("Semgrep taint analysis traced request-controlled data to this sink.")
        evidence, strong = "Semgrep taint-mode traced request data to the sink.", True
    elif ctx.direct_request_use:
        checks.append("The statement uses request/user input directly.")
        evidence, strong = "The flagged statement uses user input directly.", True
    elif ctx.tainted_use:
        checks.append(f"Variable(s) {ctx.tainted_use} (derived from request data or route parameters) are used in the statement.")
        evidence, strong = f"User-controlled variable(s) {ctx.tainted_use} reach the statement.", True
    else:
        evidence, strong = "", False

    if strong:
        if ctx.sanitizers and not taint_trace:
            checks.append(f"Possible validation/sanitization nearby: {ctx.sanitizers}. Effectiveness not verified.")
            return _result(STATUS_UNCERTAIN, f"{evidence} A sanitizer-like call exists in the function ({', '.join(ctx.sanitizers)}); a human must verify it really protects this sink.", checks)
        if ctx.sanitizers:
            checks.append(f"Sanitizer-like calls exist in the function: {ctx.sanitizers} (not applied on the traced path according to Semgrep).")
        if call is not None and call.arg_kind == "unknown":
            checks.append("Argument could not be classified.")
        return _result(STATUS_ACTIONABLE, f"{evidence} No effective sanitization was detected.", checks, True)

    if ctx.request_in_function:
        checks.append("Request data is used in the same function, but the agent could not show that it reaches the sink.")
    else:
        checks.append("No request data found in the same function; the value may come from another function or module (cross-file data flow is not analysed).")
    return _result(STATUS_UNCERTAIN, "The call is dynamic, but the agent found no direct evidence that attacker-controlled input reaches it.", checks)


# --------------------------------------------------------------------------- severity & confidence


def _level(name: str) -> int:
    return SEVERITY_LEVELS.index(name)


def compute_severity(category: str, status: str, alerts: List[RawFinding]) -> Tuple[str, str]:
    spec = CATEGORIES[category]
    base = spec["base"]
    if category == "other":
        reported = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        base = max([reported.get(a.severity, 1) for a in alerts] or [1])
    base_name = SEVERITY_LEVELS[base]
    if status == STATUS_FALSE_POSITIVE:
        return "Informational", (f"Typical impact of this category would be {base_name}, but the agent judged the alert a likely false positive, so it is listed as Informational.")
    if status == STATUS_UNCERTAIN and spec["kind"] == "call" and base > 1:
        return SEVERITY_LEVELS[base - 1], (f"Typical impact of this category is {base_name}; lowered one level because the agent found no direct evidence that attacker input reaches the code.")
    if status == STATUS_UNCERTAIN:
        return base_name, f"Typical impact of this category is {base_name}; validation was uncertain so the base level is kept."
    return base_name, f"Typical impact of this category is {base_name}; the code context supports that the issue may be exploitable."


def compute_confidence(status: str, alerts: List[RawFinding], strong: bool) -> Tuple[str, str]:
    scanners = sorted({a.scanner for a in alerts})
    points, reasons = 0, []
    if len(scanners) >= 2:
        points += 1
        reasons.append(f"{len(scanners)} different scanners agree ({', '.join(scanners)})")
    if strong and status == STATUS_ACTIONABLE:
        points += 1
        reasons.append("source-code context provides concrete supporting evidence")
    if any(a.confidence == "high" for a in alerts):
        points += 1
        reasons.append("a scanner rated its own confidence as high")
    if status == STATUS_FALSE_POSITIVE:
        return "Low", "Confidence that this is a real issue is Low because the agent judged it a likely false positive."
    level = CONFIDENCE_LEVELS[min(points, 2)]
    if status == STATUS_UNCERTAIN and level == "High":
        level = "Medium"
        reasons.append("capped at Medium because validation was uncertain")
    if not reasons:
        reasons.append("only a single scanner flagged this and no supporting context was found")
    return level, f"Confidence in the finding being real: {level} - " + "; ".join(reasons) + "."


# --------------------------------------------------------------------------- filtering & correlation


def filter_to_changed_lines(alerts: List[RawFinding], change_set: ChangeSet) -> Tuple[List[RawFinding], List[Tuple[RawFinding, str]]]:
    """Keep only alerts that overlap lines added/modified by the change."""
    kept: List[RawFinding] = []
    dropped: List[Tuple[RawFinding, str]] = []
    for alert in alerts:
        changed = change_set.get(alert.file)
        if changed is None:
            dropped.append((alert, "file is not part of the change"))
        elif changed.is_deleted:
            dropped.append((alert, "file was deleted"))
        elif change_set.is_line_changed(alert.file, alert.line, alert.end_line):
            kept.append(alert)
        else:
            dropped.append((alert, "alert is on lines that were not changed"))
    return kept, dropped


def correlate(alerts: List[Tuple[RawFinding, str]]) -> List[Tuple[str, List[RawFinding]]]:
    """Group classified alerts that describe the same issue.

    Two alerts belong together when they are in the same file, have the same
    category and either (a) their line ranges overlap, or (b) they come from
    *different* scanners and are at most ``CORRELATION_LINE_TOLERANCE`` lines apart
    (e.g. Bandit flags the line that builds a query, Semgrep the line that
    executes it). Exact duplicates are dropped.
    """
    unique: Dict[Tuple, Tuple[RawFinding, str]] = {}
    for alert, category in alerts:
        unique.setdefault((alert.scanner, alert.rule_id, alert.file, alert.line, alert.end_line), (alert, category))
    ordered = sorted(unique.values(), key=lambda pair: (pair[0].file, pair[1], pair[0].line, pair[0].end_line))

    clusters: List[Tuple[str, List[RawFinding]]] = []
    for alert, category in ordered:
        target = None
        for cat, members in clusters:
            if cat != category or members[0].file != alert.file:
                continue
            overlaps = any(alert.line <= m.end_line and m.line <= alert.end_line for m in members)
            near = (alert.scanner not in {m.scanner for m in members}
                    and any(alert.line <= m.end_line + CORRELATION_LINE_TOLERANCE
                            and m.line <= alert.end_line + CORRELATION_LINE_TOLERANCE for m in members))
            if overlaps or near:
                target = members
                break
        if target is None:
            clusters.append((category, [alert]))
        else:
            target.append(alert)
    return clusters


# --------------------------------------------------------------------------- analyzer


class SecurityAnalyzer:
    """Turns raw scanner alerts into validated, explained findings."""

    def __init__(self, repo_root: Path, change_set: ChangeSet, fp_store: Optional[FalsePositiveStore] = None,
                 context_lines: int = 5):
        self.repo_root = Path(repo_root)
        self.change_set = change_set
        self.fp_store = fp_store or FalsePositiveStore()
        self.context_lines = context_lines
        self.cache = SourceCache(self.repo_root)

    def _signature_for(self, alert: RawFinding) -> Optional[str]:
        lines = self.cache.lines(alert.file)
        if lines is None or alert.line < 1:
            return None
        text = "\n".join(lines[alert.line - 1:min(alert.end_line, alert.line + 4)])
        return compute_signature(alert.scanner, alert.rule_id, alert.file, text)

    def analyze(self, raw_alerts: List[RawFinding]) -> AnalysisResult:
        result = AnalysisResult(raw_alert_count=len(raw_alerts))
        result.invalid_false_positive_entries = list(self.fp_store.invalid)

        in_scope, dropped = filter_to_changed_lines(raw_alerts, self.change_set)
        result.filtered_out = [dict(alert.to_dict(), reason=reason) for alert, reason in dropped]

        active: List[Tuple[RawFinding, str]] = []
        for alert in in_scope:
            alert.extra["signature"] = self._signature_for(alert)
            entry = self.fp_store.match(alert.scanner, alert.rule_id, alert.file, alert.extra["signature"])
            if entry:
                result.suppressed.append({
                    "false_positive_id": entry["id"], "scanner": alert.scanner, "rule_id": alert.rule_id,
                    "file": alert.file, "line": alert.line, "signature": alert.extra["signature"],
                    "reason": entry["reason"], "approved_by": entry["approved_by"], "approved_on": entry["approved_on"],
                    "review_reference": entry.get("review_reference", ""),
                })
                continue
            active.append((alert, classify_category(alert)))

        findings: List[Finding] = []
        for category, group in correlate(active):
            try:
                findings.append(self._build_finding(category, group))
            except Exception as exc:  # one broken finding must not stop the review
                result.warnings.append(f"Could not analyze alert group {group[0].scanner}:{group[0].rule_id} at "
                                       f"{group[0].file}:{group[0].line}: {exc}")
        findings.sort(key=lambda f: (-_level(f.severity), f.validation_status != STATUS_ACTIONABLE, f.file, f.line_start))
        for index, finding in enumerate(findings, start=1):
            finding.id = f"SR-{index:03d}"
        self._link_related(findings)
        result.findings = findings
        return result

    def _build_finding(self, category: str, group: List[RawFinding]) -> Finding:
        spec = CATEGORIES[category]
        start = min(a.line for a in group)
        end = max(a.end_line for a in group)
        file = group[0].file
        ctx = build_context(self.cache, file, start, end, category, self.change_set, self.context_lines)
        validation = validate_category(category, group, ctx)
        severity, sev_reason = compute_severity(category, validation.status, group)
        confidence, conf_reason = compute_confidence(validation.status, group, validation.strong_evidence)

        cwe: List[str] = []
        for alert in group:
            for item in alert.cwe:
                if item not in cwe:
                    cwe.append(item)
        scanners = sorted({a.scanner for a in group})
        rules = ", ".join(f"{a.scanner}:{a.rule_id}" for a in group)
        explanation = (f"{len(group)} scanner alert(s) from {', '.join(scanners)} point at {file}:{start}"
                       f"{'-' + str(end) if end != start else ''} ({rules}). Scanner message: {group[0].message.strip()}")
        fingerprint_src = ctx.flagged_text if ctx.available else f"{file}:{start}"
        fingerprint = hashlib.sha256(f"{file}|{category}|{' '.join(fingerprint_src.split())}".encode()).hexdigest()[:12]
        stride = [{"category": name, "reason": reason} for name, reason in spec["stride"]]
        if not stride:
            stride = [{"category": "Not mapped", "reason": "No direct STRIDE threat could be derived for this alert; a human should decide whether one applies."}]

        return Finding(
            fingerprint=fingerprint, title=spec["title"] if category != "other" else group[0].title.capitalize(),
            category=category, file=file, line_start=start, line_end=end, severity=severity,
            severity_rationale=sev_reason, confidence=confidence, confidence_rationale=conf_reason, stride=stride,
            validation_status=validation.status, validation_explanation=validation.explanation,
            validation_checks=validation.checks,
            alerts=[{**a.to_dict(), "signature": a.extra.get("signature")} for a in group],
            code_context=ctx.snippet, explanation=explanation, potential_impact=spec["impact"],
            remediation=spec["remediation"], cwe=cwe,
        )

    @staticmethod
    def _link_related(findings: List[Finding]) -> None:
        for a in findings:
            for b in findings:
                if a is b or a.file != b.file or a.category == b.category:
                    continue
                if a.line_start <= b.line_end and b.line_start <= a.line_end:
                    a.related_findings.append(b.id)
