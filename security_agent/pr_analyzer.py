"""Changed-file / changed-line detection.

This module turns a Git diff into a :class:`ChangeSet`: which files changed,
how (added / modified / deleted / renamed) and which *new-side* line numbers
were added or modified. Everything else in the agent uses this information to
restrict findings to the code that is part of the change.

It only needs a local ``git`` executable - no GitHub API access or token.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# SHA of Git's well-known empty tree (used when the repository has no commits yet).
EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

MAX_UNTRACKED_FILE_BYTES = 1_000_000

STATUS_ADDED = "added"
STATUS_MODIFIED = "modified"
STATUS_DELETED = "deleted"
STATUS_RENAMED = "renamed"

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DIFF_GIT_RE = re.compile(r'^diff --git "?a/(.+?)"? "?b/(.+?)"?$')


class GitError(RuntimeError):
    """Raised when a git command fails or a revision cannot be resolved."""


@dataclass
class ChangedFile:
    """One file touched by the change."""

    path: str  # path on the "head" side (new path for renames)
    status: str = STATUS_MODIFIED
    old_path: Optional[str] = None
    added_lines: List[int] = field(default_factory=list)  # new-side line numbers
    removed_line_count: int = 0
    is_binary: bool = False

    @property
    def is_deleted(self) -> bool:
        return self.status == STATUS_DELETED

    def line_ranges(self) -> List[Tuple[int, int]]:
        """Compress ``added_lines`` into inclusive (start, end) ranges."""
        ranges: List[Tuple[int, int]] = []
        for number in sorted(set(self.added_lines)):
            if ranges and number == ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], number)
            else:
                ranges.append((number, number))
        return ranges

    def to_dict(self) -> Dict:
        ranges = self.line_ranges()
        return {
            "path": self.path,
            "status": self.status,
            "old_path": self.old_path,
            "is_binary": self.is_binary,
            "added_line_count": len(set(self.added_lines)),
            "removed_line_count": self.removed_line_count,
            "changed_line_ranges": [f"{a}-{b}" if a != b else str(a) for a, b in ranges],
        }


@dataclass
class ChangeSet:
    """All changes of one review run."""

    files: List[ChangedFile] = field(default_factory=list)
    mode: str = "revisions"  # revisions | local | diff-file
    description: str = ""
    base: Optional[str] = None
    head: Optional[str] = None
    base_sha: Optional[str] = None
    head_sha: Optional[str] = None
    warnings: List[str] = field(default_factory=list)

    def get(self, path: str) -> Optional[ChangedFile]:
        path = normalize_path(path)
        for changed in self.files:
            if changed.path == path:
                return changed
        return None

    def scannable_files(self) -> List[ChangedFile]:
        """Files that still exist on the head side and are text."""
        return [f for f in self.files if not f.is_deleted and not f.is_binary]

    def is_line_changed(self, path: str, start: int, end: Optional[int] = None) -> bool:
        """True if any line in ``start..end`` is an added/modified line of ``path``."""
        changed = self.get(path)
        if changed is None or changed.is_deleted or changed.is_binary:
            return False
        end = start if end is None or end < start else end
        added = set(changed.added_lines)
        return any(line in added for line in range(start, end + 1))

    def to_dict(self) -> Dict:
        return {
            "mode": self.mode,
            "description": self.description,
            "base": self.base,
            "head": self.head,
            "base_sha": self.base_sha,
            "head_sha": self.head_sha,
            "files": [f.to_dict() for f in self.files],
        }


# --------------------------------------------------------------------------- helpers


def normalize_path(path: str) -> str:
    """Return a POSIX style, repo-relative path without ``./`` prefix."""
    path = path.strip().replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def _unquote(path: str) -> str:
    path = path.strip()
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        path = path[1:-1]
    return path


def _strip_prefix(path: str) -> str:
    path = _unquote(path)
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


# --------------------------------------------------------------------------- diff parsing


def parse_unified_diff(diff_text: str) -> List[ChangedFile]:
    """Parse the output of ``git diff`` (any context size) into ``ChangedFile`` objects.

    Only the *new* side line numbers of added lines are recorded. Pure
    deletions therefore never produce changed lines.
    """
    files: List[ChangedFile] = []
    current: Optional[ChangedFile] = None
    old_remaining = new_remaining = 0
    new_line = 0

    for raw in diff_text.splitlines():
        in_hunk = old_remaining > 0 or new_remaining > 0
        if in_hunk and current is not None:
            if raw.startswith("+"):
                current.added_lines.append(new_line)
                new_line += 1
                new_remaining -= 1
            elif raw.startswith("-"):
                current.removed_line_count += 1
                old_remaining -= 1
            elif raw.startswith("\\"):  # "\ No newline at end of file"
                pass
            else:  # context line
                new_line += 1
                old_remaining -= 1
                new_remaining -= 1
            continue

        if raw.startswith("diff --git "):
            match = _DIFF_GIT_RE.match(raw)
            old_p, new_p = (match.group(1), match.group(2)) if match else ("", "")
            current = ChangedFile(path=normalize_path(new_p), old_path=normalize_path(old_p) or None)
            files.append(current)
        elif current is None:
            continue
        elif raw.startswith("new file mode"):
            current.status = STATUS_ADDED
        elif raw.startswith("deleted file mode"):
            current.status = STATUS_DELETED
        elif raw.startswith("rename from "):
            current.status = STATUS_RENAMED
            current.old_path = normalize_path(_unquote(raw[len("rename from "):]))
        elif raw.startswith("rename to "):
            current.status = STATUS_RENAMED
            current.path = normalize_path(_unquote(raw[len("rename to "):]))
        elif raw.startswith("Binary files") or raw.startswith("GIT binary patch"):
            current.is_binary = True
        elif raw.startswith("--- "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current.status = STATUS_ADDED
            else:
                current.old_path = normalize_path(_strip_prefix(target))
        elif raw.startswith("+++ "):
            target = raw[4:].strip()
            if target == "/dev/null":
                current.status = STATUS_DELETED
                if current.old_path:
                    current.path = current.old_path
            else:
                current.path = normalize_path(_strip_prefix(target))
        else:
            hunk = _HUNK_RE.match(raw)
            if hunk:
                old_remaining = int(hunk.group(2)) if hunk.group(2) is not None else 1
                new_remaining = int(hunk.group(4)) if hunk.group(4) is not None else 1
                new_line = int(hunk.group(3))
    for changed in files:
        if changed.status == STATUS_MODIFIED and changed.old_path and changed.old_path != changed.path:
            changed.status = STATUS_RENAMED
        if changed.status != STATUS_RENAMED:
            changed.old_path = None  # only renames keep a distinct old path
        changed.added_lines = sorted(set(changed.added_lines))
    return files


# --------------------------------------------------------------------------- git access


def _git(repo: Path, *args: str) -> str:
    cmd = ["git", "-c", "core.quotepath=false", "-C", str(repo), *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError as exc:
        raise GitError("The 'git' executable was not found. Install Git to use revision/local modes.") from exc
    if proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def _resolve(repo: Path, revision: str) -> str:
    return _git(repo, "rev-parse", "--verify", f"{revision}^{{commit}}").strip()


def analyze_revisions(repo: Path, base: str, head: str = "HEAD") -> ChangeSet:
    """Changes introduced by ``head`` relative to ``base`` (PR semantics: ``base...head``)."""
    repo = Path(repo)
    base_sha = _resolve(repo, base)
    head_sha = _resolve(repo, head)
    diff = _git(repo, "diff", "--no-color", "--no-ext-diff", "-U0", "--find-renames", f"{base_sha}...{head_sha}")
    change_set = ChangeSet(
        files=parse_unified_diff(diff),
        mode="revisions",
        description=f"Git revisions {base}...{head}",
        base=base,
        head=head,
        base_sha=base_sha,
        head_sha=head_sha,
    )
    return change_set


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return b"\0" in handle.read(8000)
    except OSError:
        return True


def analyze_local(repo: Path, include_untracked: bool = True) -> ChangeSet:
    """Uncommitted work (staged + unstaged) compared with ``HEAD``; optionally untracked files."""
    repo = Path(repo)
    try:
        base_sha: Optional[str] = _resolve(repo, "HEAD")
        base_ref = base_sha
    except GitError:
        base_sha, base_ref = None, EMPTY_TREE_SHA
    diff = _git(repo, "diff", "--no-color", "--no-ext-diff", "-U0", "--find-renames", base_ref)
    files = parse_unified_diff(diff)
    warnings: List[str] = []

    if include_untracked:
        listing = _git(repo, "ls-files", "--others", "--exclude-standard", "-z")
        known = {f.path for f in files}
        for name in [n for n in listing.split("\0") if n]:
            path = normalize_path(name)
            full = repo / path
            if path in known or not full.is_file():
                continue
            if _looks_binary(full) or full.stat().st_size > MAX_UNTRACKED_FILE_BYTES:
                warnings.append(f"Untracked file skipped (binary or larger than 1 MB): {path}")
                continue
            line_count = len(full.read_text(encoding="utf-8", errors="replace").splitlines())
            files.append(ChangedFile(path=path, status=STATUS_ADDED, added_lines=list(range(1, line_count + 1))))

    return ChangeSet(
        files=files,
        mode="local",
        description="Local working tree changes compared with HEAD"
        + (" (including untracked files)" if include_untracked else ""),
        base="HEAD",
        head="WORKING-TREE",
        base_sha=base_sha,
        head_sha=None,
        warnings=warnings,
    )


def analyze_diff_text(diff_text: str, source: str = "diff file") -> ChangeSet:
    """Build a ChangeSet from an existing unified diff (file or stdin)."""
    return ChangeSet(files=parse_unified_diff(diff_text), mode="diff-file", description=f"Unified diff from {source}")


def current_head_sha(repo: Path) -> Optional[str]:
    try:
        return _resolve(Path(repo), "HEAD")
    except GitError:
        return None
