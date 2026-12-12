import subprocess
from pathlib import Path

import pytest

from security_agent.pr_analyzer import (ChangedFile, ChangeSet, GitError, analyze_diff_text, analyze_local,
                                        analyze_revisions, parse_unified_diff)

DIFF = """diff --git a/app.py b/app.py
index 111..222 100644
--- a/app.py
+++ b/app.py
@@ -3,0 +4,2 @@ def x():
+one = 1
+two = 2
@@ -10 +12 @@
-old
+new
diff --git a/old_name.py b/new_name.py
similarity index 90%
rename from old_name.py
rename to new_name.py
--- a/old_name.py
+++ b/new_name.py
@@ -1 +1 @@
-a = 1
+--- looks like a header but is content
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
diff --git a/fresh.py b/fresh.py
new file mode 100644
--- /dev/null
+++ b/fresh.py
@@ -0,0 +1,3 @@
+a
+b
+c
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
"""


def git(repo: Path, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


@pytest.fixture()
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    git(tmp_path, "config", "user.email", "t@example.com")
    git(tmp_path, "config", "user.name", "Test")
    (tmp_path / "app.py").write_text("a = 1\nb = 2\nc = 3\n")
    (tmp_path / "keep.py").write_text("x = 1\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def test_parse_added_and_modified_lines():
    files = {f.path: f for f in parse_unified_diff(DIFF)}
    assert files["app.py"].added_lines == [4, 5, 12]
    assert files["app.py"].status == "modified"
    assert files["app.py"].line_ranges() == [(4, 5), (12, 12)]
    assert files["app.py"].removed_line_count == 1


def test_parse_rename_deleted_added_binary():
    files = {f.path: f for f in parse_unified_diff(DIFF)}
    renamed = files["new_name.py"]
    assert renamed.status == "renamed" and renamed.old_path == "old_name.py"
    assert renamed.added_lines == [1]  # content line starting with '---' is not mistaken for a header
    assert files["gone.py"].status == "deleted" and files["gone.py"].added_lines == []
    assert files["fresh.py"].status == "added" and files["fresh.py"].added_lines == [1, 2, 3]
    assert files["logo.png"].is_binary


def test_changeset_line_checks_and_scannable():
    cs = ChangeSet(files=parse_unified_diff(DIFF))
    assert cs.is_line_changed("app.py", 4)
    assert cs.is_line_changed("app.py", 3, 4)  # range overlaps a changed line
    assert not cs.is_line_changed("app.py", 6, 11)
    assert not cs.is_line_changed("gone.py", 1)  # deleted file never has changed lines
    assert not cs.is_line_changed("unknown.py", 1)
    scannable = {f.path for f in cs.scannable_files()}
    assert "gone.py" not in scannable and "logo.png" not in scannable and "app.py" in scannable


def test_analyze_revisions_with_real_git(repo):
    git(repo, "checkout", "-q", "-b", "feature")
    (repo / "app.py").write_text("a = 1\nb = 22\nc = 3\nd = 4\n")
    (repo / "new.py").write_text("print('hi')\n")
    (repo / "keep.py").unlink()
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "feature")

    cs = analyze_revisions(repo, "main", "feature")
    files = {f.path: f for f in cs.files}
    assert cs.mode == "revisions" and cs.base_sha and cs.head_sha
    assert files["app.py"].added_lines == [2, 4]
    assert files["new.py"].status == "added"
    assert files["keep.py"].status == "deleted"


def test_analyze_revisions_bad_revision(repo):
    with pytest.raises(GitError):
        analyze_revisions(repo, "does-not-exist", "HEAD")


def test_analyze_local_includes_untracked(repo):
    (repo / "app.py").write_text("a = 1\nb = 2\nc = 3\nnew_line = 4\n")
    (repo / "untracked.py").write_text("x = 1\ny = 2\n")
    cs = analyze_local(repo)
    files = {f.path: f for f in cs.files}
    assert files["app.py"].added_lines == [4]
    assert files["untracked.py"].added_lines == [1, 2]
    assert "untracked.py" not in {f.path for f in analyze_local(repo, include_untracked=False).files}


def test_analyze_diff_text_needs_no_git():
    cs = analyze_diff_text(DIFF, source="pr.diff")
    assert cs.mode == "diff-file" and len(cs.files) == 5
