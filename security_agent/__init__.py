"""CyberRange Security Review Agent.

A local, human-in-the-loop security review helper for Git changes. It runs
Bandit and Semgrep on the files changed in a PR/diff, keeps only findings on
changed lines, validates them with source-code context (rule-based analysis,
no LLM), maps them to STRIDE and writes Markdown + JSON reports.

The agent never modifies, commits or merges source code.
"""

__version__ = "2.0.0"
__title__ = "CyberRange Security Review Agent"
__analysis_method__ = "rule-based contextual analysis (no LLM)"

__all__ = ["__version__", "__title__", "__analysis_method__"]
