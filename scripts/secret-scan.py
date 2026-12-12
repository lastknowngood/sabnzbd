#!/usr/bin/env python3
"""Local secret & credential scanner for pre-commit, pre-push, and manual runs.

Runs purely on Python's standard library (zero external dependencies required)
and additionally delegates to ``gitleaks`` when installed in PATH.

Usage:
    python scripts/secret-scan.py --staged   # pre-commit hook
    python scripts/secret-scan.py --push     # pre-push hook
    python scripts/secret-scan.py --all      # full tracked tree + recent commits
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys

FORBIDDEN_FILE_RE = re.compile(
    r"(?:^|/)(?:"
    r"sabnzbd\.ini|"
    r"passwords\.json|"
    r"saved_searches\.json|"
    r"admin/|"
    r"\.env(?:\.(?!example$|sample$|template$|dist$).*)?"
    r")$",
    re.IGNORECASE,
)

SKIP_PATH_PREFIXES = (
    "tests/data/",
    "po/",
    "scripts/secret-scan.py",
    ".github/workflows/secret-scan.yml",
    ".gitleaks.toml",
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("usenext_account", re.compile(r"\b(?:avi|usn)-[0-9a-zA-Z]{4,}\b")),
    ("hex_api_key", re.compile(r"""(?:api[_-]?key|nzb[_-]?key)\s*[:=]\s*['"][0-9a-fA-F]{20,}['"]""", re.IGNORECASE)),
    ("local_user_path", re.compile(r"(?:C:\\Users\\|/Users/)[A-Za-z0-9._-]+(?:\\|/)")),
]


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, encoding="utf-8", errors="replace")


def _is_skipped(path: str) -> bool:
    norm = path.replace("\\", "/")
    return any(norm == p or norm.startswith(p) for p in SKIP_PATH_PREFIXES)


def _check_filenames(paths: list[str]) -> list[str]:
    errors = []
    for path in paths:
        norm = path.replace("\\", "/")
        if FORBIDDEN_FILE_RE.search(norm):
            errors.append(f"[FORBIDDEN FILE] {norm}")
    return errors


def _scan_diff_text(diff_text: str) -> list[str]:
    errors = []
    current_file = "<unknown>"
    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        if _is_skipped(current_file):
            continue
        added = line[1:]
        for name, pattern in SECRET_PATTERNS:
            if pattern.search(added):
                snippet = added.strip()
                if len(snippet) > 90:
                    snippet = snippet[:87] + "..."
                errors.append(f"[{name}] {current_file}: {snippet}")
    return errors


def _run_gitleaks(mode: str) -> list[str]:
    gitleaks = shutil.which("gitleaks")
    if not gitleaks:
        return []
    if mode == "staged":
        cmd = [gitleaks, "protect", "--staged", "--redact", "--config", ".gitleaks.toml"]
    elif mode == "push":
        cmd = [gitleaks, "git", ".", "--log-opts=HEAD~20..HEAD", "--redact", "--config", ".gitleaks.toml"]
    else:
        cmd = [gitleaks, "dir", ".", "--redact", "--config", ".gitleaks.toml"]
    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if result.returncode != 0:
        return [f"[gitleaks] {result.stdout.strip() or result.stderr.strip()}"]
    return []


def main() -> int:
    parser = argparse.ArgumentParser(description="Local secret and credential scanner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="Scan staged files and diff (pre-commit)")
    group.add_argument("--push", action="store_true", help="Scan commits to be pushed (pre-push)")
    group.add_argument("--all", action="store_true", help="Scan all tracked files and recent commits")
    args = parser.parse_args()

    errors: list[str] = []
    if args.staged:
        files = [f for f in _git("diff", "--cached", "--name-only", "--diff-filter=ACMR").splitlines() if f]
        errors.extend(_check_filenames(files))
        diff = _git("diff", "--cached", "--unified=0")
        errors.extend(_scan_diff_text(diff))
        errors.extend(_run_gitleaks("staged"))
    elif args.push:
        tracked = [f for f in _git("ls-files").splitlines() if f]
        errors.extend(_check_filenames(tracked))
        try:
            diff = _git("log", "-p", "@{u}..HEAD")
        except subprocess.CalledProcessError:
            diff = _git("log", "-p", "-n", "20")
        errors.extend(_scan_diff_text(diff))
        errors.extend(_run_gitleaks("push"))
    else:
        tracked = [f for f in _git("ls-files").splitlines() if f]
        errors.extend(_check_filenames(tracked))
        diff = _git("log", "-p", "-n", "20")
        errors.extend(_scan_diff_text(diff))
        errors.extend(_run_gitleaks("all"))

    if errors:
        print("SECRET SCAN BLOCKED! Potential credentials/secrets detected:", file=sys.stderr)
        for err in errors[:30]:
            print(f"  - {err}", file=sys.stderr)
        if len(errors) > 30:
            print(f"  ... and {len(errors) - 30} more", file=sys.stderr)
        return 1

    print("Local secret scan passed (0 issues).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
