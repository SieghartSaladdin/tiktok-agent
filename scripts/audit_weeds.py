#!/usr/bin/env python3
"""Scan a repository for common AI-agent codebase weeds and emit structured JSON."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "coverage",
}

SLASH_COMMENT_EXTS = {
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".swift",
    ".vue",
    ".svelte",
    ".php",
    ".dart",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".hpp",
    ".scala",
}
HASH_COMMENT_EXTS = {".py", ".rb", ".php"}
HTML_COMMENT_EXTS = {".vue", ".svelte"}
CODE_EXTS = SLASH_COMMENT_EXTS | HASH_COMMENT_EXTS

PROSE_RULE_NAMES = {
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    "copilot-instructions.md",
}
PROSE_RULE_DIRS = (
    ".cursor/rules/",
    ".agents/rules/",
    ".claude/rules/",
    ".windsurf/rules/",
)

CODE_PATTERNS: dict[str, re.Pattern[str]] = {
    "imperative_timer": re.compile(
        r"\b(setTimeout|setInterval|requestAnimationFrame|requestIdleCallback)\s*\("
    ),
    "nuance_heavy_use_effect": re.compile(r"\buseEffect\s*\("),
    "lint_or_type_suppression": re.compile(
        r"(eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error|#\s*type:\s*ignore|#\s*noqa|nolint"
        r"|phpcs:(ignore|disable)|@phpstan-ignore|@psalm-suppress|@codingStandardsIgnore"
        r"|rubocop:disable|pylint:\s*disable|@SuppressWarnings|//\s*ignore:)"
    ),
}
JUSTIFICATION_RE = re.compile(
    r"\b(workaround|hack|hacky|quick fix|temporary fix|kludge|band-?aid|don'?t touch|for now"
    r"|unfortunately|not ideal|ideally we|necessary evil)\b",
    re.IGNORECASE,
)
ABSOLUTE_RULE_RE = re.compile(
    r"\b(NEVER|ALWAYS|MUST|DO NOT|DON'T|WAJIB|JANGAN|SELALU)\b"
)

SLASH_FULL_RE = re.compile(r"^\s*(//+|/\*+|\*+/?|\*/)\s?(.*)$")
SLASH_TRAILING_RE = re.compile(r"(?:^|\s)(?://|/\*)\s?(.*)$")
HASH_FULL_RE = re.compile(r"^\s*#(?![\[!])\s?(.*)$")
HASH_TRAILING_RE = re.compile(r"\s#(?![\[{])\s?(.*)$")
HTML_FULL_RE = re.compile(r"^\s*<!--\s?(.*)$")

WEED_KEYS = [*CODE_PATTERNS, "hack_justification_comment"]
PROSE_WORD_WARN = 1500
MIN_LINES_FOR_DENSITY = 40
SELF_PATH = Path(__file__).resolve()


def git_files(repo: Path) -> list[Path] | None:
    try:
        out = subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            capture_output=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return [repo / p for p in out.decode("utf-8", "replace").split("\0") if p]


def list_files(root: Path) -> tuple[list[Path], list[str]]:
    if (root / ".git").exists():
        git_listed = git_files(root)
        if git_listed is not None:
            return git_listed, ["."]

    files: list[Path] = []
    git_roots: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath)
        kept = []
        for d in dirnames:
            if d in SKIP_DIRS:
                continue
            sub = base / d
            nested = git_files(sub) if (sub / ".git").exists() else None
            if nested is not None:
                files.extend(nested)
                git_roots.append(sub.relative_to(root).as_posix())
            else:
                kept.append(d)
        dirnames[:] = kept
        files.extend(base / f for f in filenames)
    return files, git_roots


def is_skipped(rel: str, excludes: list[str]) -> bool:
    if any(p in SKIP_DIRS for p in rel.split("/")[:-1]):
        return True
    return any(fnmatch.fnmatch(rel, pat) for pat in excludes)


def comment_text(line: str, ext: str) -> tuple[str | None, bool]:
    """Return (comment text, is_full_line) for the first comment found on the line."""
    if ext in SLASH_COMMENT_EXTS:
        m = SLASH_FULL_RE.match(line)
        if m:
            return m.group(2), True
    if ext in HASH_COMMENT_EXTS:
        m = HASH_FULL_RE.match(line)
        if m:
            return m.group(1), True
    if ext in HTML_COMMENT_EXTS:
        m = HTML_FULL_RE.match(line)
        if m:
            return m.group(1), True
    if ext in SLASH_COMMENT_EXTS:
        m = SLASH_TRAILING_RE.search(line)
        if m:
            return m.group(1), False
    if ext in HASH_COMMENT_EXTS:
        m = HASH_TRAILING_RE.search(line)
        if m:
            return m.group(1), False
    return None, False


def is_prose_comment(text: str) -> bool:
    stripped = text.strip().rstrip("*/").strip()
    return bool(stripped) and not stripped.startswith("@") and len(stripped) > 2


def prose_rule_stats(path: Path, rel: str) -> dict[str, object] | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    words = len(text.split())
    return {
        "file": rel,
        "lines": len(text.splitlines()),
        "words": words,
        "absolute_markers": len(ABSOLUTE_RULE_RE.findall(text)),
        "bloated": words > PROSE_WORD_WARN,
    }


def scan_repo(root: Path, max_samples: int, excludes: list[str]) -> dict[str, object]:
    counts = {key: 0 for key in WEED_KEYS}
    samples: dict[str, list[dict[str, object]]] = {key: [] for key in WEED_KEYS}
    prose_files: list[dict[str, object]] = []
    density: list[dict[str, object]] = []
    files_scanned = 0
    comment_lines_total = 0

    def record(key: str, rel: str, lineno: int, line: str) -> None:
        counts[key] += 1
        if len(samples[key]) < max_samples:
            samples[key].append(
                {"file": rel, "line": lineno, "snippet": line.strip()[:140]}
            )

    files, git_roots = list_files(root)
    for fpath in sorted(set(files)):
        if not fpath.is_file() or fpath.resolve() == SELF_PATH:
            continue
        rel = fpath.relative_to(root).as_posix()
        if is_skipped(rel, excludes):
            continue

        if fpath.name in PROSE_RULE_NAMES or (
            fpath.suffix == ".md" and any(d in rel.lower() for d in PROSE_RULE_DIRS)
        ):
            stats = prose_rule_stats(fpath, rel)
            if stats:
                prose_files.append(stats)

        ext = fpath.suffix.lower()
        if ext not in CODE_EXTS:
            continue
        try:
            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue

        files_scanned += 1
        file_comment_lines = 0
        for lineno, line in enumerate(lines, start=1):
            suppressed = False
            for key, regex in CODE_PATTERNS.items():
                if regex.search(line):
                    record(key, rel, lineno, line)
                    suppressed = suppressed or key == "lint_or_type_suppression"
            text, full_line = comment_text(line, ext)
            if text is None:
                continue
            if JUSTIFICATION_RE.search(text):
                record("hack_justification_comment", rel, lineno, line)
            if full_line and not suppressed and is_prose_comment(text):
                file_comment_lines += 1

        comment_lines_total += file_comment_lines
        if len(lines) >= MIN_LINES_FOR_DENSITY and file_comment_lines:
            density.append(
                {
                    "file": rel,
                    "lines": len(lines),
                    "comment_lines": file_comment_lines,
                    "comment_ratio": round(file_comment_lines / len(lines), 3),
                }
            )

    density.sort(key=lambda d: (d["comment_ratio"], d["comment_lines"]), reverse=True)
    bloated_prose = [p for p in prose_files if p["bloated"]]
    return {
        "status": "ok",
        "root": str(root),
        "git_roots": git_roots,
        "excludes": excludes,
        "files_scanned": files_scanned,
        "summary": {
            **counts,
            "total_code_weeds": sum(counts.values()),
            "comment_lines": comment_lines_total,
            "prose_rule_files": len(prose_files),
            "bloated_prose_rule_files": len(bloated_prose),
        },
        "prose_rules": prose_files,
        "comment_density_top": density[:max_samples],
        "findings": samples,
    }


def compare_to_baseline(report: dict[str, Any], baseline_path: Path) -> dict[str, Any]:
    baseline: dict[str, Any] = json.loads(baseline_path.read_text(encoding="utf-8"))
    before: dict[str, int] = baseline.get("summary", {})
    after: dict[str, int] = report["summary"]
    tracked = [
        *WEED_KEYS,
        "total_code_weeds",
        "comment_lines",
        "bloated_prose_rule_files",
    ]
    delta = {k: after.get(k, 0) - before.get(k, 0) for k in tracked if k in after}
    return {
        "baseline": str(baseline_path),
        "delta": delta,
        "regressions": [
            k for k in tracked if k != "total_code_weeds" and delta.get(k, 0) > 0
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit a repository for AI-agent codebase weeds: imperative timers, nuance-heavy APIs, "
            "lint/type suppressions, justification comments, comment density, and bloated prose rules."
        ),
        epilog=(
            "Files come from `git ls-files` (so .gitignore is respected) in the root and in any nested "
            "git repositories; plain directories fall back to a filesystem walk. Exit codes: 0 ok, "
            "1 bad input, 2 regressions against --baseline when --fail-on-increase is set."
        ),
    )
    parser.add_argument(
        "--root", default=".", help="Path to the repository root to scan."
    )
    parser.add_argument(
        "--max-samples", type=int, default=20, help="Max sample findings per category."
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob on the path relative to --root to skip, e.g. 'src/assets/*' for vendored theme code. Repeatable.",
    )
    parser.add_argument(
        "--baseline",
        help="Previous report JSON to compare against; adds `comparison` to the output.",
    )
    parser.add_argument(
        "--fail-on-increase",
        action="store_true",
        help="With --baseline, exit 2 when any weed category grew (ratchet: old weeds allowed, new ones not).",
    )
    parser.add_argument(
        "--output",
        help="Also write the report to this file (UTF-8), e.g. to use as the next baseline.",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(
            json.dumps({"status": "error", "message": f"Directory not found: {root}"})
        )
        return 1
    if args.fail_on_increase and not args.baseline:
        print(
            json.dumps(
                {"status": "error", "message": "--fail-on-increase requires --baseline"}
            )
        )
        return 1

    report = scan_repo(root, args.max_samples, args.exclude)
    exit_code = 0
    if args.baseline:
        baseline_path = Path(args.baseline)
        if not baseline_path.is_file():
            print(
                json.dumps(
                    {
                        "status": "error",
                        "message": f"Baseline not found: {baseline_path}",
                    }
                )
            )
            return 1
        comparison = compare_to_baseline(report, baseline_path)
        report["comparison"] = comparison
        if comparison["regressions"]:
            report["status"] = "regressed"
            exit_code = 2 if args.fail_on_increase else 0

    text = json.dumps(report, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(text)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
