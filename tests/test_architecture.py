"""Enforceable architecture tests: module boundaries and lint guard negative checks."""

import ast
import subprocess
import sys
from pathlib import Path

SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "tiktok_uploader"

# Leaf/pure modules must never import higher-level orchestration or browser runtime modules.
FORBIDDEN_IMPORTS: dict[str, set[str]] = {
    "types.py": {
        "playwright",
        "mcp",
        "tiktok_uploader.auth",
        "tiktok_uploader.browsers",
        "tiktok_uploader.cli",
        "tiktok_uploader.mcp_server",
        "tiktok_uploader.upload",
    },
    "settings.py": {
        "playwright",
        "mcp",
        "tiktok_uploader.auth",
        "tiktok_uploader.browsers",
        "tiktok_uploader.cli",
        "tiktok_uploader.mcp_server",
        "tiktok_uploader.upload",
    },
    "utils.py": {
        "playwright",
        "mcp",
        "tiktok_uploader.auth",
        "tiktok_uploader.browsers",
        "tiktok_uploader.cli",
        "tiktok_uploader.mcp_server",
        "tiktok_uploader.upload",
    },
    "runtime.py": {
        "playwright",
        "mcp",
        "tiktok_uploader.auth",
        "tiktok_uploader.browsers",
        "tiktok_uploader.cli",
        "tiktok_uploader.mcp_server",
        "tiktok_uploader.upload",
    },
    "browsers.py": {
        "mcp",
        "tiktok_uploader.auth",
        "tiktok_uploader.cli",
        "tiktok_uploader.mcp_server",
        "tiktok_uploader.upload",
    },
}


def _extract_imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
                imports.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
            imports.add(node.module.split(".")[0])
    return imports


def test_layer_import_boundaries() -> None:
    """Leaf and browser modules must respect strict acyclic dependency boundaries."""
    violations: list[str] = []
    for filename, forbidden in FORBIDDEN_IMPORTS.items():
        module_path = SRC_ROOT / filename
        imported = _extract_imported_modules(module_path)
        bad = sorted(imported & forbidden)
        if bad:
            violations.append(
                f"{filename} imports forbidden module(s): {', '.join(bad)}"
            )

    assert not violations, (
        "Architecture boundary violation. Keep leaf modules (types, settings, utils, runtime) "
        "and browsers.py decoupled from higher-level modules:\n" + "\n".join(violations)
    )


def test_ruff_blocks_sync_playwright_outside_browsers() -> None:
    """Negative check: direct sync_playwright import in upload.py must fail with TID251."""
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--stdin-filename",
            "src/tiktok_uploader/upload.py",
            "-",
        ],
        input="from playwright.sync_api import sync_playwright\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "TID251" in proc.stdout
    assert "get_browser()" in proc.stdout


def test_ruff_blocks_blanket_type_ignore() -> None:
    """Negative check: blanket type-ignore comment must fail with PGH003."""
    blanket_ignore = "# " + "type: ignore"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--stdin-filename",
            "src/tiktok_uploader/upload.py",
            "-",
        ],
        input=f"value = 1  {blanket_ignore}\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "PGH003" in proc.stdout
