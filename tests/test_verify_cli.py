"""Unit tests for the Feature Map validator and runtime verification CLI."""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_feature_map_validates_ok() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "validate_feature_map.py"),
            "--file",
            str(REPO_ROOT / "feature-map.json"),
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["status"] == "ok"
    assert payload["error_count"] == 0
    assert payload["feature_count"] >= 5


def test_verify_cli_non_browser_features_pass(tmp_path: Path) -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_cli.py"),
            "verify",
            "all",
            "--skip-browser",
            "--output-dir",
            str(tmp_path),
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    summary = json.loads(proc.stdout)
    assert summary["status"] == "pass"
    assert (tmp_path / "summary.json").is_file()
    assert len(summary["results"]) == 5
    for result in summary["results"]:
        assert result["status"] == "pass"
        assert all(inv["passed"] for inv in result["invariants"])


def test_verify_cli_list_matches_feature_map() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_cli.py"),
            "list",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["status"] == "ok"
    ids = {feat["id"] for feat in payload["features"]}
    assert {
        "cli-upload-validation",
        "config-and-selectors",
        "cookie-authentication",
        "schedule-validation",
        "browser-upload-smoke",
        "mcp-server",
    } <= ids
