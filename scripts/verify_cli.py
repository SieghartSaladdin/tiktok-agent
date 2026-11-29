#!/usr/bin/env python3
"""Deterministic runtime verification CLI for tiktok-agent features.

Drives real CLI/domain/browser paths from feature-map.json using an already-installed
local browser (via VERIFY_BROWSER_PATH or auto-detection) and emits structured JSON
plus inspectable visual/runtime proof artifacts.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import sys
import tempfile
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytz
from playwright.sync_api import ConsoleMessage

from tiktok_uploader.auth import AuthBackend, InsufficientAuth
from tiktok_uploader.browsers import browser_t, get_browser
from tiktok_uploader.cli import parse_proxy, parse_schedule, validate_uploader_args
from tiktok_uploader.mcp_server import build_transport_security, create_mcp_server
from tiktok_uploader.runtime import config
from tiktok_uploader.upload import _check_valid_schedule, _get_valid_schedule_minute

REPO_ROOT = Path(__file__).resolve().parent.parent
FEATURE_MAP_PATH = REPO_ROOT / "feature-map.json"

CHROMIUM_CANDIDATES: list[tuple[str, browser_t, list[str]]] = [
    ("brave", "chromium", ["brave-browser", "brave", "brave-browser-stable"]),
    ("chromium", "chromium", ["chromium", "chromium-browser"]),
    ("chrome", "chrome", ["google-chrome", "google-chrome-stable"]),
    ("edge", "edge", ["microsoft-edge", "microsoft-edge-stable"]),
    ("vivaldi", "chromium", ["vivaldi", "vivaldi-stable"]),
]

GECKO_CANDIDATES: list[tuple[str, browser_t, list[str]]] = [
    ("firefox", "firefox", ["firefox"]),
]


def detect_local_browser() -> dict[str, Any] | None:
    """Resolve an installed browser executable without downloading Playwright binaries."""
    env_path = os.environ.get("VERIFY_BROWSER_PATH")
    if env_path and Path(env_path).is_file():
        lower = env_path.lower()
        browser_name: browser_t = "firefox" if "firefox" in lower else "chromium"
        return {
            "id": "env-override",
            "browser_name": browser_name,
            "executable": env_path,
            "source": "VERIFY_BROWSER_PATH",
        }

    for browser_id, browser_name, binaries in CHROMIUM_CANDIDATES + GECKO_CANDIDATES:
        for binary in binaries:
            resolved = shutil.which(binary)
            if resolved:
                return {
                    "id": browser_id,
                    "browser_name": browser_name,
                    "executable": resolved,
                    "source": "PATH",
                }
    return None


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"name": name, "passed": passed, "detail": detail}


def _verify_cli_upload_validation(artifact_dir: Path) -> dict[str, Any]:
    invariants: list[dict[str, Any]] = []

    missing_args = Namespace(
        video=str(artifact_dir / "does-not-exist.mp4"),
        cover=None,
        cookies=None,
        username=None,
        password=None,
    )
    missing_raised = False
    try:
        validate_uploader_args(missing_args)
    except FileNotFoundError:
        missing_raised = True
    invariants.append(
        _check(
            "missing_video_rejected",
            missing_raised,
            "validate_uploader_args raised FileNotFoundError for missing video",
        )
    )

    with tempfile.NamedTemporaryFile(suffix=".mp4") as dummy_video:
        conflict_args = Namespace(
            video=dummy_video.name,
            cover=None,
            cookies="cookies.txt",
            username="alice",
            password="secret",
        )
        conflict_raised = False
        try:
            validate_uploader_args(conflict_args)
        except ValueError:
            conflict_raised = True
        invariants.append(
            _check(
                "mutually_exclusive_auth_rejected",
                conflict_raised,
                "validate_uploader_args rejected simultaneous cookies and username/password",
            )
        )

    auth_proxy = parse_proxy("user1:pass1@127.0.0.1:8080")
    plain_proxy = parse_proxy("127.0.0.1:9090")
    parsed_schedule = parse_schedule("2026-12-01 14:30")
    invariants.append(
        _check(
            "proxy_and_schedule_parsing",
            auth_proxy
            == {
                "user": "user1",
                "password": "pass1",
                "host": "127.0.0.1",
                "port": "8080",
            }
            and plain_proxy == {"host": "127.0.0.1", "port": "9090"}
            and parsed_schedule == datetime.datetime(2026, 12, 1, 14, 30),
            "parse_proxy and parse_schedule produced expected typed values",
        )
    )

    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "cli-upload-validation",
        "status": "pass" if all_ok else "fail",
        "invariants": invariants,
        "artifacts": [],
    }


def _verify_config_and_selectors(_artifact_dir: Path) -> dict[str, Any]:
    invariants: list[dict[str, Any]] = [
        _check(
            "waits_non_negative",
            min(
                config.implicit_wait,
                config.explicit_wait,
                config.uploading_wait,
                config.add_hashtag_wait,
            )
            >= 0,
            f"waits=({config.implicit_wait}, {config.explicit_wait}, {config.uploading_wait}, {config.add_hashtag_wait})",
        ),
        _check(
            "extensions_lowercase_unique",
            all(ext == ext.lower() for ext in config.supported_file_types)
            and len(config.supported_file_types)
            == len(set(config.supported_file_types)),
            f"{len(config.supported_file_types)} video extensions validated",
        ),
        _check(
            "selector_groups_populated",
            bool(
                config.selectors.login.username_field
                and config.selectors.upload.upload_video
                and config.selectors.upload.description
                and config.selectors.upload.post
                and config.selectors.schedule.switch
            ),
            "login, upload, cover, and schedule selectors are non-empty",
        ),
    ]
    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "config-and-selectors",
        "status": "pass" if all_ok else "fail",
        "invariants": invariants,
        "artifacts": [],
    }


def _verify_cookie_authentication(_artifact_dir: Path) -> dict[str, Any]:
    invariants: list[dict[str, Any]] = []

    empty_rejected = False
    try:
        AuthBackend()
    except InsufficientAuth:
        empty_rejected = True
    invariants.append(
        _check(
            "empty_auth_rejected",
            empty_rejected,
            "AuthBackend() raised InsufficientAuth when no credentials were provided",
        )
    )

    partial_rejected = False
    try:
        AuthBackend(username="only-user")
    except InsufficientAuth:
        partial_rejected = True
    invariants.append(
        _check(
            "partial_credentials_rejected",
            partial_rejected,
            "AuthBackend(username=...) without password raised InsufficientAuth",
        )
    )

    sample_netscape = (
        "# Netscape HTTP Cookie File\n"
        ".tiktok.com\tTRUE\t/\tTRUE\t1893456000\tsessionid\tabc123xyz\n"
    )
    backend = AuthBackend(cookies_str=sample_netscape)
    parsed = backend.get_cookies(cookies_str=sample_netscape)
    invariants.append(
        _check(
            "netscape_cookie_parsed",
            len(parsed) == 1
            and parsed[0].get("name") == "sessionid"
            and parsed[0].get("value") == "abc123xyz"
            and parsed[0].get("expiry") == 1893456000,
            f"parsed {len(parsed)} cookie(s) from Netscape string",
        )
    )

    session_backend = AuthBackend(sessionid="sess-token-1")
    resolved = session_backend._resolve_cookies()
    invariants.append(
        _check(
            "sessionid_cookie_resolved",
            resolved == [{"name": "sessionid", "value": "sess-token-1"}],
            "sessionid fallback resolved to a Playwright-compatible cookie dict",
        )
    )

    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "cookie-authentication",
        "status": "pass" if all_ok else "fail",
        "invariants": invariants,
        "artifacts": [],
    }


def _verify_schedule_validation(_artifact_dir: Path) -> dict[str, Any]:
    now_utc = pytz.UTC.localize(
        datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    )
    aligned = _get_valid_schedule_minute(
        pytz.UTC.localize(datetime.datetime(2026, 1, 1, 12, 7)), 5
    )
    too_soon = _get_valid_schedule_minute(now_utc + datetime.timedelta(minutes=5), 5)
    valid_future = _get_valid_schedule_minute(now_utc + datetime.timedelta(hours=2), 5)
    too_far = _get_valid_schedule_minute(now_utc + datetime.timedelta(days=12), 5)

    invariants: list[dict[str, Any]] = [
        _check(
            "minute_rounds_to_5m_multiple",
            aligned.minute == 10,
            f"12:07 rounded to {aligned.strftime('%H:%M')}",
        ),
        _check(
            "rejects_under_20_minutes",
            _check_valid_schedule(too_soon) is False,
            "schedule < 20 minutes from now rejected",
        ),
        _check(
            "accepts_valid_window",
            _check_valid_schedule(valid_future) is True,
            "schedule +2h aligned to 5m accepted",
        ),
        _check(
            "rejects_over_10_days",
            _check_valid_schedule(too_far) is False,
            "schedule > 10 days from now rejected",
        ),
    ]

    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "schedule-validation",
        "status": "pass" if all_ok else "fail",
        "invariants": invariants,
        "artifacts": [],
    }


def _build_upload_fixture_html() -> str:
    return """<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>TikTok Creator Upload Smoke Fixture</title>
    <style>
      body { font-family: system-ui, sans-serif; margin: 24px; background: #0f1115; color: #f4f6fa; }
      #root { max-width: 680px; margin: 0 auto; padding: 24px; background: #181c24; border-radius: 12px; }
      .field { margin-bottom: 16px; }
      .desc { min-height: 54px; padding: 10px; border: 1px solid #3c4658; border-radius: 8px; background: #10131a; }
      .tiktok-select-selector { display: inline-block; padding: 8px 12px; border: 1px solid #3c4658; border-radius: 8px; }
      button[data-e2e="post_video_button"] { padding: 10px 20px; border: 0; border-radius: 8px; background: #fe2c55; color: #fff; font-weight: 600; }
    </style>
  </head>
  <body>
    <div id="root">
      <h1>TikTok Upload Surface (Local Runtime Verification Fixture)</h1>
      <div class="field">
        <label>Video File</label><br />
        <input type="file" accept="video/mp4" />
      </div>
      <div class="field">
        <label>Description</label>
        <div class="desc" contenteditable="true"></div>
      </div>
      <div class="field">
        <label>Visibility</label><br />
        <div class="tiktok-select-selector">Public</div>
      </div>
      <button data-e2e="post_video_button" type="button">Post</button>
    </div>
  </body>
</html>
"""


def _verify_browser_upload_smoke(artifact_dir: Path) -> dict[str, Any]:
    detected = detect_local_browser()
    if detected is None:
        return {
            "feature_id": "browser-upload-smoke",
            "status": "fail",
            "browser": None,
            "invariants": [
                _check(
                    "local_browser_detected",
                    False,
                    "No local browser found. Set VERIFY_BROWSER_PATH=/path/to/browser.",
                )
            ],
            "console_errors": [],
            "page_errors": [],
            "artifacts": [],
        }

    console_logs: list[dict[str, str]] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    invariants: list[dict[str, Any]] = []
    artifacts: list[str] = []

    browser_name: browser_t = detected["browser_name"]
    executable: str = detected["executable"]
    page = get_browser(
        browser_name,
        headless=True,
        executable_path=executable,
    )
    try:

        def _on_console(msg: ConsoleMessage) -> None:
            console_logs.append({"type": msg.type, "text": msg.text})
            if msg.type == "error":
                console_errors.append(msg.text)

        page.on("console", _on_console)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        fixture_path = artifact_dir / "upload-fixture.html"
        fixture_path.write_text(_build_upload_fixture_html(), encoding="utf-8")
        page.goto(fixture_path.as_uri())
        page.wait_for_selector("#root", timeout=5000)

        webdriver_value = page.evaluate("navigator.webdriver")
        invariants.append(
            _check(
                "stealth_webdriver_masked",
                webdriver_value is None,
                f"navigator.webdriver evaluated to {webdriver_value!r}",
            )
        )

        desc_locator = page.locator(f"xpath={config.selectors.upload.description}")
        desc_locator.click()
        desc_locator.fill("Runtime verification smoke description #tiktokagent")

        selector_checks = {
            "upload_video": page.locator(
                f"xpath={config.selectors.upload.upload_video}"
            ).count(),
            "description": desc_locator.count(),
            "visibility": page.locator(
                f"xpath={config.selectors.upload.visibility}"
            ).count(),
            "post": page.locator(f"xpath={config.selectors.upload.post}").count(),
        }
        invariants.append(
            _check(
                "config_upload_selectors_resolve",
                all(count == 1 for count in selector_checks.values())
                and desc_locator.inner_text().strip()
                == "Runtime verification smoke description #tiktokagent",
                f"selector match counts: {selector_checks}",
            )
        )

        invariants.append(
            _check(
                "zero_console_and_page_errors",
                len(console_errors) == 0 and len(page_errors) == 0,
                f"console_errors={len(console_errors)}, page_errors={len(page_errors)}",
            )
        )

        screenshot_path = artifact_dir / "screenshot.png"
        page.screenshot(path=str(screenshot_path), full_page=True)
        artifacts.append(str(screenshot_path))

        console_log_path = artifact_dir / "console.json"
        console_log_path.write_text(
            json.dumps(
                {
                    "console_logs": console_logs,
                    "console_errors": console_errors,
                    "page_errors": page_errors,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        artifacts.append(str(console_log_path))
    finally:
        browser_instance = page.context.browser
        if browser_instance is not None:
            browser_instance.close()

    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "browser-upload-smoke",
        "status": "pass" if all_ok else "fail",
        "browser": detected,
        "invariants": invariants,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "artifacts": artifacts,
    }


def _verify_mcp_server(_artifact_dir: Path) -> dict[str, Any]:
    import asyncio
    from concurrent.futures import ThreadPoolExecutor

    async def _inspect() -> tuple[list[str], list[str], dict[str, Any]]:
        server = create_mcp_server(
            bind_host="100.99.88.77",
            bind_port=8765,
            tailscale_info={
                "tailscale_available": True,
                "ipv4": "100.99.88.77",
                "dns_name": "fafnir.ts.net",
            },
        )
        tools = [t.name for t in await server.list_tools()]
        resources = [str(r.uri) for r in await server.list_resources()]
        security = build_transport_security("100.99.88.77", dns_name="fafnir.ts.net")
        return tools, resources, security.model_dump()

    with ThreadPoolExecutor(max_workers=1) as pool:
        tools, resources, security_dump = pool.submit(asyncio.run, _inspect()).result()
    expected_tools = {
        "health_check",
        "get_config",
        "detect_browsers",
        "parse_proxy_string",
        "validate_schedule",
        "validate_upload_request",
        "parse_cookies_netscape",
        "save_cookies_file",
        "login_and_save_cookies",
        "upload_video",
        "upload_videos",
        "run_runtime_verification",
    }
    expected_resources = {
        "tiktok://config",
        "tiktok://feature-map",
        "tiktok://spec/upload-flow",
    }
    invariants: list[dict[str, Any]] = [
        _check(
            "all_12_tools_registered",
            expected_tools.issubset(set(tools)),
            f"registered tools ({len(tools)}): {sorted(tools)}",
        ),
        _check(
            "all_3_resources_registered",
            expected_resources.issubset(set(resources)),
            f"registered resources ({len(resources)}): {sorted(resources)}",
        ),
        _check(
            "tailscale_host_security_allows_dynamic_ip",
            "100.99.88.77:*" in security_dump["allowed_hosts"]
            and "fafnir.ts.net:*" in security_dump["allowed_hosts"],
            "TransportSecuritySettings allows dynamic Tailscale IP and MagicDNS",
        ),
    ]
    all_ok = all(item["passed"] for item in invariants)
    return {
        "feature_id": "mcp-server",
        "status": "pass" if all_ok else "fail",
        "invariants": invariants,
        "artifacts": [],
    }


VERIFIERS = {
    "cli-upload-validation": _verify_cli_upload_validation,
    "config-and-selectors": _verify_config_and_selectors,
    "cookie-authentication": _verify_cookie_authentication,
    "schedule-validation": _verify_schedule_validation,
    "browser-upload-smoke": _verify_browser_upload_smoke,
    "mcp-server": _verify_mcp_server,
}


def run_verification(
    target: str, output_dir: Path, skip_browser: bool = False
) -> dict[str, Any]:
    if target == "all":
        feature_ids = [
            fid
            for fid in VERIFIERS
            if not (skip_browser and fid == "browser-upload-smoke")
        ]
    elif target in VERIFIERS:
        feature_ids = [target]
    else:
        return {
            "status": "error",
            "message": f"Unknown feature id: {target}. Available: {', '.join(VERIFIERS)}",
        }

    results: list[dict[str, Any]] = []
    for fid in feature_ids:
        feature_dir = output_dir / fid
        feature_dir.mkdir(parents=True, exist_ok=True)
        result = VERIFIERS[fid](feature_dir)
        report_path = feature_dir / "report.json"
        result.setdefault("artifacts", []).append(str(report_path))
        report_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        results.append(result)

    overall_ok = all(item["status"] == "pass" for item in results)
    summary = {
        "status": "pass" if overall_ok else "fail",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "output_dir": str(output_dir),
        "results": results,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reusable runtime verification CLI for tiktok-agent."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list", help="List features defined in feature-map.json.")
    sub.add_parser(
        "detect-browser",
        help="Show the local browser executable resolved for verification.",
    )

    verify_parser = sub.add_parser(
        "verify", help="Verify one feature id or 'all' and emit proof artifacts."
    )
    verify_parser.add_argument(
        "target", help="Feature id from feature-map.json, or 'all'."
    )
    verify_parser.add_argument(
        "--output-dir",
        default=str(REPO_ROOT / "verification-artifacts"),
        help="Directory where proof artifacts and JSON reports are written.",
    )
    verify_parser.add_argument(
        "--skip-browser",
        action="store_true",
        help="When target is 'all', skip browser-upload-smoke (useful in browserless CI).",
    )

    args = parser.parse_args()

    if args.command == "list":
        data = json.loads(FEATURE_MAP_PATH.read_text(encoding="utf-8"))
        features = [
            {
                "id": f["id"],
                "user_name": f["user_name"],
                "verify_command": f["verify_command"],
            }
            for f in data.get("features", [])
        ]
        print(json.dumps({"status": "ok", "features": features}, indent=2))
        return 0

    if args.command == "detect-browser":
        detected = detect_local_browser()
        print(
            json.dumps(
                {"status": "ok" if detected else "none_found", "browser": detected},
                indent=2,
            )
        )
        return 0 if detected else 1

    if args.command == "verify":
        summary = run_verification(
            target=args.target,
            output_dir=Path(args.output_dir).resolve(),
            skip_browser=args.skip_browser,
        )
        print(json.dumps(summary, indent=2))
        return 0 if summary["status"] == "pass" else 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
