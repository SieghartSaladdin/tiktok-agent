"""MCP server exposing the full TikTok Uploader / tiktok-agent toolset.

Binds directly to the local Tailscale IPv4 address over Streamable HTTP (no MCP auth
layer required; access is scoped to the Tailscale tailnet), with optional SSE and stdio
transports. Blocking Playwright sync calls run off the asyncio loop via ``asyncio.to_thread``.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import shutil
import subprocess
import sys
from os.path import abspath, join
from pathlib import Path
from typing import Any, Literal

import pytz
from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from tiktok_uploader.auth import (
    AuthBackend,
    InsufficientAuth,
    login_accounts,
    save_cookies,
)
from tiktok_uploader.browsers import browser_t
from tiktok_uploader.cli import parse_proxy
from tiktok_uploader.runtime import config, logger
from tiktok_uploader.types import Cookie, ProxyDict, VideoDict
from tiktok_uploader.upload import (
    TikTokUploader,
    _check_valid_cover_path,
    _check_valid_path,
    _check_valid_schedule,
    _get_valid_schedule_minute,
)

DEFAULT_MCP_PORT = 8765
DEFAULT_MCP_PATH = "/mcp"
REPO_ROOT = Path(__file__).resolve().parent.parent.parent

VisibilityLiteral = Literal["everyone", "friends", "only_you"]
BrowserLiteral = Literal["chrome", "safari", "chromium", "edge", "firefox"]
TransportLiteral = Literal["streamable-http", "sse", "stdio"]

_BROWSER_CANDIDATES: list[tuple[str, browser_t, list[str]]] = [
    ("brave", "chromium", ["brave-browser", "brave", "brave-browser-stable"]),
    ("chromium", "chromium", ["chromium", "chromium-browser"]),
    ("chrome", "chrome", ["google-chrome", "google-chrome-stable"]),
    ("edge", "edge", ["microsoft-edge", "microsoft-edge-stable"]),
    ("vivaldi", "chromium", ["vivaldi", "vivaldi-stable"]),
    ("firefox", "firefox", ["firefox"]),
]


def detect_tailscale_network() -> dict[str, Any]:
    """Detect the local Tailscale IPv4 address and MagicDNS name if available."""
    ipv4: str | None = None
    dns_name: str | None = None

    if shutil.which("tailscale"):
        try:
            ip_proc = subprocess.run(
                ["tailscale", "ip", "-4"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if ip_proc.returncode == 0:
                lines = [
                    line.strip() for line in ip_proc.stdout.splitlines() if line.strip()
                ]
                if lines:
                    ipv4 = lines[0]
        except OSError:
            pass

        try:
            status_proc = subprocess.run(
                ["tailscale", "status", "--json"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if status_proc.returncode == 0 and status_proc.stdout.strip():
                payload = json.loads(status_proc.stdout)
                raw_dns = payload.get("Self", {}).get("DNSName")
                if isinstance(raw_dns, str) and raw_dns.strip():
                    dns_name = raw_dns.strip().rstrip(".")
        except (OSError, json.JSONDecodeError):
            pass

    if ipv4 is None and shutil.which("ip"):
        try:
            addr_proc = subprocess.run(
                ["ip", "-4", "-o", "addr", "show", "tailscale0"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if addr_proc.returncode == 0:
                for token in addr_proc.stdout.split():
                    if "/" in token and token.split("/")[0].count(".") == 3:
                        ipv4 = token.split("/")[0]
                        break
        except OSError:
            pass

    return {
        "tailscale_available": ipv4 is not None,
        "ipv4": ipv4,
        "dns_name": dns_name,
    }


def detect_installed_browsers() -> list[dict[str, str]]:
    """Detect already-installed browsers so Playwright can reuse them without downloads."""
    found: list[dict[str, str]] = []
    seen_paths: set[str] = set()

    env_path = os.environ.get("VERIFY_BROWSER_PATH")
    if env_path and Path(env_path).is_file():
        lower = env_path.lower()
        browser_name: browser_t = "firefox" if "firefox" in lower else "chromium"
        found.append(
            {
                "id": "env-override",
                "browser_name": browser_name,
                "executable_path": env_path,
                "source": "VERIFY_BROWSER_PATH",
            }
        )
        seen_paths.add(env_path)

    for browser_id, browser_name, binaries in _BROWSER_CANDIDATES:
        for binary in binaries:
            resolved = shutil.which(binary)
            if resolved and resolved not in seen_paths:
                found.append(
                    {
                        "id": browser_id,
                        "browser_name": browser_name,
                        "executable_path": resolved,
                        "source": "PATH",
                    }
                )
                seen_paths.add(resolved)
                break

    return found


def resolve_bind_host(requested_host: str | None) -> tuple[str, dict[str, Any]]:
    """Resolve bind host: explicit value, env var, Tailscale IPv4, or 127.0.0.1."""
    ts_info = detect_tailscale_network()
    candidate = (requested_host or os.environ.get("TIKTOK_MCP_HOST") or "auto").strip()
    if candidate.lower() in {"auto", "tailscale"}:
        resolved = ts_info["ipv4"] or "127.0.0.1"
        return resolved, ts_info
    return candidate, ts_info


def build_transport_security(
    host: str,
    dns_name: str | None = None,
    disable_host_check: bool = False,
    extra_allowed_hosts: list[str] | None = None,
) -> TransportSecuritySettings:
    """Allow requests arriving via the Tailscale IP, MagicDNS hostname, and localhost."""
    if disable_host_check or host in {"0.0.0.0", "::"}:
        return TransportSecuritySettings(enable_dns_rebinding_protection=False)

    host_entries: list[str] = []
    origin_entries: list[str] = []
    base_hosts = ["127.0.0.1", "localhost", host]
    if dns_name:
        base_hosts.append(dns_name)
    if extra_allowed_hosts:
        base_hosts.extend(h.strip() for h in extra_allowed_hosts if h.strip())

    for h in dict.fromkeys(base_hosts):
        host_entries.extend([h, f"{h}:*"])
        origin_entries.extend(
            [f"http://{h}", f"http://{h}:*", f"https://{h}", f"https://{h}:*"]
        )

    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=host_entries,
        allowed_origins=origin_entries,
    )


def parse_schedule_input(schedule_str: str | None) -> datetime.datetime | None:
    """Parse 'YYYY-MM-DD HH:MM' or ISO-8601 datetime string into a datetime."""
    if not schedule_str or not schedule_str.strip():
        return None
    raw = schedule_str.strip()
    try:
        return datetime.datetime.strptime(raw, "%Y-%m-%d %H:%M")
    except ValueError:
        pass
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    return datetime.datetime.fromisoformat(normalized)


def normalize_and_validate_schedule(schedule_str: str) -> dict[str, Any]:
    """Validate and round a UTC schedule timestamp according to TikTok rules."""
    try:
        parsed = parse_schedule_input(schedule_str)
    except ValueError as exc:
        return {
            "is_valid": False,
            "input": schedule_str,
            "error": f"Invalid datetime format: {exc}. Use 'YYYY-MM-DD HH:MM' (UTC) or ISO-8601 UTC.",
        }

    if parsed is None:
        return {
            "is_valid": False,
            "input": schedule_str,
            "error": "Schedule string is empty.",
        }

    utc = pytz.UTC
    if parsed.tzinfo is None:
        utc_dt = utc.localize(parsed)
    else:
        offset = parsed.utcoffset()
        if offset is None or int(offset.total_seconds()) != 0:
            return {
                "is_valid": False,
                "input": schedule_str,
                "error": "Schedule datetime must be naive UTC or timezone-aware UTC (offset 0).",
            }
        utc_dt = parsed.astimezone(utc)

    rounded = _get_valid_schedule_minute(utc_dt, 5)
    is_valid = _check_valid_schedule(rounded)
    return {
        "is_valid": is_valid,
        "input": schedule_str,
        "parsed_utc": utc_dt.isoformat(),
        "rounded_utc": rounded.isoformat(),
        "minute_multiple": 5,
        "error": None
        if is_valid
        else "Schedule must be at least 20 minutes in the future and at most 10 days ahead (UTC).",
    }


_BROWSER_LITERAL_MAP: dict[str, BrowserLiteral] = {
    "chrome": "chrome",
    "safari": "safari",
    "chromium": "chromium",
    "edge": "edge",
    "firefox": "firefox",
}


def _resolve_browser_selection(
    browser: BrowserLiteral,
    executable_path: str | None,
) -> tuple[BrowserLiteral, str | None]:
    if executable_path == "auto":
        installed = detect_installed_browsers()
        if installed:
            first = installed[0]
            mapped = _BROWSER_LITERAL_MAP.get(first["browser_name"], "chromium")
            return mapped, first["executable_path"]
        return browser, None
    return browser, executable_path


def _resolve_proxy_arg(proxy: str | ProxyDict | None) -> ProxyDict | None:
    if proxy is None:
        return None
    if isinstance(proxy, str):
        parsed = parse_proxy(proxy)
        return parsed if parsed else None
    return proxy


def _coerce_cookies_list(raw_cookies: list[dict[str, Any]] | None) -> list[Cookie]:
    if not raw_cookies:
        return []
    result: list[Cookie] = []
    for item in raw_cookies:
        cookie: Cookie = {}
        if "name" in item:
            cookie["name"] = str(item["name"])
        if "value" in item:
            cookie["value"] = str(item["value"])
        if "domain" in item:
            cookie["domain"] = str(item["domain"])
        if "path" in item:
            cookie["path"] = str(item["path"])
        if "expiry" in item:
            cookie["expiry"] = int(item["expiry"])
        if "expires" in item:
            cookie["expires"] = int(item["expires"])
        if "sameSite" in item:
            cookie["sameSite"] = str(item["sameSite"])
        result.append(cookie)
    return result


def create_mcp_server(
    *,
    bind_host: str = "127.0.0.1",
    bind_port: int = DEFAULT_MCP_PORT,
    mcp_path: str = DEFAULT_MCP_PATH,
    tailscale_info: dict[str, Any] | None = None,
) -> MCPServer:
    """Create and configure the TikTok Agent MCPServer with all tools and resources."""
    ts_info = tailscale_info or detect_tailscale_network()

    mcp = MCPServer(
        name="tiktok-agent",
        title="TikTok Agent MCP Server",
        version="1.2.0",
        description=(
            "Complete MCP server for tiktok-agent (Playwright TikTok video uploader, "
            "cookie/session authentication, preflight validation, and runtime verification)."
        ),
        instructions=(
            "Use validate_upload_request or validate_schedule before calling upload_video "
            "or upload_videos. Pass executable_path='auto' to reuse an already-installed "
            "local browser without downloading Playwright binaries."
        ),
    )

    @mcp.custom_route("/health", methods=["GET"])
    async def http_health(_request: Request) -> JSONResponse:
        browsers = detect_installed_browsers()
        return JSONResponse(
            {
                "status": "ok",
                "server": "tiktok-agent",
                "version": "1.2.0",
                "host": bind_host,
                "port": bind_port,
                "mcp_endpoint": f"http://{bind_host}:{bind_port}{mcp_path}",
                "tailscale": ts_info,
                "detected_browsers": browsers,
                "auth_required": False,
            }
        )

    @mcp.tool()
    def health_check() -> dict[str, Any]:
        """Return server health, Tailscale network details, detected browsers, and config readiness."""
        browsers = detect_installed_browsers()
        return {
            "status": "ok",
            "server": "tiktok-agent",
            "version": "1.2.0",
            "bind_host": bind_host,
            "bind_port": bind_port,
            "mcp_endpoint": f"http://{bind_host}:{bind_port}{mcp_path}",
            "auth_required": False,
            "tailscale": ts_info,
            "detected_browsers": browsers,
            "supported_video_types": list(config.supported_file_types),
            "supported_image_types": list(config.supported_image_file_types),
            "max_description_length": config.max_description_length,
        }

    @mcp.tool()
    def get_config() -> dict[str, Any]:
        """Return the full validated TikTokConfig (paths, waits, extensions, limits, and selectors)."""
        return config.model_dump(mode="json")

    @mcp.tool()
    def detect_browsers() -> dict[str, Any]:
        """Detect locally installed browsers (Brave, Chromium, Chrome, Edge, Firefox) for zero-download reuse."""
        browsers = detect_installed_browsers()
        return {
            "count": len(browsers),
            "recommended": browsers[0] if browsers else None,
            "browsers": browsers,
        }

    @mcp.tool()
    def parse_proxy_string(proxy: str) -> dict[str, Any]:
        """Parse a proxy string ('user:pass@host:port' or 'host:port') into a ProxyDict."""
        try:
            parsed = parse_proxy(proxy)
            if not parsed.get("host") or not parsed.get("port"):
                return {
                    "status": "error",
                    "error": "Proxy must match 'user:pass@host:port' or 'host:port'.",
                }
            return {"status": "ok", "proxy": dict(parsed)}
        except (IndexError, ValueError) as exc:
            return {
                "status": "error",
                "error": f"Invalid proxy format ({exc}). Expected 'user:pass@host:port' or 'host:port'.",
            }

    @mcp.tool()
    def validate_schedule(schedule: str) -> dict[str, Any]:
        """Validate and round a UTC publish schedule ('YYYY-MM-DD HH:MM' or ISO-8601 UTC)."""
        return normalize_and_validate_schedule(schedule)

    @mcp.tool()
    def validate_upload_request(
        filename: str,
        description: str = "",
        schedule: str | None = None,
        cover: str | None = None,
        visibility: VisibilityLiteral = "everyone",
        proxy: str | None = None,
        cookies: str | None = None,
        cookies_str: str | None = None,
        cookies_list: list[dict[str, Any]] | None = None,
        sessionid: str | None = None,
        username: str = "",
        password: str = "",
    ) -> dict[str, Any]:
        """Dry-run preflight validation of all upload inputs without launching a browser."""
        errors: list[str] = []
        warnings: list[str] = []

        abs_video = abspath(filename)
        if not _check_valid_path(abs_video):
            errors.append(
                f"Video path '{abs_video}' does not exist or has an unsupported extension "
                f"(supported: {', '.join(config.supported_file_types)})."
            )

        if cover is not None:
            abs_cover = abspath(cover)
            if not _check_valid_cover_path(abs_cover):
                errors.append(
                    f"Cover image '{abs_cover}' does not exist or has an unsupported extension "
                    f"(supported: {', '.join(config.supported_image_file_types)})."
                )

        if len(description) > config.max_description_length:
            warnings.append(
                f"Description length ({len(description)}) exceeds config.max_description_length "
                f"({config.max_description_length})."
            )

        if visibility not in {"everyone", "friends", "only_you"}:
            errors.append(
                f"Unsupported visibility '{visibility}'. Expected 'everyone', 'friends', or 'only_you'."
            )

        schedule_report: dict[str, Any] | None = None
        if schedule:
            schedule_report = normalize_and_validate_schedule(schedule)
            if not schedule_report["is_valid"]:
                errors.append(str(schedule_report["error"]))

        parsed_proxy: dict[str, str] | None = None
        if proxy:
            proxy_result = parse_proxy_string(proxy)
            if proxy_result["status"] != "ok":
                errors.append(str(proxy_result["error"]))
            else:
                parsed_proxy = proxy_result["proxy"]

        if cookies and (username or password):
            errors.append("Cannot supply both cookies file and username/password.")
        else:
            try:
                AuthBackend(
                    username=username,
                    password=password,
                    cookies=cookies,
                    cookies_str=cookies_str,
                    cookies_list=_coerce_cookies_list(cookies_list),
                    sessionid=sessionid,
                )
            except InsufficientAuth as exc:
                errors.append(f"Authentication precondition failed: {exc}")

        return {
            "is_valid": len(errors) == 0,
            "video_path": abs_video,
            "cover_path": abspath(cover) if cover else None,
            "visibility": visibility,
            "schedule": schedule_report,
            "proxy": parsed_proxy,
            "errors": errors,
            "warnings": warnings,
        }

    @mcp.tool()
    def parse_cookies_netscape(
        path: str | None = None,
        cookies_str: str | None = None,
        include_values: bool = False,
    ) -> dict[str, Any]:
        """Parse Netscape cookies from a file path or raw string and check sessionid presence."""
        if not path and cookies_str is None:
            return {
                "status": "error",
                "error": "Provide either 'path' or 'cookies_str'.",
            }
        try:
            backend = AuthBackend(cookies=path, cookies_str=cookies_str)
            cookies = backend.get_cookies(path=path, cookies_str=cookies_str)
        except (OSError, ValueError, InsufficientAuth) as exc:
            return {"status": "error", "error": str(exc)}

        has_sessionid = any(
            c.get("name") == config.selectors.login.cookie_of_interest for c in cookies
        )
        sanitized: list[dict[str, Any]] = []
        for cookie in cookies:
            entry: dict[str, Any] = {
                "name": cookie.get("name", ""),
                "domain": cookie.get("domain", ""),
                "path": cookie.get("path", "/"),
                "expiry": cookie.get("expiry"),
            }
            if include_values:
                entry["value"] = cookie.get("value", "")
            sanitized.append(entry)

        return {
            "status": "ok",
            "cookie_count": len(cookies),
            "has_sessionid": has_sessionid,
            "cookies": sanitized,
        }

    @mcp.tool()
    def save_cookies_file(
        path: str,
        cookies: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Save a list of Playwright-compatible cookie dicts into a Netscape cookie file."""
        coerced = _coerce_cookies_list(cookies)
        if not coerced:
            return {"status": "error", "error": "Cookies list must not be empty."}
        target = Path(path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        save_cookies(str(target), coerced)
        return {
            "status": "ok",
            "path": str(target),
            "cookie_count": len(coerced),
        }

    @mcp.tool()
    async def login_and_save_cookies(
        accounts: list[dict[str, str]],
        output_dir: str = "cookies_output",
        browser: BrowserLiteral = "chrome",
        executable_path: str | None = "auto",
    ) -> dict[str, Any]:
        """Interactively log into TikTok account(s) in a visible browser (for captcha) and save Netscape cookies."""
        if not accounts:
            return {"status": "error", "error": "Provide at least one account."}

        pairs: list[tuple[str, str]] = []
        for idx, acc in enumerate(accounts):
            user = acc.get("username", "").strip()
            pwd = acc.get("password", "").strip()
            if not user or not pwd:
                return {
                    "status": "error",
                    "error": f"Account at index {idx} must include non-empty 'username' and 'password'.",
                }
            pairs.append((user, pwd))

        resolved_browser, resolved_exec = _resolve_browser_selection(
            browser, executable_path
        )
        out_path = Path(output_dir).expanduser().resolve()
        out_path.mkdir(parents=True, exist_ok=True)

        def _run_login() -> dict[str, str]:
            username_and_cookies = login_accounts(
                accounts=pairs,
                name=resolved_browser,
                headless=False,
                executable_path=resolved_exec,
            )
            saved_files: dict[str, str] = {}
            for username, cookie_items in username_and_cookies.items():
                cookie_file = join(str(out_path), f"{username}.txt")
                save_cookies(path=cookie_file, cookies=cookie_items)
                saved_files[username] = cookie_file
            return saved_files

        try:
            saved = await asyncio.to_thread(_run_login)
            return {"status": "ok", "saved_files": saved}
        except Exception as exc:
            logger.error("MCP login_and_save_cookies failed: %s", exc)
            return {"status": "error", "error": str(exc)}

    @mcp.tool()
    async def upload_video(
        filename: str,
        description: str = "",
        schedule: str | None = None,
        cookies: str = "",
        cookies_str: str | None = None,
        cookies_list: list[dict[str, Any]] | None = None,
        sessionid: str | None = None,
        username: str = "",
        password: str = "",
        proxy: str | None = None,
        product_id: str | None = None,
        cover: str | None = None,
        visibility: VisibilityLiteral = "everyone",
        browser: BrowserLiteral = "chrome",
        headless: bool = True,
        executable_path: str | None = "auto",
        num_retries: int = 1,
        skip_split_window: bool = False,
        comment: bool = True,
        duet: bool = True,
        stitch: bool = True,
    ) -> dict[str, Any]:
        """Upload a single video to TikTok via Playwright browser automation."""
        preflight = validate_upload_request(
            filename=filename,
            description=description,
            schedule=schedule,
            cover=cover,
            visibility=visibility,
            proxy=proxy,
            cookies=cookies or None,
            cookies_str=cookies_str,
            cookies_list=cookies_list,
            sessionid=sessionid,
            username=username,
            password=password,
        )
        if not preflight["is_valid"]:
            return {
                "status": "error",
                "uploaded": False,
                "errors": preflight["errors"],
            }

        parsed_schedule = parse_schedule_input(schedule)
        parsed_proxy = _resolve_proxy_arg(proxy)
        coerced_cookies = _coerce_cookies_list(cookies_list)
        resolved_browser, resolved_exec = _resolve_browser_selection(
            browser, executable_path
        )

        def _run_upload() -> bool:
            with TikTokUploader(
                username=username,
                password=password,
                cookies=cookies,
                cookies_list=coerced_cookies,
                cookies_str=cookies_str,
                sessionid=sessionid,
                proxy=parsed_proxy,
                browser=resolved_browser,
                headless=headless,
                executable_path=resolved_exec,
            ) as uploader:
                return uploader.upload_video(
                    filename=filename,
                    description=description,
                    schedule=parsed_schedule,
                    product_id=product_id,
                    cover=cover,
                    visibility=visibility,
                    num_retries=num_retries,
                    skip_split_window=skip_split_window,
                    comment=comment,
                    duet=duet,
                    stitch=stitch,
                )

        try:
            ok = await asyncio.to_thread(_run_upload)
            return {
                "status": "ok" if ok else "failed",
                "uploaded": ok,
                "filename": abspath(filename),
                "browser": resolved_browser,
                "executable_path": resolved_exec,
            }
        except Exception as exc:
            logger.error("MCP upload_video failed: %s", exc)
            return {
                "status": "error",
                "uploaded": False,
                "filename": abspath(filename),
                "error": str(exc),
            }

    @mcp.tool()
    async def upload_videos(
        videos: list[dict[str, Any]],
        cookies: str = "",
        cookies_str: str | None = None,
        cookies_list: list[dict[str, Any]] | None = None,
        sessionid: str | None = None,
        username: str = "",
        password: str = "",
        proxy: str | None = None,
        browser: BrowserLiteral = "chrome",
        headless: bool = True,
        executable_path: str | None = "auto",
        num_retries: int = 1,
        skip_split_window: bool = False,
        comment: bool = True,
        duet: bool = True,
        stitch: bool = True,
    ) -> dict[str, Any]:
        """Batch-upload multiple videos in a single reusable authenticated browser session."""
        if not videos:
            return {"status": "error", "error": "videos list must not be empty."}

        prepared: list[VideoDict] = []
        for idx, item in enumerate(videos):
            video_path = item.get("path") or item.get("video") or item.get("filename")
            if not isinstance(video_path, str) or not video_path.strip():
                return {
                    "status": "error",
                    "error": f"videos[{idx}] is missing a valid 'path' string.",
                }
            entry: VideoDict = {"path": video_path}
            if isinstance(item.get("description"), str):
                entry["description"] = item["description"]
            if isinstance(item.get("product_id"), str):
                entry["product_id"] = item["product_id"]
            if isinstance(item.get("cover"), str):
                entry["cover"] = item["cover"]
            vis = item.get("visibility")
            if vis in {"everyone", "friends", "only_you"}:
                entry["visibility"] = vis
            sched_raw = item.get("schedule")
            if isinstance(sched_raw, str) and sched_raw.strip():
                sched_check = normalize_and_validate_schedule(sched_raw)
                if not sched_check["is_valid"]:
                    return {
                        "status": "error",
                        "error": f"videos[{idx}] invalid schedule: {sched_check['error']}",
                    }
                parsed_dt = parse_schedule_input(sched_raw)
                if parsed_dt is not None:
                    entry["schedule"] = parsed_dt
            prepared.append(entry)

        parsed_proxy = _resolve_proxy_arg(proxy)
        coerced_cookies = _coerce_cookies_list(cookies_list)
        resolved_browser, resolved_exec = _resolve_browser_selection(
            browser, executable_path
        )

        def _run_batch() -> list[VideoDict]:
            with TikTokUploader(
                username=username,
                password=password,
                cookies=cookies,
                cookies_list=coerced_cookies,
                cookies_str=cookies_str,
                sessionid=sessionid,
                proxy=parsed_proxy,
                browser=resolved_browser,
                headless=headless,
                executable_path=resolved_exec,
            ) as uploader:
                return uploader.upload_videos(
                    prepared,
                    num_retries=num_retries,
                    skip_split_window=skip_split_window,
                    comment=comment,
                    duet=duet,
                    stitch=stitch,
                )

        try:
            failed = await asyncio.to_thread(_run_batch)
            failed_paths = {v.get("path", "") for v in failed}
            succeeded_paths = [
                v.get("path", "")
                for v in prepared
                if v.get("path", "") not in failed_paths
            ]
            return {
                "status": "ok" if not failed else "partial_failure",
                "total_count": len(prepared),
                "uploaded_count": len(succeeded_paths),
                "failed_count": len(failed),
                "succeeded_videos": succeeded_paths,
                "failed_videos": [
                    {
                        k: (str(val) if isinstance(val, datetime.datetime) else val)
                        for k, val in v.items()
                    }
                    for v in failed
                ],
                "browser": resolved_browser,
                "executable_path": resolved_exec,
            }
        except Exception as exc:
            logger.error("MCP upload_videos failed: %s", exc)
            return {"status": "error", "error": str(exc)}

    @mcp.tool()
    async def run_runtime_verification(
        target: str = "all",
        skip_browser: bool = False,
    ) -> dict[str, Any]:
        """Run the deterministic runtime verification harness (scripts/verify_cli.py) for a feature or 'all'."""
        script_path = REPO_ROOT / "scripts" / "verify_cli.py"
        if not script_path.is_file():
            return {
                "status": "error",
                "error": f"Verification CLI not found at {script_path}",
            }

        cmd = [sys.executable, str(script_path), "verify", target]
        if skip_browser:
            cmd.append("--skip-browser")

        def _exec() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
            )

        proc = await asyncio.to_thread(_exec)
        try:
            payload: dict[str, Any] = json.loads(proc.stdout)
            return payload
        except json.JSONDecodeError:
            return {
                "status": "error",
                "returncode": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            }

    @mcp.resource("tiktok://config")
    def config_resource() -> str:
        """Current validated TikTokConfig JSON."""
        return json.dumps(config.model_dump(mode="json"), indent=2)

    @mcp.resource("tiktok://feature-map")
    def feature_map_resource() -> str:
        """User-facing feature-map.json for tiktok-agent."""
        path = REPO_ROOT / "feature-map.json"
        if path.is_file():
            return path.read_text(encoding="utf-8")
        return json.dumps({"status": "error", "message": "feature-map.json not found"})

    @mcp.resource("tiktok://spec/upload-flow")
    def upload_flow_spec_resource() -> str:
        """User-facing upload flow statechart and formal invariants."""
        path = REPO_ROOT / "docs" / "upload-flow-spec.md"
        if path.is_file():
            return path.read_text(encoding="utf-8")
        return "docs/upload-flow-spec.md not found"

    return mcp


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run the tiktok-agent MCP server (Tailscale IP Streamable HTTP by default, no auth)."
    )
    parser.add_argument(
        "--transport",
        choices=["streamable-http", "sse", "stdio"],
        default=os.environ.get("TIKTOK_MCP_TRANSPORT", "streamable-http"),
        help="MCP transport protocol (default: streamable-http).",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("TIKTOK_MCP_HOST", "auto"),
        help="Bind host IP/interface. 'auto' uses Tailscale IPv4 if present, else 127.0.0.1.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("TIKTOK_MCP_PORT", str(DEFAULT_MCP_PORT))),
        help=f"Port for HTTP/SSE transport (default: {DEFAULT_MCP_PORT}).",
    )
    parser.add_argument(
        "--path",
        default=os.environ.get("TIKTOK_MCP_PATH", DEFAULT_MCP_PATH),
        help=f"Endpoint path for Streamable HTTP transport (default: {DEFAULT_MCP_PATH}).",
    )
    parser.add_argument(
        "--stateless",
        action="store_true",
        help="Run Streamable HTTP in stateless JSON mode (no server-side session tracking).",
    )
    parser.add_argument(
        "--disable-host-check",
        action="store_true",
        default=os.environ.get("TIKTOK_MCP_DISABLE_HOST_CHECK", "").lower()
        in {"1", "true", "yes"},
        help="Disable DNS rebinding Host/Origin checks (useful behind reverse proxies).",
    )
    parser.add_argument(
        "--allowed-hosts",
        default=os.environ.get("TIKTOK_MCP_ALLOWED_HOSTS", ""),
        help="Comma-separated extra Host header values (IPs or MagicDNS names) to allow.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_arg_parser().parse_args(argv)
    bind_host, ts_info = resolve_bind_host(args.host)
    extra_hosts = [h.strip() for h in args.allowed_hosts.split(",") if h.strip()]
    server = create_mcp_server(
        bind_host=bind_host,
        bind_port=args.port,
        mcp_path=args.path,
        tailscale_info=ts_info,
    )

    transport: TransportLiteral = args.transport
    if transport == "stdio":
        server.run(transport="stdio")
        return

    security = build_transport_security(
        host=bind_host,
        dns_name=ts_info.get("dns_name"),
        disable_host_check=args.disable_host_check,
        extra_allowed_hosts=extra_hosts,
    )

    if transport == "streamable-http":
        endpoint = f"http://{bind_host}:{args.port}{args.path}"
        health_url = f"http://{bind_host}:{args.port}/health"
        logger.info(
            "Starting tiktok-agent MCP (streamable-http, no auth) at %s", endpoint
        )
        logger.info("Health endpoint available at %s", health_url)
        server.run(
            transport="streamable-http",
            host=bind_host,
            port=args.port,
            streamable_http_path=args.path,
            stateless_http=args.stateless,
            transport_security=security,
        )
        return

    endpoint = f"http://{bind_host}:{args.port}/sse"
    logger.info("Starting tiktok-agent MCP (sse, no auth) at %s", endpoint)
    server.run(
        transport="sse",
        host=bind_host,
        port=args.port,
        transport_security=security,
    )


if __name__ == "__main__":
    main()
