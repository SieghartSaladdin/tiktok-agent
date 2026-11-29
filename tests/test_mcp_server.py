"""Unit and Streamable HTTP integration tests for the TikTok Agent MCP server."""

import asyncio
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx2
from freezegun import freeze_time
from mcp.types import CallToolResult

from tiktok_uploader.mcp_server import (
    build_transport_security,
    create_mcp_server,
    resolve_bind_host,
)


def _extract_result(raw: Any) -> dict[str, Any]:
    assert isinstance(raw, CallToolResult)
    assert raw.is_error is False
    if raw.structured_content is not None:
        return dict(raw.structured_content)
    assert raw.content
    first = raw.content[0]
    text = getattr(first, "text", "")
    parsed: dict[str, Any] = json.loads(text)
    return parsed


def test_dynamic_tailscale_host_resolution() -> None:
    """Host binding resolves dynamically from the active machine's Tailscale IP (never hardcoded)."""
    fake_ts = {
        "tailscale_available": True,
        "ipv4": "100.99.88.77",
        "dns_name": "fafnir-host.tailnet.ts.net",
    }
    with patch(
        "tiktok_uploader.mcp_server.detect_tailscale_network", return_value=fake_ts
    ):
        host, info = resolve_bind_host("auto")
        assert host == "100.99.88.77"
        assert info["dns_name"] == "fafnir-host.tailnet.ts.net"

        explicit_host, _ = resolve_bind_host("0.0.0.0")
        assert explicit_host == "0.0.0.0"

    no_ts = {"tailscale_available": False, "ipv4": None, "dns_name": None}
    with patch(
        "tiktok_uploader.mcp_server.detect_tailscale_network", return_value=no_ts
    ):
        fallback_host, _ = resolve_bind_host("auto")
        assert fallback_host == "127.0.0.1"


def test_transport_security_allows_remote_tailscale_and_extra_hosts() -> None:
    sec = build_transport_security(
        host="100.99.88.77",
        dns_name="fafnir.tailnet.ts.net",
        extra_allowed_hosts=["custom.internal"],
    )
    assert sec.enable_dns_rebinding_protection is True
    assert "100.99.88.77:*" in sec.allowed_hosts
    assert "fafnir.tailnet.ts.net:*" in sec.allowed_hosts
    assert "custom.internal:*" in sec.allowed_hosts

    open_sec = build_transport_security(host="0.0.0.0")
    assert open_sec.enable_dns_rebinding_protection is False


def test_all_tools_and_resources_registered() -> None:
    async def _run() -> tuple[set[str], set[str]]:
        server = create_mcp_server()
        tools = {t.name for t in await server.list_tools()}
        resources = {str(r.uri) for r in await server.list_resources()}
        return tools, resources

    tools, resources = asyncio.run(_run())
    assert tools == {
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
    assert resources == {
        "tiktok://config",
        "tiktok://feature-map",
        "tiktok://spec/upload-flow",
    }


@freeze_time("2026-06-15 12:00:00")
def test_validation_cookie_and_config_tools(tmp_path: Path) -> None:
    video = tmp_path / "sample.mp4"
    video.write_bytes(b"mp4-bytes")
    cover = tmp_path / "thumb.png"
    cover.write_bytes(b"png-bytes")
    cookies_file = tmp_path / "saved_cookies.txt"

    async def _run() -> None:
        server = create_mcp_server(bind_host="100.99.88.77", bind_port=8765)

        health = _extract_result(await server.call_tool("health_check", {}))
        assert health["status"] == "ok"
        assert health["auth_required"] is False
        assert health["bind_host"] == "100.99.88.77"

        cfg = _extract_result(await server.call_tool("get_config", {}))
        assert "selectors" in cfg
        assert "mp4" in cfg["supported_file_types"]

        browsers = _extract_result(await server.call_tool("detect_browsers", {}))
        assert "browsers" in browsers

        proxy = _extract_result(
            await server.call_tool(
                "parse_proxy_string", {"proxy": "u1:p1@10.0.0.1:8080"}
            )
        )
        assert proxy["status"] == "ok"
        assert proxy["proxy"] == {
            "user": "u1",
            "password": "p1",
            "host": "10.0.0.1",
            "port": "8080",
        }

        sched_ok = _extract_result(
            await server.call_tool(
                "validate_schedule", {"schedule": "2026-06-15 13:07"}
            )
        )
        assert sched_ok["is_valid"] is True
        assert sched_ok["rounded_utc"].startswith("2026-06-15T13:10:00")

        sched_bad = _extract_result(
            await server.call_tool(
                "validate_schedule", {"schedule": "2026-06-15 12:05"}
            )
        )
        assert sched_bad["is_valid"] is False

        saved = _extract_result(
            await server.call_tool(
                "save_cookies_file",
                {
                    "path": str(cookies_file),
                    "cookies": [
                        {
                            "name": "sessionid",
                            "value": "secret-val",
                            "domain": ".tiktok.com",
                            "path": "/",
                            "expiry": 1893456000,
                        }
                    ],
                },
            )
        )
        assert saved["status"] == "ok"
        assert cookies_file.is_file()

        parsed_masked = _extract_result(
            await server.call_tool(
                "parse_cookies_netscape",
                {"path": str(cookies_file), "include_values": False},
            )
        )
        assert parsed_masked["status"] == "ok"
        assert parsed_masked["has_sessionid"] is True
        assert "value" not in parsed_masked["cookies"][0]

        preflight_ok = _extract_result(
            await server.call_tool(
                "validate_upload_request",
                {
                    "filename": str(video),
                    "cover": str(cover),
                    "description": "hello #tiktok",
                    "schedule": "2026-06-15 13:00",
                    "visibility": "friends",
                    "sessionid": "sess-123",
                },
            )
        )
        assert preflight_ok["is_valid"] is True
        assert preflight_ok["errors"] == []

        preflight_bad = _extract_result(
            await server.call_tool(
                "validate_upload_request",
                {"filename": str(tmp_path / "missing.mp4")},
            )
        )
        assert preflight_bad["is_valid"] is False
        assert len(preflight_bad["errors"]) >= 2

        verif = _extract_result(
            await server.call_tool(
                "run_runtime_verification",
                {"target": "config-and-selectors", "skip_browser": True},
            )
        )
        assert verif["status"] == "pass"

    asyncio.run(_run())


@patch("tiktok_uploader.mcp_server.login_accounts")
@patch("tiktok_uploader.upload.get_browser")
@patch("tiktok_uploader.auth.AuthBackend.authenticate_agent")
@patch("tiktok_uploader.upload.complete_upload_form")
def test_upload_and_login_tools(
    mock_complete: MagicMock,
    mock_auth: MagicMock,
    mock_browser: MagicMock,
    mock_login_accounts: MagicMock,
    tmp_path: Path,
) -> None:
    video1 = tmp_path / "clip1.mp4"
    video2 = tmp_path / "clip2.mp4"
    video1.write_bytes(b"v1")
    video2.write_bytes(b"v2")

    mock_page = MagicMock()
    mock_browser.return_value = mock_page
    mock_auth.return_value = mock_page
    mock_login_accounts.return_value = {
        "alice": [
            {
                "name": "sessionid",
                "value": "tok1",
                "domain": ".tiktok.com",
                "path": "/",
                "expiry": 1893456000,
            }
        ]
    }

    async def _run() -> None:
        server = create_mcp_server()

        single = _extract_result(
            await server.call_tool(
                "upload_video",
                {
                    "filename": str(video1),
                    "description": "Single clip",
                    "sessionid": "sess-1",
                    "visibility": "only_you",
                },
            )
        )
        assert single["status"] == "ok"
        assert single["uploaded"] is True
        assert mock_complete.call_count == 1

        batch = _extract_result(
            await server.call_tool(
                "upload_videos",
                {
                    "videos": [
                        {"path": str(video1), "description": "Clip 1"},
                        {"path": str(video2), "description": "Clip 2"},
                    ],
                    "sessionid": "sess-1",
                },
            )
        )
        assert batch["status"] == "ok"
        assert batch["uploaded_count"] == 2
        assert batch["failed_count"] == 0

        login_res = _extract_result(
            await server.call_tool(
                "login_and_save_cookies",
                {
                    "accounts": [{"username": "alice", "password": "pw"}],
                    "output_dir": str(tmp_path / "out_cookies"),
                },
            )
        )
        assert login_res["status"] == "ok"
        assert Path(login_res["saved_files"]["alice"]).is_file()

    asyncio.run(_run())


def test_streamable_http_no_auth_over_tailscale_host() -> None:
    """Streamable HTTP app serves /health and /mcp without auth using a Tailscale Host header."""
    tailscale_ip = "100.99.88.77"
    server = create_mcp_server(
        bind_host=tailscale_ip,
        bind_port=8765,
        tailscale_info={
            "tailscale_available": True,
            "ipv4": tailscale_ip,
            "dns_name": "fafnir.tailnet.ts.net",
        },
    )
    security = build_transport_security(
        host=tailscale_ip, dns_name="fafnir.tailnet.ts.net"
    )
    app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=security,
        host=tailscale_ip,
    )

    async def _run() -> None:
        async with server.session_manager.run():
            transport = httpx2.ASGITransport(app=app)
            async with httpx2.AsyncClient(
                transport=transport, base_url=f"http://{tailscale_ip}:8765"
            ) as client:
                health_resp = await client.get("/health")
                assert health_resp.status_code == 200
                health_json = health_resp.json()
                assert health_json["status"] == "ok"
                assert health_json["auth_required"] is False

                mcp_headers = {
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                }
                init_resp = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "test-client", "version": "1.0.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200, init_resp.text
                init_body = init_resp.json()
                assert init_body["result"]["serverInfo"]["name"] == "tiktok-agent"

                list_resp = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {},
                    },
                )
                assert list_resp.status_code == 200, list_resp.text
                tool_names = {t["name"] for t in list_resp.json()["result"]["tools"]}
                assert "upload_video" in tool_names
                assert "upload_videos" in tool_names
                assert len(tool_names) == 12

                call_resp = await client.post(
                    "/mcp",
                    headers=mcp_headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "health_check", "arguments": {}},
                    },
                )
                assert call_resp.status_code == 200, call_resp.text
                call_body = call_resp.json()
                assert call_body["result"]["structuredContent"]["status"] == "ok"

    asyncio.run(_run())
