"""Executable invariant and exhaustive state-space checks for docs/upload-flow-spec.md."""

import datetime
import itertools
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import pytz
from freezegun import freeze_time

from tiktok_uploader.auth import AuthBackend, InsufficientAuth
from tiktok_uploader.types import Cookie, VideoDict
from tiktok_uploader.upload import (
    TikTokUploader,
    _check_valid_schedule,
    _get_valid_schedule_minute,
)


def test_invariant_schedule_rounding_exhaustive() -> None:
    """Invariant 1: Exhaustive check across all 60 minutes x all divisors of 60 (660 states)."""
    divisors_of_60 = [1, 2, 3, 4, 5, 6, 10, 12, 15, 20, 30]
    for minute in range(60):
        base = pytz.UTC.localize(datetime.datetime(2026, 6, 15, 12, minute))
        for multiple in divisors_of_60:
            rounded = _get_valid_schedule_minute(base, multiple)
            assert rounded >= base, (
                f"Counterexample (monotonicity): minute={minute}, multiple={multiple} -> {rounded}"
            )
            assert (rounded - base) < datetime.timedelta(minutes=multiple), (
                f"Counterexample (minimal ceiling): minute={minute}, multiple={multiple} -> {rounded}"
            )
            assert rounded.minute % multiple == 0, (
                f"Counterexample (alignment): minute={minute}, multiple={multiple} -> {rounded}"
            )
            assert _get_valid_schedule_minute(rounded, multiple) == rounded, (
                f"Counterexample (idempotence): minute={minute}, multiple={multiple}"
            )


@freeze_time("2026-06-15 12:00:00")
def test_invariant_schedule_window_bounds() -> None:
    """Invariant 2: Exhaustive boundary sweep around 20-minute lower and 10-day upper limits."""
    now = pytz.UTC.localize(datetime.datetime(2026, 6, 15, 12, 0))
    lower_offsets = range(-10, 40)
    upper_offsets = range(10 * 24 * 60 - 15, 10 * 24 * 60 + 15)

    for offset_minutes in list(lower_offsets) + list(upper_offsets):
        candidate = now + datetime.timedelta(minutes=offset_minutes)
        expected = 20 <= offset_minutes <= 10 * 24 * 60 and candidate.minute % 5 == 0
        assert _check_valid_schedule(candidate) is expected, (
            f"Counterexample at offset={offset_minutes}m ({candidate}): expected {expected}"
        )


def test_invariant_auth_precondition_truth_table() -> None:
    """Invariant 3: Exhaustive truth table over all 2^6 = 64 credential input combinations."""
    for (
        has_user,
        has_pass,
        has_cookies_path,
        has_cookies_str,
        has_cookies_list,
        has_sessionid,
    ) in itertools.product([False, True], repeat=6):
        partial_pair = has_user ^ has_pass
        has_cookie_source = any(
            [has_cookies_path, has_cookies_str, has_cookies_list, has_sessionid]
        )
        should_succeed = (not partial_pair) and (
            has_cookie_source or (has_user and has_pass)
        )

        username = "alice" if has_user else ""
        password = "secret" if has_pass else ""
        cookies_path = "cookies.txt" if has_cookies_path else None
        cookies_str = (
            ".tiktok.com\tTRUE\t/\tTRUE\t0\tsessionid\tx" if has_cookies_str else None
        )
        cookies_list: list[Cookie] | None = (
            [{"name": "sessionid", "value": "x"}] if has_cookies_list else None
        )
        sessionid = "sess-1" if has_sessionid else None

        if should_succeed:
            backend = AuthBackend(
                username=username,
                password=password,
                cookies=cookies_path,
                cookies_str=cookies_str,
                cookies_list=cookies_list,
                sessionid=sessionid,
            )
            assert backend is not None
        else:
            with pytest.raises(InsufficientAuth):
                AuthBackend(
                    username=username,
                    password=password,
                    cookies=cookies_path,
                    cookies_str=cookies_str,
                    cookies_list=cookies_list,
                    sessionid=sessionid,
                )


@patch("tiktok_uploader.upload.get_browser")
@patch("tiktok_uploader.auth.AuthBackend.authenticate_agent")
@patch("tiktok_uploader.upload.complete_upload_form")
def test_invariant_batch_isolation_and_single_browser_cleanup(
    mock_complete_upload: MagicMock,
    mock_auth: MagicMock,
    mock_browser: MagicMock,
    tmp_path: Path,
) -> None:
    """Invariants 4, 5, 6: Lazy single browser, per-video failure isolation, and cleanup."""
    video_files = []
    for idx in range(3):
        p = tmp_path / f"clip_{idx}.mp4"
        p.write_bytes(b"video")
        video_files.append(str(p))

    mock_page = MagicMock()
    mock_browser.return_value = mock_page
    mock_auth.return_value = mock_page

    # Fail only on the middle video; items 0 and 2 must still succeed.
    def _side_effect(_page, path, *_args, **_kwargs) -> None:
        if path.endswith("clip_1.mp4"):
            raise RuntimeError("transient upload error")

    mock_complete_upload.side_effect = _side_effect
    completed: list[VideoDict] = []

    with TikTokUploader(sessionid="sess-1") as uploader:
        mock_browser.assert_not_called()
        batch: list[VideoDict] = [
            {"path": p, "description": f"d{i}"} for i, p in enumerate(video_files)
        ]
        failed = uploader.upload_videos(batch, on_complete=completed.append)

        assert len(failed) == 1
        assert failed[0]["path"] == video_files[1]
        assert len(completed) == 3
        mock_browser.assert_called_once()
        mock_auth.assert_called_once()

    # Exiting context manager must close browser and clear _page.
    mock_page.context.browser.close.assert_called_once()
    assert uploader._page is None
