# TikTok Uploader — User-Facing Statechart & Formal Invariants

This specification documents the stateful lifecycle of a `TikTokUploader` session from the user's point of view and lists the safety and liveness invariants verified automatically in [`tests/test_invariants.py`](../tests/test_invariants.py).

## User-Facing Statechart

```mermaid
stateDiagram-v2
    [*] --> Idle: Initialize TikTokUploader (no browser yet)

    Idle --> ValidatingBatch: Call upload_video / upload_videos
    ValidatingBatch --> BatchFailed: Empty video list or unmapped path
    ValidatingBatch --> LaunchingBrowser: First valid batch (browser not started)
    ValidatingBatch --> ProcessingVideo: Browser already authenticated

    LaunchingBrowser --> Authenticating: Browser page created via get_browser()
    Authenticating --> AuthFailed: Missing or rejected cookies/credentials
    Authenticating --> ProcessingVideo: Authenticated session ready

    ProcessingVideo --> SkippedInvalid: Unsupported file or invalid UTC schedule
    ProcessingVideo --> CompletingForm: File & schedule valid
    CompletingForm --> VideoPublished: Post confirmed
    CompletingForm --> VideoFailed: Retries exhausted or browser error

    SkippedInvalid --> ProcessingVideo: Next video in batch
    VideoPublished --> ProcessingVideo: Next video in batch
    VideoFailed --> ProcessingVideo: Next video in batch

    SkippedInvalid --> BatchDone: Batch complete (failed list returned)
    VideoPublished --> BatchDone: Batch complete (failed list returned)
    VideoFailed --> BatchDone: Batch complete (failed list returned)

    BatchDone --> ClosingBrowser: Context exit / close()
    AuthFailed --> ClosingBrowser: Context exit / close()
    BatchFailed --> ClosingBrowser: Context exit / close()
    ClosingBrowser --> [*]: Browser closed (_page = None)
```

### Statechart Review Checklist

- **Recoverable errors:** Per-video validation or upload failures record the video in `failed` and continue to the next item rather than aborting the whole batch.
- **Impossible transitions absent:** A browser is never launched before `upload_video` / `upload_videos` is invoked; unauthenticated credentials fail in `AuthBackend.__init__` before any browser starts.
- **Bounded exits:** Every batch terminates after `N` items, and exiting the context manager always transitions to `ClosingBrowser -> [*]`.

## Formal Invariants

### Safety Invariants ("bad thing never happens")

1. **Schedule Rounding Soundness & Monotonicity:** For every UTC minute $m \in \{0,\dots,59\}$ and every divisor $k \mid 60$, `_get_valid_schedule_minute(t, k)` returns $t'$ such that $t \le t' < t + k\text{ min}$, $t'.\text{minute} \equiv 0 \pmod k$, and rounding is idempotent.
2. **Schedule Window Bounds:** `_check_valid_schedule(t)` returns `True` if and only if $t \in [\text{now} + 20\text{ min},\ \text{now} + 10\text{ days}]$ and $t.\text{minute} \equiv 0 \pmod 5$.
3. **Authentication Precondition Safety:** `AuthBackend` never initializes when neither a cookie source nor a complete `(username, password)` pair is supplied.
4. **Single Lazy Browser Session:** A `TikTokUploader` instance launches and authenticates at most one browser across $N \ge 1$ uploads, and launches zero browsers when $0$ uploads are attempted.

### Liveness Properties ("good thing eventually happens")

5. **Batch Accounting & Failure Isolation:** Every video in a batch of size $N$ resolves to either published or returned in `failed` ($|\text{published}| + |\text{failed}| = N$), `on_complete` fires once per video, and a failure on item $i$ never prevents item $i + 1$ from running.
6. **Guaranteed Session Cleanup:** Exiting `with TikTokUploader(...)` always closes an open browser and resets `_page` to `None`, even when an exception escapes.

## Verification Command & Bounds

```bash
uv run pytest tests/test_invariants.py -v
```

- **State space covered:** Exhaustive over all 60 minutes $\times$ 11 divisors of 60 (`660` rounding states), boundary sweep across the 20-minute and 10-day schedule edges, exhaustive credential-input truth table (`2^6 = 64` combinations), and deterministic batch failure-pattern matrices.
