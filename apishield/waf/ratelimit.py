from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """
    Thread-safe sliding-window rate limiter protecting upstream APIs against DoS and brute force.

    Algorithm & Security Rationale:
        Unlike naive fixed-window counters (which allow 2x traffic bursts across minute
        boundaries), a sliding-window log stores monotonic timestamps in a double-ended
        queue (`collections.deque`). On each request, expired timestamps older than
        `now - window_seconds` are evicted in O(k) amortized time, ensuring strict
        enforcement across any rolling 60-second interval.
    """

    def __init__(self, window_seconds: int = 60) -> None:
        """Initialize the sliding window duration and per-bucket synchronization lock."""
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, max_requests: int) -> tuple[bool, int]:
        """
        Evaluate whether `key` (typically `<tenant_id>:<client_ip>`) may proceed.

        Args:
            key: Composite tenant + client identifier isolating rate-limit state per tenant.
            max_requests: Maximum permitted requests within the trailing `window_seconds`.

        Returns:
            `(True, 0)` if permitted, or `(False, retry_after_seconds)` if throttled.
        """
        # Use monotonic clock so system NTP clock adjustments cannot break rate windows
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            bucket = self._buckets[key]

            # Evict all timestamps that have fallen outside the trailing sliding window
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            # Reject the request if the active window has already reached capacity
            if len(bucket) >= max_requests:
                oldest_timestamp = bucket[0]
                retry_after = max(1, int(self.window_seconds - (now - oldest_timestamp)))
                return False, retry_after

            # Record current request timestamp and allow traffic through
            bucket.append(now)
            return True, 0