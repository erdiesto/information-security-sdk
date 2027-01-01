"""Bounded in-process token bucket for application-level admission control."""

import math
import threading
import time


class RateLimiter:
    def __init__(self, *, capacity: int, refill_per_second: float, max_keys: int = 10_000, clock=time.monotonic):
        if (type(capacity) is not int or capacity < 1 or type(max_keys) is not int or max_keys < 1
            or not math.isfinite(refill_per_second) or refill_per_second <= 0):
            raise ValueError("Positive finite limiter settings are required")
        self.capacity = capacity
        self.rate = refill_per_second
        self.max_keys = max_keys
        self.clock = clock
        self._buckets = {}
        self._lock = threading.Lock()
        self._last_sweep = clock()

    def allow(self, key: str) -> bool:
        if not isinstance(key, str) or not 1 <= len(key) <= 256:
            return False
        with self._lock:
            now = self.clock()
            # Only fully replenished buckets can be removed without resetting a limit early.
            interval = self.capacity / self.rate
            if now - self._last_sweep >= interval:
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < interval}
                self._last_sweep = now
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self.max_keys:
                    return False
                tokens, previous = float(self.capacity), now
            else:
                tokens, previous = bucket
                tokens = min(self.capacity, tokens + max(0, now - previous) * self.rate)
            allowed = tokens >= 1
            self._buckets[key] = (tokens - 1 if allowed else tokens, max(now, previous))
            return allowed
