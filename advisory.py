"""Optional advisory only. Disabled unless explicitly configured, no paid credentials."""

import asyncio
import logging
import math
import time
from email.utils import parsedate_to_datetime
from collections import deque

import httpx

logger = logging.getLogger(__name__)

FLAGS = (
    "cybercrime",
    "money_laundering",
    "financial_crime",
    "darkweb_transactions",
    "phishing_activities",
    "blacklist_doubt",
    "stealing_attack",
    "blackmail_activities",
    "sanctioned",
    "mixer",
    "fake_kyc",
)


class GoPlus:
    def __init__(self, rpm=95, *, clock=time.monotonic):
        if rpm < 1:
            raise ValueError("RPM must be positive")
        self.clock = clock
        self.maximum = self.rpm = rpm
        self.recover_at = 0
        self.requests = deque()
        self.cooldown = 0

    def limits(self):
        return {
            "maximum_rpm": self.maximum,
            "current_rpm": self.rpm,
            "pause_seconds": max(0, math.ceil(self.cooldown - self.clock())),
        }

    def throttle(self, retry_after):
        now = self.clock()
        delay = 60
        if retry_after:
            try:
                delay = (
                    int(retry_after)
                    if retry_after.isdecimal()
                    else math.ceil(parsedate_to_datetime(retry_after).timestamp() - time.time())
                )
            except (ValueError, TypeError, OverflowError, OSError):
                delay = 60
        # Concurrent requests may report the same throttling episode.
        if now >= self.cooldown:
            self.rpm = max(1, self.rpm // 2)
        self.cooldown = max(self.cooldown, now + max(60, min(delay, 86400)))
        self.recover_at = self.cooldown + 60

    def success(self):
        now = self.clock()
        if self.rpm < self.maximum and now >= self.recover_at:
            self.rpm = min(self.maximum, self.rpm + 5)
            self.recover_at = now + 60

    async def lookup(self, address):
        def failure(reason):
            logger.warning("GoPlus screening unavailable reason=%s", reason)
            return {"source": "goplus", "status": "unknown"}

        now = self.clock()
        while self.requests and self.requests[0] <= now - 60:
            self.requests.popleft()
        if now < self.cooldown or len(self.requests) >= self.rpm:
            return failure("local_rate_limit" if now >= self.cooldown else "cooldown")
        self.requests.append(now)
        try:
            async with asyncio.timeout(1), httpx.AsyncClient(trust_env=False) as client:
                res = await client.get(
                    "https://api.gopluslabs.io/api/v1/address_security/" + address,
                    params={"chain_id": "solana"},
                )
                if res.status_code == 429:
                    self.throttle(res.headers.get("Retry-After"))
                res.raise_for_status()
                data = res.json()
                if data["code"] != 1 or not isinstance(data["result"], dict):
                    return failure("invalid_response")
                values = data["result"]
                flags = [k for k in FLAGS if values.get(k) == "1"]
                if flags:
                    self.success()
                    return {"source": "goplus", "status": "flagged", "signals": flags}
                if all(values.get(k) == "0" for k in FLAGS):
                    self.success()
                    return {"source": "goplus", "status": "no_flags"}
        except httpx.HTTPStatusError as exc:
            return failure(exc.response.status_code)
        except Exception as exc:
            # Never log provider URLs, which contain the wallet address.
            return failure(type(exc).__name__)
        return failure("incomplete_response")
