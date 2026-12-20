"""Single-process authentication limits, using the peer address supplied by ASGI."""

from hashlib import sha256
from math import ceil
from time import time

from fastapi import HTTPException, Request
from limits import RateLimitItemPerMinute
from limits.storage import MemoryStorage
from limits.strategies import MovingWindowRateLimiter

_limiter = MovingWindowRateLimiter(MemoryStorage())


def check_limit(request: Request, per_minute: int, target: str | None = None) -> None:
    budget = RateLimitItemPerMinute(per_minute)
    keys = [("ip", request.client.host if request.client else "unknown")]
    if target:
        keys.append(("target", sha256(target.encode()).hexdigest()))
    for scope, key in keys:
        bucket = (request.url.path, scope, key)
        if not _limiter.hit(budget, *bucket):
            reset, _ = _limiter.get_window_stats(budget, *bucket)
            raise HTTPException(
                status_code=429,
                detail="Too many attempts. Try again later.",
                headers={"Retry-After": str(max(1, ceil(reset - time())))},
            )
