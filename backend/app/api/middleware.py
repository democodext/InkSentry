"""HTTP security headers, correlation ID, request size cap, and rate-limiting middleware."""

from __future__ import annotations

import ipaddress
import re
import time
import uuid
from collections import OrderedDict, deque

from fastapi.responses import JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.exceptions import PayloadTooLargeError
from app.core.logging import correlation_id_ctx, get_logger
from app.schemas.responses import ErrorBodyDTO, ErrorResponse

_SAFE_CORRELATION_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
logger = get_logger("inksentry.http")


def _extract_correlation_id(scope: Scope) -> str:
    for key, value in scope.get("headers", []):
        if key.lower() == b"x-correlation-id":
            candidate = value.decode("ascii", errors="ignore").strip()
            if _SAFE_CORRELATION_RE.match(candidate):
                return candidate
    return f"req-{uuid.uuid4().hex[:12]}"


def _build_error_json(
    *,
    status_code: int,
    code: str,
    message: str,
    correlation_id: str,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        error=ErrorBodyDTO(
            code=code,
            message=message,
            correlation_id=correlation_id,
            details=[],
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(mode="json"),
        headers=headers,
    )


class CorrelationAndSecurityHeadersMiddleware:
    """Pure ASGI middleware attaching correlation IDs, security headers, and safe access logs."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        correlation_id = _extract_correlation_id(scope)
        scope.setdefault("state", {})["correlation_id"] = correlation_id
        token = correlation_id_ctx.set(correlation_id)
        status_code = 500

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                headers = MutableHeaders(scope=message)
                headers["X-Correlation-ID"] = correlation_id
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Cache-Control"] = "no-store"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
            await send(message)

        try:
            await self._app(scope, receive, send_wrapper)
        finally:
            correlation_id_ctx.reset(token)
            logger.info(
                "http_request",
                extra={
                    "event": "http_request",
                    "correlation_id": correlation_id,
                    "method": scope.get("method", "UNKNOWN"),
                    "path": scope.get("path", "/"),
                    "status_code": status_code,
                },
            )


class RequestSizeLimitMiddleware:
    """Pure ASGI middleware enforcing strict maximum HTTP request body bytes."""

    def __init__(
        self,
        app: ASGIApp,
        max_request_bytes: int,
        path_limits: dict[str, int] | None = None,
    ) -> None:
        self._app = app
        self._max_request_bytes = max_request_bytes
        self._path_limits = path_limits or {}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        path = scope.get("path", "/")
        limit_bytes = self._path_limits.get(path, self._max_request_bytes)
        correlation_id = scope.get("state", {}).get("correlation_id") or _extract_correlation_id(scope)

        for key, value in scope.get("headers", []):
            if key.lower() == b"content-length":
                try:
                    content_length = int(value.decode("ascii"))
                    if content_length < 0:
                        raise ValueError("negative")
                except ValueError:
                    resp = _build_error_json(
                        status_code=400,
                        code="INVALID_CONTENT_LENGTH",
                        message="Malformed Content-Length header.",
                        correlation_id=correlation_id,
                    )
                    await resp(scope, receive, send)
                    return

                if content_length > limit_bytes:
                    resp = _build_error_json(
                        status_code=413,
                        code="PAYLOAD_TOO_LARGE",
                        message=f"Request body exceeds maximum allowed size of {limit_bytes} bytes.",
                        correlation_id=correlation_id,
                    )
                    await resp(scope, receive, send)
                    return

        total_bytes = 0

        async def limited_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                total_bytes += len(message.get("body", b""))
                if total_bytes > limit_bytes:
                    raise PayloadTooLargeError(
                        f"Request body exceeds maximum allowed size of {limit_bytes} bytes."
                    )
            return message

        await self._app(scope, limited_receive, send)


def resolve_client_ip(
    scope: Scope,
    trusted_proxies: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> str:
    """Resolve client IP safely, honoring X-Forwarded-For ONLY from trusted proxy peers."""
    client = scope.get("client")
    peer_ip = str(client[0]).strip() if client and client[0] else "unknown"
    if not trusted_proxies or peer_ip == "unknown":
        return peer_ip

    try:
        peer_addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return peer_ip

    if not any(peer_addr in net for net in trusted_proxies):
        return peer_ip

    forwarded_values: list[str] = []
    for key, value in scope.get("headers", []):
        if key.lower() == b"x-forwarded-for":
            forwarded_values.append(value.decode("ascii", errors="ignore"))
    if not forwarded_values:
        return peer_ip

    hops = [part.strip() for header in forwarded_values for part in header.split(",") if part.strip()]
    # Walk right-to-left skipping configured trusted proxies so spoofed left-hand hops are ignored.
    for raw_hop in reversed(hops):
        try:
            hop_addr = ipaddress.ip_address(raw_hop)
        except ValueError:
            continue
        if not any(hop_addr in net for net in trusted_proxies):
            return str(hop_addr)
    return peer_ip


class SlidingWindowIpLimiter:
    """Bounded per-IP sliding-window tracker with LRU and stale eviction."""

    def __init__(self, *, limit_per_minute: int, max_tracked_ips: int = 10_000) -> None:
        self._limit = limit_per_minute
        self._window_seconds = 60.0
        self._max_tracked_ips = max_tracked_ips
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict_if_needed(self, now: float) -> None:
        if len(self._hits) < self._max_tracked_ips:
            return
        stale_keys = [
            ip
            for ip, q in self._hits.items()
            if not q or (now - q[-1]) > self._window_seconds
        ]
        for key in stale_keys:
            self._hits.pop(key, None)
        while len(self._hits) >= self._max_tracked_ips:
            self._hits.popitem(last=False)

    def _prune_bucket(self, key: str, now: float) -> deque[float] | None:
        bucket = self._hits.get(key)
        if bucket is None:
            return None
        self._hits.move_to_end(key)
        while bucket and (now - bucket[0]) > self._window_seconds:
            bucket.popleft()
        return bucket

    def retry_after_if_limited(self, key: str) -> int | None:
        """Return Retry-After seconds if key has reached its limit, else None."""
        now = time.monotonic()
        bucket = self._prune_bucket(key, now)
        if bucket is not None and len(bucket) >= self._limit:
            return max(1, int(self._window_seconds - (now - bucket[0])))
        return None

    def record_hit(self, key: str) -> None:
        """Record an event timestamp for key."""
        now = time.monotonic()
        bucket = self._prune_bucket(key, now)
        if bucket is None:
            self._evict_if_needed(now)
            bucket = deque()
            self._hits[key] = bucket
        bucket.append(now)

    def check_and_record(self, key: str) -> int | None:
        """Atomically enforce limit and record hit; returns Retry-After seconds if rejected."""
        retry_after = self.retry_after_if_limited(key)
        if retry_after is not None:
            return retry_after
        self.record_hit(key)
        return None


class InMemoryRateLimitMiddleware:
    """Pure ASGI sliding-window per-IP rate limiter with bounded memory."""

    def __init__(
        self,
        app: ASGIApp,
        requests_per_minute: int = 30,
        max_tracked_ips: int = 10_000,
        trusted_proxy_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
    ) -> None:
        self._app = app
        self._limiter = SlidingWindowIpLimiter(
            limit_per_minute=requests_per_minute,
            max_tracked_ips=max_tracked_ips,
        )
        self._hits = self._limiter._hits  # Preserve attribute visibility for existing unit tests
        self._trusted_proxies = trusted_proxy_networks

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        client_host = resolve_client_ip(scope, self._trusted_proxies)
        retry_after = self._limiter.check_and_record(client_host)
        if retry_after is not None:
            correlation_id = scope.get("state", {}).get("correlation_id") or _extract_correlation_id(
                scope
            )
            resp = _build_error_json(
                status_code=429,
                code="RATE_LIMIT_EXCEEDED",
                message="Rate limit exceeded. Please retry later.",
                correlation_id=correlation_id,
                headers={"Retry-After": str(retry_after)},
            )
            await resp(scope, receive, send)
            return

        await self._app(scope, receive, send)
