"""Privacy-safe stage timing for analysis pipelines."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from functools import wraps
from time import perf_counter
from typing import ParamSpec, TypeVar

from app.core.logging import get_logger

_P = ParamSpec("_P")
_R = TypeVar("_R")
_active_timing: ContextVar["_RequestTiming | None"] = ContextVar(
    "pipeline_timing", default=None
)
_url_stage_prefix: ContextVar[str | None] = ContextVar(
    "pipeline_url_stage_prefix", default=None
)
_logger = get_logger("inksentry.pipeline_timing")


@dataclass
class _RequestTiming:
    pipeline_type: str
    stage_durations_ms: dict[str, float] = field(default_factory=dict)
    url_index: int = 0

    def record(self, stage_name: str, duration_ms: float) -> None:
        prefix = _url_stage_prefix.get()
        name = f"{prefix}.{stage_name}" if prefix else stage_name
        self.stage_durations_ms[name] = (
            self.stage_durations_ms.get(name, 0.0) + duration_ms
        )


@contextmanager
def timed_stage(stage_name: str):
    """Record elapsed time for a fixed, non-user-controlled stage name."""
    started_at = perf_counter()
    try:
        yield
    finally:
        timing = _active_timing.get()
        if timing is not None:
            timing.record(stage_name, (perf_counter() - started_at) * 1000)


async def timed_await(stage_name: str, awaitable: Awaitable[_R]) -> _R:
    with timed_stage(stage_name):
        return await awaitable


@contextmanager
def url_scan_timing():
    """Give each concurrent URL scan a numeric-only timing prefix."""
    timing = _active_timing.get()
    if timing is None:
        yield
        return

    timing.url_index += 1
    token: Token[str | None] = _url_stage_prefix.set(f"url{timing.url_index}")
    try:
        with timed_stage("total"):
            yield
    finally:
        _url_stage_prefix.reset(token)


def timed_url_scan(
    function: Callable[_P, Awaitable[_R]],
) -> Callable[_P, Awaitable[_R]]:
    @wraps(function)
    async def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        with url_scan_timing():
            return await function(*args, **kwargs)

    return wrapped


def timed_pipeline(
    pipeline_type: str,
) -> Callable[[Callable[_P, Awaitable[_R]]], Callable[_P, Awaitable[_R]]]:
    def decorate(
        function: Callable[_P, Awaitable[_R]],
    ) -> Callable[_P, Awaitable[_R]]:
        @wraps(function)
        async def wrapped(*args: _P.args, **kwargs: _P.kwargs) -> _R:
            timing = _active_timing.get()
            owns_timing = timing is None
            token: Token[_RequestTiming | None] | None = None
            if owns_timing:
                timing = _RequestTiming(pipeline_type=pipeline_type)
                token = _active_timing.set(timing)

            started_at = perf_counter()
            try:
                with timed_stage(f"{pipeline_type}.total"):
                    return await function(*args, **kwargs)
            finally:
                if owns_timing and timing is not None and token is not None:
                    _logger.info(
                        "pipeline_timing",
                        extra={
                            "event": "pipeline_timing",
                            "pipeline_type": pipeline_type,
                            "duration_ms": round((perf_counter() - started_at) * 1000, 1),
                            "stage_durations_ms": timing.stage_durations_ms,
                        },
                    )
                    _active_timing.reset(token)

        return wrapped

    return decorate
