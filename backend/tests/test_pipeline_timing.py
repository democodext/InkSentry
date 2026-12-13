import asyncio
import json

from app.core.logging import PrivacyJsonFormatter
from app.core.pipeline_timing import timed_await, timed_pipeline, timed_stage, url_scan_timing


def test_pipeline_timing_logs_one_safe_summary_with_concurrent_url_stages(caplog) -> None:
    @timed_pipeline("email")
    async def analyze() -> None:
        with timed_stage("context_classification"):
            await asyncio.sleep(0)

        async def scan_one_url() -> None:
            with url_scan_timing():
                await timed_await("dns", asyncio.sleep(0))

        await asyncio.gather(scan_one_url(), scan_one_url())

    caplog.set_level("INFO", logger="inksentry.pipeline_timing")
    asyncio.run(analyze())

    records = [
        record
        for record in caplog.records
        if record.name == "inksentry.pipeline_timing"
    ]
    assert len(records) == 1
    payload = json.loads(PrivacyJsonFormatter().format(records[0]))
    assert payload["pipeline_type"] == "email"
    assert payload["duration_ms"] >= 0
    assert {"context_classification", "email.total", "url1.dns", "url2.dns"} <= set(
        payload["stage_durations_ms"]
    )
    assert all(
        isinstance(duration_ms, (int, float))
        for duration_ms in payload["stage_durations_ms"].values()
    )
