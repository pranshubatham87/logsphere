#!/usr/bin/env python3
"""Ingestion load test: throughput and latency percentiles against a running LogSphere stack.

    python deploy/loadtest/loadtest.py --url http://127.0.0.1:8001 --key "$INGEST_KEY" \
        --duration 30 --concurrency 16 --batch-size 100

Modes
  closed loop (default): --concurrency workers each send the next request as soon as the last
      one finishes. Throughput is what the system sustained; latencies are of requests
      actually sent. A stalled server makes the generator slow down too (coordinated omission),
      so tail latencies in this mode UNDERSTATE what an independent client would see.
  open loop (--rate R): requests are scheduled R per second whatever the server does, and each
      latency is measured from its SCHEDULED start. Queueing behind a slow server shows up in
      the percentiles. Use this to find the rate at which latency or errors blow up.

What it measures: HTTP 202 responses to POST /v1/ingest/logs, which the API sends only after a
durable broker publish. It does NOT measure how long events take to become searchable (watch
logsphere_processing_freshness_seconds / lag in Prometheus for that), and it runs on one
machine, so a saturated load generator is possible: watch the generator's own CPU and run it
from a separate host for real capacity numbers.

Only the standard library and httpx (already a LogSphere dependency) are used. The key comes
from --key or the LOGSPHERE_LOADTEST_KEY environment variable and is never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import sys
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field

import httpx

LEVELS = ("debug", "info", "info", "info", "warning", "error")


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile of an already sorted list (q in 0..100)."""
    if not sorted_values:
        return math.nan
    rank = max(1, math.ceil(q / 100 * len(sorted_values)))
    return sorted_values[rank - 1]


@dataclass
class Result:
    latencies: list[float] = field(default_factory=list)  # seconds, successful requests only
    failed_latencies: list[float] = field(default_factory=list)
    statuses: Counter = field(default_factory=Counter)  # "202", "429", "error:ConnectError"...
    events_accepted: int = 0
    events_sent: int = 0
    requests: int = 0
    bytes_sent: int = 0
    started: float = 0.0
    finished: float = 0.0

    def summary(self) -> dict:
        wall = max(1e-9, self.finished - self.started)
        ok = sorted(self.latencies)
        good = self.statuses.get("202", 0)
        return {
            "duration_seconds": round(wall, 3),
            "requests": self.requests,
            "requests_accepted_202": good,
            "success_ratio": round(good / self.requests, 6) if self.requests else 0.0,
            "statuses": dict(sorted(self.statuses.items())),
            "events_sent": self.events_sent,
            "events_accepted": self.events_accepted,
            "accepted_events_per_second": round(self.events_accepted / wall, 1),
            "accepted_requests_per_second": round(good / wall, 1),
            "accepted_megabytes_per_second": round(self.bytes_sent * (good / max(1, self.requests)) / wall / 1e6, 3),
            "latency_ms_of_accepted_requests": {
                "count": len(ok),
                "min": _ms(ok[0]) if ok else None,
                "p50": _ms(percentile(ok, 50)),
                "p90": _ms(percentile(ok, 90)),
                "p95": _ms(percentile(ok, 95)),
                "p99": _ms(percentile(ok, 99)),
                "p99.9": _ms(percentile(ok, 99.9)),
                "max": _ms(ok[-1]) if ok else None,
                "mean": _ms(sum(ok) / len(ok)) if ok else None,
            },
        }


def _ms(seconds: float) -> float | None:
    return None if seconds != seconds else round(seconds * 1000, 2)


def make_batch(batch_size: int, message_bytes: int, run_id: str, counter: int) -> dict:
    padding = "x" * max(0, message_bytes - 40)
    events = [
        {
            "level": LEVELS[(counter + i) % len(LEVELS)],
            "service": f"loadtest-{(counter + i) % 5}",
            "message": f"loadtest {run_id} {counter}-{i} {padding}",
            "request_id": f"{run_id}-{counter}-{i}",
            "duration_ms": (counter + i) % 997,
        }
        for i in range(batch_size)
    ]
    return {"environment": "loadtest", "events": events}


async def send_one(client: httpx.AsyncClient, url: str, body: bytes, headers: dict, result: Result,
                   scheduled: float, batch_size: int) -> None:
    result.requests += 1
    result.events_sent += batch_size
    result.bytes_sent += len(body)
    try:
        response = await client.post(url, content=body, headers=headers)
    except httpx.HTTPError as exc:
        result.statuses[f"error:{type(exc).__name__}"] += 1
        result.failed_latencies.append(time.perf_counter() - scheduled)
        return
    elapsed = time.perf_counter() - scheduled
    result.statuses[str(response.status_code)] += 1
    if response.status_code == 202:
        result.latencies.append(elapsed)
        try:
            result.events_accepted += int(response.json().get("accepted_count", 0))
        except (ValueError, AttributeError):
            result.statuses["bad_202_body"] += 1
    else:
        result.failed_latencies.append(elapsed)


async def run(args: argparse.Namespace) -> Result:
    url = args.url.rstrip("/") + "/v1/ingest/logs"
    key = args.key or os.environ.get("LOGSPHERE_LOADTEST_KEY", "")
    if not key:
        raise SystemExit("give --key or set LOGSPHERE_LOADTEST_KEY")
    run_id = uuid.uuid4().hex[:8]
    limits = httpx.Limits(max_connections=args.concurrency + 4, max_keepalive_connections=args.concurrency + 4)
    result = Result()
    async with httpx.AsyncClient(
        limits=limits, timeout=httpx.Timeout(args.timeout), verify=not args.insecure
    ) as client:
        headers = {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
        counter = 0

        def next_body() -> bytes:
            nonlocal counter
            counter += 1
            return json.dumps(make_batch(args.batch_size, args.message_bytes, run_id, counter)).encode()

        # Warm up connections and server caches; not counted.
        for _ in range(args.warmup):
            await client.post(url, content=next_body(), headers=headers)

        result.started = time.perf_counter()
        deadline = result.started + args.duration
        if args.rate:
            interval = 1.0 / args.rate
            inflight: set[asyncio.Task] = set()
            gate = asyncio.Semaphore(args.max_inflight)
            n = 0
            while True:
                scheduled = result.started + n * interval
                if scheduled >= deadline:
                    break
                delay = scheduled - time.perf_counter()
                if delay > 0:
                    await asyncio.sleep(delay)
                n += 1
                if gate.locked():
                    # The generator itself cannot keep up: count it rather than hide it.
                    result.statuses["generator_skipped"] += 1
                    continue
                await gate.acquire()

                async def one(sched: float = scheduled, body: bytes = next_body()) -> None:
                    try:
                        await send_one(client, url, body, headers, result, sched, args.batch_size)
                    finally:
                        gate.release()

                task = asyncio.create_task(one())
                inflight.add(task)
                task.add_done_callback(inflight.discard)
            if inflight:
                await asyncio.wait(inflight)
        else:
            async def worker() -> None:
                while time.perf_counter() < deadline:
                    body = next_body()
                    await send_one(client, url, body, headers, result, time.perf_counter(), args.batch_size)

            await asyncio.gather(*(worker() for _ in range(args.concurrency)))
        result.finished = time.perf_counter()
    return result


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="http://127.0.0.1:8001", help="ingestion base URL")
    p.add_argument("--key", default="", help="ingestion key (or LOGSPHERE_LOADTEST_KEY)")
    p.add_argument("--duration", type=float, default=30.0, help="seconds of measured load")
    p.add_argument("--concurrency", type=int, default=16, help="closed loop: parallel senders")
    p.add_argument("--rate", type=float, default=0.0, help="open loop: requests per second (0 = closed loop)")
    p.add_argument("--max-inflight", type=int, default=512, help="open loop: cap on concurrent requests")
    p.add_argument("--batch-size", type=int, default=100, help="events per request (server limit applies)")
    p.add_argument("--message-bytes", type=int, default=200, help="approximate message size")
    p.add_argument("--warmup", type=int, default=3, help="uncounted requests before measuring")
    p.add_argument("--timeout", type=float, default=15.0, help="per request timeout, seconds")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p.add_argument("--json", action="store_true", help="print only the JSON summary")
    args = p.parse_args(argv)
    if args.duration <= 0 or args.concurrency < 1 or args.batch_size < 1 or args.rate < 0:
        p.error("duration, concurrency and batch-size must be positive")
    return args


def render(args: argparse.Namespace, summary: dict) -> str:
    lat = summary["latency_ms_of_accepted_requests"]
    mode = f"open loop at {args.rate:g} req/s" if args.rate else f"closed loop, {args.concurrency} senders"
    lines = [
        f"target      {args.url}  ({mode}, {args.batch_size} events/request, ~{args.message_bytes} B messages)",
        f"duration    {summary['duration_seconds']} s, {summary['requests']} requests, statuses {summary['statuses']}",
        f"throughput  {summary['accepted_events_per_second']} accepted events/s, "
        f"{summary['accepted_requests_per_second']} requests/s, {summary['accepted_megabytes_per_second']} MB/s",
        f"success     {summary['success_ratio'] * 100:.2f}% of requests returned 202",
        f"latency ms  (accepted requests) p50 {lat['p50']}  p90 {lat['p90']}  p95 {lat['p95']}  "
        f"p99 {lat['p99']}  p99.9 {lat['p99.9']}  max {lat['max']}",
        "caveats     202 means durably published, not yet searchable. Single load generator; a saturated",
        "            generator or shared host lowers the numbers. Closed loop hides stalls; use --rate.",
    ]
    if summary["success_ratio"] < 1:
        lines.append("WARNING     not every request succeeded: throughput above counts accepted events only.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = parse(argv)
    result = asyncio.run(run(args))
    summary = result.summary()
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(render(args, summary))
        print(json.dumps(summary))
    return 0 if result.statuses.get("202") else 1


if __name__ == "__main__":
    sys.exit(main())
