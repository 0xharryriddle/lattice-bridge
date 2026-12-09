#!/usr/bin/env python3
"""Concurrent HTTP load probe for service admission behavior."""

from __future__ import annotations

import argparse
import json
import time
import urllib.error
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run concurrent HTTP load probe")
    parser.add_argument("--url", required=True, help="Target URL")
    parser.add_argument("--method", default="GET", help="HTTP method")
    parser.add_argument("--requests", type=int, default=200, help="Total requests")
    parser.add_argument("--concurrency", type=int, default=32, help="Concurrent workers")
    parser.add_argument(
        "--json-file",
        type=Path,
        help="Optional JSON payload file for request body",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=5.0,
        help="Per-request timeout seconds",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optional output file for summary JSON",
    )
    return parser.parse_args()


def make_request(
    url: str,
    method: str,
    timeout_seconds: float,
    body: bytes | None,
) -> tuple[str, float]:
    req = urllib.request.Request(url, method=method, data=body)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            duration = time.perf_counter() - start
            return str(resp.status), duration
    except urllib.error.HTTPError as err:
        duration = time.perf_counter() - start
        return str(err.code), duration
    except Exception as err:  # pylint: disable=broad-except
        duration = time.perf_counter() - start
        return f"ERR:{type(err).__name__}", duration


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int((len(ordered) - 1) * pct)
    return ordered[idx]


def main() -> int:
    args = parse_args()
    body = None
    if args.json_file:
        body = args.json_file.read_bytes()

    started = time.perf_counter()
    statuses = Counter()
    latencies = []

    with ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as pool:
        futures = [
            pool.submit(
                make_request,
                args.url,
                args.method.upper(),
                args.timeout_seconds,
                body,
            )
            for _ in range(max(1, args.requests))
        ]
        for fut in as_completed(futures):
            status, duration = fut.result()
            statuses[status] += 1
            latencies.append(duration)

    elapsed = time.perf_counter() - started
    summary = {
        "url": args.url,
        "method": args.method.upper(),
        "requests": max(1, args.requests),
        "concurrency": max(1, args.concurrency),
        "elapsed_seconds": elapsed,
        "throughput_rps": (max(1, args.requests) / elapsed) if elapsed > 0 else 0.0,
        "status_counts": dict(statuses),
        "latency_seconds": {
            "p50": percentile(latencies, 0.50),
            "p95": percentile(latencies, 0.95),
            "p99": percentile(latencies, 0.99),
            "max": max(latencies) if latencies else 0.0,
        },
    }

    encoded = json.dumps(summary, indent=2)
    print(encoded)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
