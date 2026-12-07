#!/usr/bin/env python3
"""Measure local HTTP throughput and the container process's idle resource usage."""
import concurrent.futures
import http.client
import os
import statistics
import subprocess
import time


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def process_usage(pid):
    with open(f"/proc/{pid}/stat", encoding="ascii") as stream:
        # The command name can contain spaces and parentheses.
        fields = stream.read().rsplit(")", 1)[1].split()
    with open(f"/proc/{pid}/status", encoding="ascii") as stream:
        status = dict(line.split(":", 1) for line in stream if ":" in line)
    return int(fields[11]) + int(fields[12]), int(status["VmRSS"].split()[0]), int(status["Threads"].strip())


def load(port, requests):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    samples = []
    try:
        for _ in range(requests):
            started = time.perf_counter_ns()
            conn.request("GET", "/health")
            response = conn.getresponse()
            response.read()
            if response.status != 200:
                raise RuntimeError(f"Unexpected HTTP status: {response.status}")
            samples.append((time.perf_counter_ns() - started) / 1_000_000)
    finally:
        conn.close()
    return samples


def main():
    port = int(os.environ.get("CAS_BRIDGE_HOST_PORT", "18084"))
    container = command("docker", "compose", "ps", "-q", "cas-bridge")
    pid = int(command("docker", "inspect", "--format", "{{.State.Pid}}", container))
    image = command("docker", "inspect", "--format", "{{.Image}}", container)
    size = int(command("docker", "image", "inspect", "--format", "{{.Size}}", image))

    load(port, 10)
    start = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        samples = [value for group in pool.map(lambda _: load(port, 500), range(8)) for value in group]
    elapsed = time.perf_counter() - start
    samples.sort()
    print(f"Image size: {size / 1048576:.2f} MiB (uncompressed)")
    print(f"HTTP /health: {len(samples) / elapsed:.0f} requests/s, median {statistics.median(samples):.3f} ms, P99 {samples[int((len(samples)-1)*0.99)]:.3f} ms")

    # Close benchmark connections and measure the idle main process.
    time.sleep(2)
    before, rss_before, _ = process_usage(pid)
    start = time.monotonic()
    time.sleep(5)
    after, rss_after, threads = process_usage(pid)
    cpu = (after - before) / os.sysconf("SC_CLK_TCK") / (time.monotonic() - start) * 100
    print(f"Idle CPU: {cpu:.3f}% of one core (5-second sample)")
    print(f"Idle RSS: {rss_after / 1024:.2f} MiB (before sample: {rss_before / 1024:.2f} MiB)")
    print(f"Idle process threads: {threads}")


if __name__ == "__main__":
    main()
