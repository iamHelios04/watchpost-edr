"""Bounded two-tenant contention, receipt and concurrent dashboard exercise."""

import argparse
import http.client
import json
import math
import os
import resource
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from pathlib import Path

from layer8_fleet import ROOT, heartbeat, lab, uid

from console.store import connect, digest, wire


def saturated(clients, api, server):
    first = clients["first"]
    with ExitStack() as stack:
        for _ in range(4):
            conn = stack.enter_context(
                closing(
                    http.client.HTTPSConnection(first.host, first.port, context=first.ctx, timeout=4)
                )
            )
            conn.request(
                "POST",
                "/v1/health",
                headers={"Content-Length": "2", "Content-Type": "application/json"},
            )
            stack.callback(conn.send, b"{}")
        until = time.monotonic() + 3
        while server.inflight.get(first.tenant) != 4:
            if time.monotonic() > until:
                raise TimeoutError("admission probe")
            time.sleep(0.01)
        api("first", "/v1/rollout", status=429)
        assert api("foreign", "/v1/rollout") == {}
        assert api("other", "/api/dashboard")["total"] == 0
    until = time.monotonic() + 3
    while server.inflight:
        if time.monotonic() > until:
            raise TimeoutError("admission counter leaked")
        time.sleep(0.01)


def run(d, seconds):
    with lab(d) as (clients, api, server):
        saturated(clients, api, server)
        start = time.monotonic()
        cpu = time.process_time()

        def send(name, rate):
            c = clients[name]
            session, task = uid(), uid()
            count = 0
            times = []
            while time.monotonic() - start < seconds:
                event = uid()
                body = wire(
                    {
                        "version": "WP-LIVE-1",
                        "tenant_id": c.tenant,
                        "endpoint_id": c.endpoint,
                        "session_id": session,
                        "root_task_id": task,
                        "event_id": event,
                        "event_type": "file.open",
                        "scope_verdict": "outside_declared_scope"
                        if count % 5 == 0
                        else "within_declared_scope",
                    }
                )
                key = digest(wire(["WP-LIVE-1", c.tenant, c.endpoint, task, event]))
                before = time.monotonic()
                assert c.relay(key, body) == (key, digest(body))
                times.append((time.monotonic() - before) * 1000)
                if count % 10 == 0:
                    assert c.relay(key, body) == (key, digest(body))
                    heartbeat(c, session)
                count += 1
                time.sleep(max(0, 1 / rate - (time.monotonic() - before)))
            times.sort()
            return {
                "unique": count,
                "retries": math.ceil(count / 10),
                "heartbeats": math.ceil(count / 10),
                "p50_ms": round(times[len(times) // 2], 2),
                "p99_ms": round(times[math.ceil(0.99 * len(times)) - 1], 2),
            }

        def monitor():
            reads = 0
            while time.monotonic() - start < seconds:
                for user, relay in (("admin", "first"), ("other", "foreign")):
                    dashboard = api(user, "/api/dashboard")
                    assert dashboard["tenant"] == clients[relay].tenant
                    assert all(
                        item["endpoint"] == clients[relay].endpoint for item in dashboard["items"]
                    )
                    reads += 1
                time.sleep(0.5)
            return reads

        with ThreadPoolExecutor(max_workers=3) as pool:
            workers = [pool.submit(send, "first", 10), pool.submit(send, "foreign", 2)]
            reads = pool.submit(monitor)
            outcomes = [worker.result() for worker in workers]
        elapsed = time.monotonic() - start
        usage = time.process_time() - cpu
        with closing(connect(d)) as db:
            for name, role, result in zip(
                ("first", "foreign"), ("admin", "other"), outcomes, strict=True
            ):
                c = clients[name]
                assert result["unique"] > 0
                assert api(role, "/api/dashboard")["total"] == result["unique"]
                assert (
                    db.execute("SELECT total FROM usage WHERE tenant=?", (c.tenant,)).fetchone()[0]
                    == result["unique"]
                )
                assert (
                    db.execute(
                        "SELECT count(*) FROM records WHERE tenant=? AND endpoint=?",
                        (c.tenant, c.endpoint),
                    ).fetchone()[0]
                    == result["unique"]
                )
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        print(
            json.dumps(
                {
                    "seconds": round(elapsed, 2),
                    "cpu_seconds": round(usage, 2),
                    "peak_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    "bytes": (d / "console.db").stat().st_size,
                    "reads": reads.result(),
                    "workloads": outcomes,
                    "admission_isolation": True,
                }
            )
        )


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser()
    cli.add_argument("--seconds", type=int, default=4)
    args = cli.parse_args()
    if not 2 <= args.seconds <= 600:
        cli.error("duration must be 2 to 600 seconds")
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        run(Path(tmp), args.seconds)
