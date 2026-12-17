#!/usr/bin/env python3
"""Exercise process-group lifecycle observations on the current Linux lab boot."""

import argparse
import json
import os
import signal
import subprocess
import time
import uuid

from linux_exec import FALSE, TRUE, Session, check, launch, phase, resource_sample


def expect(session, sample, expected):
    pid, returncode, _, before, after = sample
    select = lambda: [e for e in session.events if e["process"]["pid"] == pid]
    check(session.until(lambda: len(select()) >= len(expected), 2), "required lifecycle events are missing")
    records = select()
    kinds = [e["type"] for e in records]
    check(kinds == expected, f"lifecycle order or multiplicity mismatch: {kinds}")
    keys = {e["process"].get("entity_id") for e in records}
    check(len(keys) == 1 and None not in keys, "process key changed during lifecycle")
    check(all(before <= int(e["time"]["monotonic_ns"]) <= after for e in records), "capture outside child lifecycle")
    check(records[0]["process"]["ppid"] == os.getpid(), "incorrect creation parent")
    check(records[0]["source"] == "linux.sched.sched_process_fork", "incorrect creation source")
    check(records[-1]["source"] == "linux.taskstats_exit" and records[-1]["outcome"] == "observed",
          "incorrect termination meaning")
    check(all(uuid.UUID(e["event_id"]).version == 4 for e in records), "invalid event identity")
    check(records[0]["schema_version"] == "0.4" and records[-1]["schema_version"] == "0.10",
          "incorrect lifecycle schema version")
    result = {"signal": -returncode} if returncode < 0 else {"code": returncode}
    check(records[-1]["process"].get("termination") == result, "termination disagrees with wait status")
    return {e["event_id"] for e in records}


def saturation(binary):
    with Session(binary, lifecycle=True, ring=4096) as session:
        session.ready()
        session.proc.send_signal(signal.SIGSTOP)
        try:
            for _ in range(16):
                time.sleep(0.101)
                _, code, reply, _, _ = launch()
                check(code == 0 and reply == b"fork", "saturation launch failed")
        finally:
            session.proc.send_signal(signal.SIGCONT)
        check(session.until(lambda: len(session.events) >= 15, 2), "shared ring did not drain")
        expect(session, launch(), ["process.create", "process.exit"])
        final, elapsed = session.finish()
        check(final["state"] == "degraded" and final["kernel"]["reservation_failures"] > 0,
              "shared ring failed to report counted loss")
        check(all("user" not in e and "name" not in e["process"] for e in session.events),
              "lifecycle profile disclosed unrelated fields")
        print(json.dumps({"shared_ring": final["kernel"], "counts": final["counts"],
                          "shutdown_s": round(elapsed, 3)}), flush=True)


def measure(binary, seconds):
    baseline = phase(None, seconds, True)
    with Session(binary, details=True, lifecycle=True, duration=seconds + 10, measure=True, delivery=True) as session:
        session.ready()
        begin = time.monotonic()
        samples = [resource_sample(session.proc.pid)]
        for index in range(seconds):
            sample = launch(TRUE)
            check(sample[1] == 0 and not sample[2], "lifecycle measurement launch failed")
            expect(session, sample, ["process.create", "process.exec", "process.exit"])
            target = begin + index + 1
            while time.monotonic() < target:
                session.pump(min(0.1, max(0, target - time.monotonic())))
            samples.append(resource_sample(session.proc.pid))
        last, first = samples[-1], samples[0]
        ticks, idle = last[0] - first[0], last[1] - first[1]
        check(0 <= idle <= ticks and ticks > 0, "invalid CPU measurements")
        active = 100 * (ticks - idle) / ticks
        cpu = 100 * (last[2] - first[2]) / (time.monotonic() - begin)
        final, elapsed = session.finish()
        check(final["state"] == "stopped" and final["latency"]["clock_errors"] == 0 and
              final["kernel"]["reservation_failures"] == 0 and final["kernel"]["discarded"] == 0 and
              final["counts"]["written"] == final["kernel"]["submitted"], "lifecycle measurement loss")
        print(json.dumps({"sample_workload_processes": seconds, "workload_seconds_per_arm": seconds,
                          "thermal_max_mc": max((s[6] for s in samples if s[6] is not None), default=None),
                          "memory_available_min_kib": min(s[5] for s in samples),
                          "host_cpu_off_pct": baseline["busy_pct"],
                          "host_cpu_on_pct": round(active, 3), "collector_pct_one_core": round(cpu, 3),
                          "peak_rss_bytes": max(s[4] for s in samples), "kernel": final["kernel"],
                          "bytes": session.bytes, "latency": final["latency"], "shutdown_s": round(elapsed, 3)}))



def extended(binary, fixture):
    """Check clone process views and waits without repeating the original matrix."""
    with Session(binary, details=True, lifecycle=True) as session:
        session.ready()
        expected = {}
        modes = ("clone", "clone-pidns", "clone3", "clone-vfork", "clone-files")
        for mode in modes:
            before = time.monotonic_ns()
            proc = subprocess.Popen([fixture, mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = proc.communicate(timeout=5)
            after = time.monotonic_ns()
            check(proc.returncode == 0 and not stderr, f"{mode} fixture did not run")
            (local_pid, local_parent), (pid, code) = [tuple(map(int, line.split())) for line in stdout.splitlines()]
            view = (1, 0) if mode == "clone-pidns" else (pid, proc.pid)
            check(code == 19 and (local_pid, local_parent) == view, f"{mode} wait or namespace view disagreed")
            select = lambda: [event for event in session.events if event["process"]["pid"] == pid]
            check(session.until(lambda: len(select()) >= 2, 2), f"{mode} observations missing")
            created, exited = select()
            check((created["type"], exited["type"]) == ("process.create", "process.exit"), f"{mode} ordering")
            check(created["process"]["ppid"] == proc.pid and exited["process"]["termination"] == {"code": code},
                  f"{mode} parent or termination mismatch")
            check(all(e["extensions"]["linux"]["pid_scope"] == "initial_pid_namespace" for e in (created, exited)),
                  f"{mode} process scope mismatch")
            check(created["process"]["entity_id"] == exited["process"]["entity_id"], f"{mode} entity changed")
            check(all(before <= int(e["time"]["monotonic_ns"]) <= after for e in (created, exited)),
                  f"{mode} capture outside child lifetime")
            expected[pid] = {created["event_id"], exited["event_id"]}
        for code in (127, 255):
            victim = launch("/usr/bin/python3", args=["python3", "-c", f"import os; os._exit({code})"])
            check(victim[1] == code and not victim[2], "high exit code did not reach wait")
            expected[victim[0]] = expect(session, victim, ["process.create", "process.exec", "process.exit"])
        signals = ("SIGTERM", "SIGUSR1", "SIGUSR2", "SIGALRM")
        for name in signals:
            victim = launch("/usr/bin/python3", args=["python3", "-c",
                                                       f"import os, signal; os.kill(os.getpid(), signal.{name})"])
            check(victim[1] == -getattr(signal, name), f"{name} wait result disagreed")
            expected[victim[0]] = expect(session, victim, ["process.create", "process.exec", "process.exit"])
        final, _ = session.finish()
        for pid, ids in expected.items():
            seen = [e["event_id"] for e in session.events if e["process"]["pid"] == pid]
            check(len(seen) == len(ids) and set(seen) == ids, "unexpected duplicate or late process observation")
        check(final["state"] == "stopped" and final["reconciled"] and
              final["kernel"]["reservation_failures"] == final["kernel"]["discarded"] == 0,
              "extended lifecycle session lost events")
        print(json.dumps({"clone_cases": len(modes), "restricted_pid_namespace": True, "verified_signals": signals, "high_exit_codes": [127, 255],
                          "controlled_events": sum(map(len, expected.values())), "terminal_counts": final["counts"]}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("fixture")
    parser.add_argument("--measure", action="store_true")
    parser.add_argument("--measure-seconds", type=int, choices=(15, 90), default=15)
    parser.add_argument("--extended-only", action="store_true")
    args = parser.parse_args()
    if args.extended_only:
        extended(args.binary, args.fixture)
        return
    create_exit = ["process.create", "process.exit"]
    image_lifecycle = ["process.create", "process.exec", "process.exit"]
    with Session(args.binary, details=True, lifecycle=True) as session:
        session.ready()
        expected = {}
        for path, witness, outcome in [(None, b"fork", 0), ("/does-not-exist-helios", b"error", 127), (FALSE, b"", 1)]:
            sample = launch(path)
            check(sample[1] == outcome and sample[2] == witness, "unexpected independent process result")
            expected[sample[0]] = expect(session, sample, image_lifecycle if path == FALSE else create_exit)
        victim = launch("/usr/bin/python3", args=["python3", "-c",
                                                   "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"])
        check(victim[1] == -signal.SIGKILL, "signal witness failed")
        expected[victim[0]] = expect(session, victim, image_lifecycle)
        threads = set()
        for mode in ("leader-first", "join"):
            before = time.monotonic_ns()
            proc = subprocess.Popen([args.fixture, mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = proc.communicate(timeout=2)
            after = time.monotonic_ns()
            check(proc.returncode == 0 and not stderr, "thread fixture failed")
            thread = int(stdout.strip())
            check(thread != proc.pid, "thread witness did not produce an independent TID")
            threads.add(thread)
            sample = (proc.pid, proc.returncode, b"", before, after)
            expected[proc.pid] = expect(session, sample, image_lifecycle)
        final, elapsed = session.finish()
        for pid, ids in expected.items():
            records = [e["event_id"] for e in session.events if e["process"]["pid"] == pid]
            check(len(records) == len(ids) and set(records) == ids, "duplicate or late lifecycle event")
        check(not threads.intersection(e["process"]["pid"] for e in session.events), "thread was reported as a process")
        check(final["state"] == "stopped" and final["kernel"]["discarded"] == 0, "lifecycle loss or unresolved totals")
        print(json.dumps({"controlled_processes": len(expected), "controlled_events": sum(map(len, expected.values())),
                          "thread_controls": len(threads), "shutdown_s": round(elapsed, 3), "kernel": final["kernel"],
                          "counts": final["counts"]}), flush=True)

    saturation(args.binary)
    if args.measure:
        measure(args.binary, args.measure_seconds)


if __name__ == "__main__":
    main()
