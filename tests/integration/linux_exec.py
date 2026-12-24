#!/usr/bin/env python3
"""Bounded native checks. Emits summaries and never prints observed records."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import uuid

TRUE = "/usr/bin/true"
FALSE = "/usr/bin/false"
ENDPOINT = str(uuid.uuid4())
CAPS = "-all,+bpf,+perfmon,+sys_ptrace"
BYTE_LIMIT = 1024 * 1024
MARKER = "helios-private-marker-4c2aa5"


def check(condition, reason):
    if not condition:
        raise RuntimeError(reason)


class Session:
    def __init__(self, binary, *, details=False, ring=262144, duration=30, small_pipe=False, measure=False, lifecycle=False, file_cgroup="", network_cgroup="", network_results=False, credential_cgroup="", memory_cgroup="", syscall_cgroup="", activity_group="", delivery=False, drop_capabilities=False, file_io=False, netns_cgroup="", pipe_cgroup="", ipc_cgroup="", byte_limit=BYTE_LIMIT, object_scope="", object_profiles=()):
        args = ["/usr/bin/setpriv", "--no-new-privs", "--bounding-set=" + CAPS, binary,
                "-endpoint-id", ENDPOINT, "-duration", f"{duration}s", "-ring-bytes", str(ring)]
        if drop_capabilities:
            args.append("-drop-capabilities")
        if details:
            args.append("-process-details")
        if measure:
            args.append("-measure-latency")
        if lifecycle:
            args.append("-process-lifecycle")
        if file_cgroup:
            args.extend(["-file-cgroup", file_cgroup])
        if file_io:
            args.append("-file-io")
        if network_cgroup:
            args.extend(["-network-cgroup", network_cgroup])
        if network_results:
            args.append("-network-results")
        if credential_cgroup:
            args.extend(["-credential-cgroup", credential_cgroup])
        if syscall_cgroup:
            args.extend(["-syscall-cgroup", syscall_cgroup])
        if memory_cgroup:
            args.extend(["-memory-cgroup", memory_cgroup])
        for profile in object_profiles:
            if profile not in ("mutation", "socket", "context", "evidence", "tcp-flow") or not object_scope:
                raise ValueError("invalid scoped object profile")
            args.extend([f"-{profile}-cgroup", object_scope])
        if delivery:
            args.extend(["-queue-depth", "8", "-health-interval", "1s"])
        if activity_group:
            for source in ("ipc", "namespace", "module"):
                args.extend(["-" + source + "-cgroup", activity_group])
        if pipe_cgroup:
            args.extend(["-pipe-cgroup", pipe_cgroup])
        if ipc_cgroup:
            args.extend(["-ipc-cgroup", ipc_cgroup])
        if netns_cgroup:
            args.extend(["-netns-cgroup", netns_cgroup])
        self.proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.selector = selectors.DefaultSelector()
        self.buffers = {"out": b"", "err": b""}
        self.bytes = {"out": 0, "err": 0}
        self.byte_limit = byte_limit
        self.events, self.health = [], []
        for pipe, label in [(self.proc.stdout, "out"), (self.proc.stderr, "err")]:
            os.set_blocking(pipe.fileno(), False)
            self.selector.register(pipe, selectors.EVENT_READ, label)
        if small_pipe:
            fcntl.fcntl(self.proc.stdout.fileno(), fcntl.F_SETPIPE_SZ, 4096)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        try:
            if self.proc.poll() is None:
                # A saturation test may have stopped the process.
                self.proc.send_signal(signal.SIGCONT)
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.communicate(timeout=4)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.communicate(timeout=2)
        finally:
            self.selector.close()

    def pump(self, wait=0):
        for key, _ in self.selector.select(wait):
            data = os.read(key.fd, 8192)
            label = key.data
            if not data:
                self.selector.unregister(key.fileobj)
                check(not self.buffers[label], f"incomplete line on {label}")
                continue
            self.bytes[label] += len(data)
            check(self.bytes[label] <= self.byte_limit, f"{label} byte budget exceeded")
            check(MARKER.encode() not in self.buffers[label] + data, f"marker found on {label}")
            lines = (self.buffers[label] + data).split(b"\n")
            self.buffers[label] = lines.pop()
            for line in lines:
                check(len(line) < 4096, "oversized output line")
                (self.events if label == "out" else self.health).append(json.loads(line))

    def until(self, condition, timeout):
        end = time.monotonic() + timeout
        while not condition() and time.monotonic() < end:
            self.pump(0.05)
            if self.proc.poll() is not None and not self.selector.get_map():
                break
        return condition()

    def ready(self):
        check(self.until(lambda: bool(self.health), 8), "no startup status")
        # Startup failures only contain stage and class.
        check(self.health[0]["state"] == "running", "startup " + str(self.health[0]))
        self.handles = {}
        for fd in Path(f"/proc/{self.proc.pid}/fdinfo").iterdir():
            try:
                lines = fd.read_text().splitlines()
            except FileNotFoundError:
                continue
            for line in lines:
                key, sep, value = line.partition(":")
                if sep and key in {"prog_id", "map_id", "link_id"}:
                    self.handles.setdefault(key.split("_")[0], set()).add(int(value))
        check("prog" in self.handles and "map" in self.handles, "expected live BPF handles")

    def finish(self, sig=signal.SIGTERM, *, clean=True, diagnostics=True):
        start = time.monotonic()
        if self.proc.poll() is None and sig is not None:
            self.proc.send_signal(sig)
        check(self.until(lambda: not self.selector.get_map() and self.proc.poll() is not None, 5),
              "shutdown exceeded five seconds")
        elapsed = time.monotonic() - start
        check(elapsed <= 5, "shutdown exceeded five seconds")
        check((self.proc.returncode == 0) == clean, "unexpected agent exit status")
        final = self.health[-1]
        if clean:
            check(final["state"] in {"stopped", "degraded"}, "missing terminal state")
            check(final["reconciled"] and final["counts"]["written"] == len(self.events),
                  "terminal counts do not reconcile with the pipe")
        elif diagnostics:
            check(final["state"] == "failed", "missing failure terminal state")
        self.verify_detached()
        return final, elapsed

    def verify_detached(self):
        end = time.monotonic() + 2
        while True:
            remaining = set()
            for kind, expected in self.handles.items():
                result = subprocess.run(["/usr/sbin/bpftool", "-j", kind, "show"],
                                        check=True, capture_output=True, timeout=3)
                remaining.update(expected & {x["id"] for x in json.loads(result.stdout)})
            if not remaining:
                return
            check(time.monotonic() < end, "kernel retained session BPF objects")
            time.sleep(0.05)

    def wait_pid(self, pid, count=1):
        matched = lambda: [e for e in self.events if e["process"]["pid"] == pid]
        check(self.until(lambda: len(matched()) >= count, 2), "expected exec did not arrive")
        check(len(matched()) == count, "duplicate exec received")
        return matched()


def launch(path=None, *, args=None, cpu=None, cwd=None, unprivileged=False):
    """A CLOEXEC pipe distinguishes image replacement from attempted exec."""
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    before = time.monotonic_ns()
    child = os.fork()
    if not child:
        os.close(read_fd)
        try:
            if cpu is not None:
                os.sched_setaffinity(0, {cpu})
            if cwd is not None:
                os.chdir(cwd)
            if unprivileged:
                os.setgroups([])
                os.setgid(1000)
                os.setuid(1000)
            if path is not None:
                os.execve(path, args if args is not None else [path, MARKER], {"HELIOS_MARKER": MARKER})
            os.write(write_fd, b"fork")
            os._exit(0)
        except OSError:
            os.write(write_fd, b"error")
            os._exit(127)
    os.close(write_fd)
    result = os.read(read_fd, 5)
    os.close(read_fd)
    _, status = os.waitpid(child, 0)
    return child, os.waitstatus_to_exitcode(status), result, before, time.monotonic_ns()


def verify_event(event, sample, details):
    pid, _, _, before, after = sample
    check(event["host"]["endpoint_id"] == ENDPOINT and event["source"] == "linux.sched.sched_process_exec" and
          event["outcome"] == "success" and event["process"]["pid"] == pid, "incorrect event identity")
    check(before <= int(event["time"]["monotonic_ns"]) <= after, "capture clock outside launch window")
    check(event["observed_at"].endswith("Z"), "invalid UTC receipt time")
    check(uuid.UUID(event["event_id"]).version == 4, "invalid event ID")
    if details:
        check(event["process"]["ppid"] == os.getpid(), "incorrect event-time parent")
    else:
        check(set(event["process"]) == {"pid"} and "user" not in event, "minimal policy disclosed details")


def controlled(binary, details):
    cpus = sorted(os.sched_getaffinity(0))
    with Session(binary, details=details) as session:
        session.ready()
        positives, negatives = {}, set()
        for index in range(20):
            path = TRUE if index % 2 == 0 else FALSE
            test_cpu = cpus[(index // 2) % len(cpus)]
            sample = launch(path, cpu=test_cpu, unprivileged=details)
            pid, result, reply, _, _ = sample
            check(result == index % 2 and not reply and pid not in positives, "launch witness failed")
            positives[pid] = sample
            evt = session.wait_pid(pid)[0]
            verify_event(evt, sample, details)
            if details:
                check(evt["user"] == {"uid": 1000, "gid": 1000}, "credential mismatch")
                check(evt["process"]["exec_filename"] == path, "filename mismatch")
                check(evt["process"]["name"] == Path(path).name, "comm mismatch")
        for _ in range(10):
            pid, _, reply, _, _ = launch("/does-not-exist-helios")
            check(reply == b"error", "missing-path witness failed")
            negatives.add(pid)
            pid, _, reply, _, _ = launch()
            check(reply == b"fork", "fork-only witness failed")
            negatives.add(pid)
        for threaded in (False, True):
            worker = "import os; os.execv('/usr/bin/true',['true'])"
            script = f"import threading; t=threading.Thread(target=lambda: exec({worker!r})); t.start(); t.join()" if threaded else worker
            sample = launch("/usr/bin/python3", args=["python3", "-c", script])
            pid, result, reply, _, _ = sample
            check(not reply and result == 0, "repeated exec witness failed")
            replacements = session.wait_pid(pid, 2)
            for evt in replacements:
                verify_event(evt, sample, details)
            a, b = replacements
            check(a["event_id"] != b["event_id"] and int(a["time"]["monotonic_ns"]) < int(b["time"]["monotonic_ns"]),
                  "repeated-image sequence mismatch")
            if details:
                check(a["process"]["entity_id"] == b["process"]["entity_id"], "lifetime key changed across exec")
        with tempfile.TemporaryDirectory(prefix="helios-exec-") as tmp:
            script = Path(tmp, "sample")
            script.write_text("#!/usr/bin/true\n")
            script.chmod(0o700)
            for path, cwd in [(str(script), None), ("./true", "/usr/bin")]:
                sample = launch(path, cwd=cwd)
                check(sample[1] == 0 and not sample[2], "path case witness failed")
                e = session.wait_pid(sample[0])[0]
                verify_event(e, sample, details)
                if details:
                    check(e["process"]["exec_filename"] == path, "filename was changed or canonicalized")
            longpath = Path(tmp, "x" * 200)
            longpath.symlink_to(TRUE)
            sample = launch(str(longpath))
            check(sample[1] == 0 and not sample[2], "long-name witness failed")
            e = session.wait_pid(sample[0])[0]
            verify_event(e, sample, details)
            if details:
                check("exec_filename" not in e["process"] and e["field_status"]["process.exec_filename"] == "unavailable",
                      "long filename lost its availability status")
        final, elapsed = session.finish(signal.SIGINT if details else signal.SIGTERM)
        ids = [e["event_id"] for e in session.events]
        check(len(ids) == len(set(ids)), "duplicate event IDs")
        check(all(e["process"]["pid"] not in negatives for e in session.events), "negative control emitted exec")
        check(all(sum(e["process"]["pid"] == pid for e in session.events) == 1 for pid in positives), "incorrect matching counts")
        check(final["state"] == "stopped" and final["counts"]["invalid"] == 0, "unexpected loss in positive trial")
        if details:
            check(final["counts"]["filename_too_long"] >= 1, "long filename was not counted")
        return {"details": details, "controlled_successes": 27, "negative_controls": len(negatives),
                "cpus": len(cpus), "counts": final["counts"], "kernel": final["kernel"], "shutdown_s": round(elapsed, 3)}


def saturation(binary):
    with Session(binary, ring=4096) as session:
        session.ready()
        session.proc.send_signal(signal.SIGSTOP)
        try:
            for _ in range(45):
                time.sleep(0.101)
                _, code, result, _, _ = launch(TRUE)
                check(code == 0 and not result, "saturation workload failed")
        finally:
            session.proc.send_signal(signal.SIGCONT)
        check(session.until(lambda: len(session.events) >= 15, 2), "did not drain saturated ring")
        sample = launch(TRUE)
        verify_event(session.wait_pid(sample[0])[0], sample, False)
        final, elapsed = session.finish()
        check(final["state"] == "degraded" and final["kernel"]["reservation_failures"] > 0, "loss not reported")
        return {"kernel": final["kernel"], "counts": final["counts"], "shutdown_s": round(elapsed, 3)}


def output_failures(binary):
    results = {}
    for label in ("stdout", "stderr", "full"):
        with Session(binary, small_pipe=label == "full") as session:
            session.ready()
            if label == "full":
                # Fill the stdout pipe while stderr remains independently consumable.
                session.selector.unregister(session.proc.stdout)
                for _ in range(32):
                    launch(TRUE)
                # Wait until the next write is blocked before cancelling.
                time.sleep(0.05)
            else:
                pipe = session.proc.stdout if label == "stdout" else session.proc.stderr
                session.selector.unregister(pipe)
                pipe.close()
                if label == "stdout":
                    launch(TRUE)
            final, elapsed = session.finish(
                sig=None if label == "stdout" else signal.SIGTERM, clean=False, diagnostics=label != "stderr",
            )
            if label != "stderr":
                check(final["stage"] == "output" and not final["reconciled"], "missing output failure accounting")
            results[label] = {"shutdown_s": round(elapsed, 3), "exit": session.proc.returncode}
    return results


def resource_sample(pid=None):
    fields = Path("/proc/stat").read_text().splitlines()[0].split()[1:9]
    ticks = list(map(int, fields))
    mem = Path("/proc/meminfo").read_text().splitlines()
    available = next(int(x.split()[1]) for x in mem if x.startswith("MemAvailable:"))
    check(available >= 256 * 1024, "memory stop threshold reached")
    temperatures = []
    for zone in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            temp = int(zone.read_text())
        except OSError:
            continue
        if 0 < temp < 150000:
            temperatures.append(temp)
    temp = max(temperatures, default=None)
    check(temp is None or temp < 85000, "thermal stop threshold reached")
    cpu = rss = peak = None
    if pid is not None:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        cpu = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
        status = Path(f"/proc/{pid}/status").read_text().splitlines()
        rss = next(int(x.split()[1]) for x in status if x.startswith("VmRSS:")) * 1024
        peak = next(int(x.split()[1]) for x in status if x.startswith("VmHWM:")) * 1024
    return sum(ticks), ticks[3] + ticks[4], cpu, rss, peak, available, temp


def phase(session, seconds, workload):
    begin = time.monotonic()
    pid = session.proc.pid if session else None
    samples = [resource_sample(pid)]
    latencies = []
    launch_elapsed = []
    observed = set()
    for index in range(seconds):
        previous = time.monotonic()
        if workload:
            sample = launch(TRUE)
            check(sample[1] == 0 and not sample[2] and sample[0] not in observed, "benchmark launch witness failed")
            observed.add(sample[0])
            launch_elapsed.append(sample[4] - sample[3])
            if session:
                event = session.wait_pid(sample[0])[0]
                verify_event(event, sample, False)
                receipt = time.monotonic_ns()
                latencies.append(receipt - int(event["time"]["monotonic_ns"]))
        target = begin + index + 1
        check(previous <= target, "benchmark schedule missed a slot")
        while time.monotonic() < target:
            timeout = min(0.2, max(0, target - time.monotonic()))
            if session:
                session.pump(timeout)
            else:
                time.sleep(timeout)
        samples.append(resource_sample(pid))
    first, last = samples[0], samples[-1]
    elapsed = time.monotonic() - begin
    total, idle = last[0] - first[0], last[1] - first[1]
    check(0 <= idle <= total and total > 0 and
          all(a[1] <= b[1] for a, b in zip(samples, samples[1:])), "invalid host tick sample")
    latencies.sort()
    max_temp = max((s[6] for s in samples if s[6] is not None), default=None)
    return {"wall_s": round(elapsed, 3), "busy_pct": round(100 * (total - idle) / total, 3),
            "agent_pct_one_core": None if pid is None else round((last[2] - first[2]) * 100 / elapsed, 3),
            "rss_peak_bytes": None if pid is None else max(s[4] for s in samples),
            "rss_max_sample_bytes": None if pid is None else max(s[3] for s in samples),
            "mem_available_min_kib": min(s[5] for s in samples),
            "temp_max_mc": max_temp,
            "launches": len(launch_elapsed),
            "launch_mean_ms": round(sum(launch_elapsed) / len(launch_elapsed) / 1e6, 3) if launch_elapsed else None,
            "capture_to_harness_upper_bound_ms": [round(latencies[i] / 1e6, 3) for i in
                                                   (len(latencies)//2, (len(latencies)*95-1)//100, -1)] if latencies else []}


def benchmark(binary, idle=30, workload=60):
    for pair in range(3):
        result = {}
        for active in ([False, True] if pair != 1 else [True, False]):
            if active:
                with Session(binary, duration=115, measure=True) as session:
                    session.ready()
                    result["on"] = [phase(session, idle, False), phase(session, workload, True)]
                    final, elapsed = session.finish()
                    check(final["state"] == "stopped" and final["latency"]["clock_errors"] == 0, "benchmark loss or clock failure")
                    check(final["latency"]["capture_to_reader"]["samples"] == final["counts"]["written"],
                          "incomplete capture latency samples")
                    result["on_accounting"] = {"kernel": final["kernel"], "counts": final["counts"],
                                               "bytes": session.bytes, "latency": final["latency"], "shutdown_s": round(elapsed, 3)}
            else:
                result["off"] = [phase(None, idle, False), phase(None, workload, True)]
            print(json.dumps({"pair": pair + 1, "arm": "on" if active else "off",
                              "measurements": result["on" if active else "off"],
                              "accounting": result.get("on_accounting") if active else None}), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--benchmark", action="store_true")
    p.add_argument("--audit-benchmark", action="store_true")
    args = p.parse_args()
    if args.audit_benchmark:
        benchmark(args.binary, idle=10, workload=20)
        return
    if args.benchmark:
        benchmark(args.binary)
        return
    results = {}
    for name, run in [("minimal", lambda: controlled(args.binary, False)),
                      ("details", lambda: controlled(args.binary, True)),
                      ("saturation", lambda: saturation(args.binary)),
                      ("output_failures", lambda: output_failures(args.binary))]:
        results[name] = run()
        print(json.dumps({"check": name, "result": results[name]}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as error:
        sys.exit(str(error))
