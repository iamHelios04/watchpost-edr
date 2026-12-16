"""Small paired workload for Linux process, file, network and IPC profiles."""
import argparse
import collections
import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import tempfile
import time

from linux_exec import Session, TRUE, check, resource_sample

EXPECTED = collections.Counter({
    "process.create": 1, "process.exec": 1, "process.exit": 1,
    "file.open": 1, "file.read": 1, "file.write": 1,
    "network.connect": 1, "ipc.socketpair": 1, "ipc.pipe": 1,
})


def launch(scope, sample, listener):
    pid = os.fork()
    if pid == 0:
        try:
            (scope / "cgroup.procs").write_text(str(os.getpid()))
            fd = os.open(sample, os.O_RDWR | os.O_CLOEXEC)
            assert os.read(fd, 1) == b"x"
            assert os.write(fd, b"x") == 1
            os.close(fd)
            a, b = socket.socketpair()
            a.close()
            b.close()
            a, b = os.pipe2(os.O_CLOEXEC)
            os.close(a)
            os.close(b)
            libc = ctypes.CDLL(None, use_errno=True)
            assert libc.pipe2(None, 0) == -1 and ctypes.get_errno() == errno.EFAULT
            with socket.socket() as client:
                client.connect(listener.getsockname())
            os.execve(TRUE, [TRUE], {})
        except (OSError, AssertionError):
            os._exit(2)
    _, status = os.waitpid(pid, 0)
    check(status == 0, "mixed workload failed")
    listener.accept()[0].close()
    return pid


def arm(scope, sample, listener, slots, interval, session=None):
    inode = str(sample.stat().st_ino)
    seen = set()
    samples = [resource_sample(session.proc.pid if session else None)]
    started = time.monotonic()
    for i in range(slots):
        pid = launch(scope, sample, listener)
        check(pid not in seen, "PID reuse within benchmark arm")
        seen.add(pid)
        end = started + (i + 1) * interval
        check(time.monotonic() < end, "workload overran its slot")
        while time.monotonic() < end:
            delay = min(0.10, end - time.monotonic())
            if delay <= 0:
                break
            if session:
                session.pump(delay)
            else:
                time.sleep(delay)
        samples.append(resource_sample(session.proc.pid if session else None))
    begin, end = samples[0], samples[-1]
    ticks, idle = end[0] - begin[0], end[1] - begin[1]
    check(0 <= idle <= ticks and ticks > 0, "invalid host ticks")
    result = {"host_cpu_pct": round(100 * (ticks - idle) / ticks, 3), "controlled_processes": len(seen),
              "slot_seconds": interval,
              "temperature_max_mc": max((s[6] for s in samples if s[6] is not None), default=None)}
    if session:
        final, _ = session.finish()
        check(final["state"] == "stopped" and final["reconciled"], "mixed session did not reconcile")
        counts = collections.defaultdict(collections.Counter)
        for event in session.events:
            pid = event["process"]["pid"]
            if pid not in seen:
                continue
            if event["type"].startswith("file.") and event["file"]["inode"] != inode:
                continue
            counts[pid][event["type"]] += 1
        check(all(counts[pid] == EXPECTED for pid in seen), "mixed event count mismatch")
        check(final["kernel"]["reservation_failures"] == 0 and final["kernel"]["discarded"] == 0,
              "mixed session lost observations")
        result.update(peak_rss=max(s[4] for s in samples), latency=final["latency"], kernel=final["kernel"],
                      agent_cpu_pct_one_core=round(100 * (end[2] - begin[2]) / (slots * interval), 3),
                      written=final["counts"]["written"])
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("scope")
    parser.add_argument("--slots", type=int, choices=(2, 45, 60), default=60)
    parser.add_argument("--interval", type=int, choices=(1, 2), default=1)
    parser.add_argument("--pairs", type=int, choices=(1, 2), default=2)
    args = parser.parse_args()
    duration = args.slots * args.interval + 10
    if duration > 120:
        parser.error("workload exceeds the bounded collector session")
    scope = Path(args.scope)
    with tempfile.TemporaryDirectory(dir=".") as directory, socket.socket() as listener:
        sample = Path(directory) / "sample"
        sample.write_bytes(b"xx")
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(2)
        for pair in range(args.pairs):
            for active in ((False, True) if pair == 0 else (True, False)):
                if active:
                    with Session(args.binary, lifecycle=True, file_cgroup=scope.name, file_io=True,
                                 network_cgroup=scope.name, pipe_cgroup=scope.name, ipc_cgroup=scope.name,
                                 duration=duration, measure=True, delivery=True, byte_limit=4 << 20) as session:
                        session.ready()
                        result = arm(scope, sample, listener, args.slots, args.interval, session)
                else:
                    result = arm(scope, sample, listener, args.slots, args.interval)
                print(json.dumps(dict(pair=pair + 1, active=active, **result)), flush=True)


if __name__ == "__main__":
    main()
