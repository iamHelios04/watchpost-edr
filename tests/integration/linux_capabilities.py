#!/usr/bin/env python3
"""Verify the native exec and lifecycle consumer works after dropping capabilities."""

import json
import pathlib
import sys

from linux_exec import TRUE, Session, check, launch
from linux_exec_failures import bpf_ids
from linux_lifecycle import expect


def main(binary):
    before = bpf_ids()
    with Session(binary, details=True, lifecycle=True, delivery=True, drop_capabilities=True) as session:
        session.ready()
        tasks = pathlib.Path(f"/proc/{session.proc.pid}/task")
        thread_count = 0
        for task in tasks.iterdir():
            status = dict(line.split(":", 1) for line in (task / "status").read_text().splitlines())
            for field in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
                check(int(status[field], 16) == 0, "thread retained a Linux capability")
            check(int(status["NoNewPrivs"]) == 1, "thread can gain new privileges")
            thread_count += 1
        check(thread_count > 0, "no runtime threads checked")
        expect(session, launch(TRUE), ["process.create", "process.exec", "process.exit"])
        check(session.until(lambda: any(h.get("sampled_at") for h in session.health), 3),
              "collector stopped reporting after privilege drop")
        snapshots = [h for h in session.health if h.get("sampled_at")]
        check(all(h.get("kernel") and not h.get("stage") for h in snapshots),
              "capability drop broke kernel counters")
        final, _ = session.finish()
        check(final["state"] == "stopped" and final["reconciled"], "privilege drop broke clean shutdown")
    after = bpf_ids()
    check(not any(after[kind] - before[kind] for kind in after), "residual BPF resources")
    print(json.dumps({"runtime_threads_checked": thread_count, "capability_sets_cleared": True,
                      "kernel_counter_heartbeat": len(snapshots), "reconciled": True}))


if __name__ == "__main__":
    main(sys.argv[1])
