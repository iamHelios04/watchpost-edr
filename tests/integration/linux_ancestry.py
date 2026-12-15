#!/usr/bin/env python3
"""Verify a live parent chain across controlled reparenting."""

import argparse
import ctypes
import json
import os

from linux_exec import Session, TRUE, check


def lineage():
    # Only this test process becomes a child subreaper. The grandchild blocks
    # until its first parent is reaped, so its exec sees the second parent.
    libc = ctypes.CDLL(None, use_errno=True)
    check(libc.prctl(36, 1, 0, 0, 0) == 0, "could not configure lab subreaper")
    wait_r, wait_w = os.pipe2(os.O_CLOEXEC)
    pid_r, pid_w = os.pipe2(os.O_CLOEXEC)
    relay = os.fork()
    if not relay:
        os.close(wait_w)
        os.close(pid_r)
        child = os.fork()
        if not child:
            os.close(pid_w)
            if os.read(wait_r, 1) != b"x":
                os._exit(2)
            os.close(wait_r)
            os.execve(TRUE, [TRUE], {})
        os.close(wait_r)
        os.write(pid_w, str(child).encode())
        os._exit(0)
    os.close(wait_r)
    os.close(pid_w)
    child = int(os.read(pid_r, 32))
    os.close(pid_r)
    _, relay_status = os.waitpid(relay, 0)
    check(os.waitstatus_to_exitcode(relay_status) == 0, "relay failed")
    os.write(wait_w, b"x")
    os.close(wait_w)
    _, child_status = os.waitpid(child, 0)
    check(os.waitstatus_to_exitcode(child_status) == 0, "reparented process failed")
    return relay, child


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    args = p.parse_args()
    with Session(args.binary, details=True, lifecycle=True) as session:
        session.ready()
        relay, child = lineage()
        parent_events = lambda: [e for e in session.events if e["process"]["pid"] == relay]
        child_events = lambda: [e for e in session.events if e["process"]["pid"] == child]
        check(session.until(lambda: len(parent_events()) >= 2 and len(child_events()) >= 3, 2),
              "controlled ancestry observations missing")
        parent_create, parent_exit = parent_events()
        child_create, child_exec, child_exit = child_events()
        check([parent_create["type"], parent_exit["type"], child_create["type"], child_exec["type"], child_exit["type"]] ==
              ["process.create", "process.exit", "process.create", "process.exec", "process.exit"],
              "unexpected ancestry event types")
        check(child_create["process"]["ppid"] == relay and
              child_create["process"]["parent_entity_id"] == parent_create["process"]["entity_id"],
              "original ancestry edge was not observed")
        check(child_exec["process"]["ppid"] == os.getpid() and
              child_exec["process"]["parent_entity_id"] == parent_create["process"]["parent_entity_id"] and
              child_exec["process"]["parent_entity_id"] != child_create["process"]["parent_entity_id"],
              "reparented ancestry edge was not observed")
        check(len({e["process"]["entity_id"] for e in child_events()}) == 1,
              "reparenting changed the child process identity")
        final, elapsed = session.finish()
        check(final["state"] == "stopped" and len(parent_events()) == 2 and len(child_events()) == 3,
              "ancestry run has duplicates or losses")
        print(json.dumps({"processes": 2, "lifecycle_observations": 5, "parent_edges_verified": 2,
                          "reparenting_verified": True, "kernel": final["kernel"],
                          "shutdown_s": round(elapsed, 3)}))


if __name__ == "__main__":
    main()
