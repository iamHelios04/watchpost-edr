#!/usr/bin/env python3
"""Verify bounded file-open metadata in a dedicated temporary cgroup."""

import argparse
import json
import os
from pathlib import Path
import tempfile
import uuid

from linux_exec import TRUE, Session, check, launch, resource_sample


def open_workload(file_path, directory, cgroup):
    child = os.fork()
    if not child:
        try:
            (cgroup / "cgroup.procs").write_text(str(os.getpid()))
            for access in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR, os.O_PATH):
                os.close(os.open(file_path, access))
            os.close(os.open(directory, os.O_RDONLY | os.O_DIRECTORY))
            try:
                os.close(os.open(directory / "missing", os.O_RDONLY))
            except FileNotFoundError:
                os._exit(0)
            os._exit(2)
        except OSError:
            os._exit(3)
    _, status = os.waitpid(child, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "isolated open workload failed")
    return child


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    args = p.parse_args()
    cgroup = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    cgroup.mkdir()
    try:
        cgroup_id = cgroup.stat().st_ino
        with tempfile.TemporaryDirectory(prefix="helios-file-lab-") as tmp:
            file_path = Path(tmp, "sample")
            file_path.write_text("synthetic")
            stat = file_path.stat()
            with Session(args.binary, file_cgroup=cgroup.name) as session:
                session.ready()
                # An identical open outside the isolated group is a negative control.
                os.close(os.open(file_path, os.O_RDONLY))
                child = open_workload(file_path, Path(tmp), cgroup)
                files = lambda: [e for e in session.events if e["type"] == "file.open"]
                check(session.until(lambda: len(files()) >= 3, 2), "file events missing")
                normal = launch(TRUE)
                check(normal[1] == 0 and not normal[2], "exec control failed")
                check(session.wait_pid(normal[0])[0]["type"] == "process.exec", "shared ring lost exec")
                memory = resource_sample(session.proc.pid)[4]
                terminal, elapsed = session.finish()
                entries = files()
                check(len(entries) == 3, "unexpected or duplicated file events")
                for event in entries:
                    check(event["process"]["pid"] == child and "entity_id" in event["process"],
                          "file event attribution mismatch")
                    check(event["extensions"]["linux"]["cgroup_id"] == str(cgroup_id), "wrong cgroup stamp")
                    info = event["file"]
                    check(info["inode"] == str(stat.st_ino) and info["device_major"] == os.major(stat.st_dev) and
                          info["device_minor"] == os.minor(stat.st_dev), "file identity mismatch")
                    check("path" not in info and "user" not in event, "unexpected extra file data")
                check([e["file"]["access"] for e in entries] == ["read", "write", "read_write"], "access flags mismatch")
                check(terminal["state"] == "stopped", "loss in file test")
                print(json.dumps({"file_opens": len(entries), "negative_controls": 4,
                                  "kernel": terminal["kernel"], "collector_peak_rss_bytes": memory, "shutdown_s": round(elapsed, 3)}))
    finally:
        cgroup.rmdir()


if __name__ == "__main__":
    main()
