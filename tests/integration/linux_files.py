#!/usr/bin/env python3
"""Verify bounded file-open metadata in a dedicated temporary cgroup."""

import argparse
import json
import os
from pathlib import Path
import tempfile
import uuid

from linux_exec import TRUE, Session, check, launch, resource_sample


def open_workload(file_path, directory, cgroup, exercise_io):
    child = os.fork()
    if not child:
        try:
            (cgroup / "cgroup.procs").write_text(str(os.getpid()))
            for access in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR, os.O_PATH):
                fd = os.open(file_path, access)
                if exercise_io and access == os.O_RDONLY:
                    assert os.read(fd, 1) == b"s"
                    assert os.read(fd, 0) == b""
                    os.lseek(fd, 0, os.SEEK_END)
                    assert os.read(fd, 1) == b""
                    try:
                        os.write(fd, b"x")
                    except OSError:
                        pass
                    else:
                        os._exit(4)
                if exercise_io and access == os.O_WRONLY:
                    assert os.write(fd, b"s") == 1
                os.close(fd)
            if exercise_io:
                device = os.open("/dev/null", os.O_WRONLY)
                assert os.write(device, b"x") == 1
                os.close(device)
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
    p.add_argument("--include-io", action="store_true")
    args = p.parse_args()
    cgroup = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    cgroup.mkdir()
    try:
        cgroup_id = cgroup.stat().st_ino
        with tempfile.TemporaryDirectory(prefix="helios-file-lab-") as tmp:
            file_path = Path(tmp, "sample")
            file_path.write_text("synthetic")
            stat = file_path.stat()
            with Session(args.binary, file_cgroup=cgroup.name, file_io=args.include_io) as session:
                session.ready()
                # An identical open outside the isolated group is a negative control.
                outside = os.open(file_path, os.O_RDONLY)
                if args.include_io:
                    assert os.read(outside, 1) == b"s"
                os.close(outside)
                child = open_workload(file_path, Path(tmp), cgroup, args.include_io)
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
                io_events = [e for e in session.events if e["type"] in ("file.read", "file.write")]
                sample_io = [e for e in io_events if e["file"]["inode"] == str(stat.st_ino) and
                             e["file"]["device_major"] == os.major(stat.st_dev) and
                             e["file"]["device_minor"] == os.minor(stat.st_dev)]
                check([e["type"] for e in sample_io] == (["file.read", "file.write"] if args.include_io else []),
                      "regular file I/O negatives, order or count differed")
                check(all(e["process"]["pid"] == child and
                          e["extensions"]["linux"]["cgroup_id"] == str(cgroup_id) and
                          e["schema_version"] == "0.11" and e["file"]["access"] == e["action"] for e in sample_io),
                      "incorrect file I/O attribution or schema")
                device = os.stat("/dev/null")
                check(all("path" not in e["file"] and
                          (e["file"]["inode"], e["file"]["device_major"], e["file"]["device_minor"]) !=
                          (str(device.st_ino), os.major(device.st_dev), os.minor(device.st_dev))
                          for e in io_events), "unexpected file I/O payload")
                check(terminal["state"] == "stopped", "loss in file test")
                print(json.dumps({"file_opens": len(entries), "file_io_controls": len(sample_io), "negative_controls": 9 if args.include_io else 4,
                                  "kernel": terminal["kernel"], "collector_peak_rss_bytes": memory, "shutdown_s": round(elapsed, 3)}))
    finally:
        cgroup.rmdir()


if __name__ == "__main__":
    main()
