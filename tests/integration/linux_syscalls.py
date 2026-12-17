"""Run on the disposable guest only. No module or namespace changes."""
import argparse
import errno
import json
import mmap
import os
from pathlib import Path
import socket
import tempfile
import uuid

from linux_exec import Session, check


def workload(directory, group=None):
    pid = os.fork()
    if pid == 0:
        try:
            if group:
                (group / "cgroup.procs").write_text(str(os.getpid()))
            src = directory / "private-source"
            dst = directory / "private-destination"
            src.touch()
            os.rename(src, dst)
            os.unlink(dst)
            try:
                os.unlink(dst)
            except FileNotFoundError:
                pass
            else:
                os._exit(2)
            with mmap.mmap(-1, mmap.PAGESIZE):
                pass
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
        except Exception:
            os._exit(3)
        os._exit(0)
    check(os.waitpid(pid, 0)[1] == 0, "syscall workload failed")
    return pid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    args = parser.parse_args()
    group = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    group.mkdir()
    try:
        with tempfile.TemporaryDirectory() as tmp, Session(args.binary, syscall_cgroup=group.name) as session:
            session.ready()
            workload(Path(tmp))
            pid = workload(Path(tmp), group)
            check(session.until(lambda: any(e.get("syscall", {}).get("name") == "listen"
                                            for e in session.events), 3), "missing listen")
            health, elapsed = session.finish()
            check(health["state"] == "stopped", "unclean shutdown")
            seen = []
            for event in session.events:
                if event["type"] != "system.syscall_result":
                    continue
                check(event["process"]["pid"] == pid and event["process"]["entity_id"], "wrong process")
                check(event["extensions"]["linux"]["cgroup_id"] == str(group.stat().st_ino), "scope leak")
                result = event["syscall"]
                check(set(result) <= {"name", "negative_return"}, "unexpected return data")
                check("private-" not in json.dumps(event), "path leak")
                seen.append((result["name"], result.get("negative_return", 0), event["outcome"]))
            for name in ("rename", "unlink", "mmap", "munmap", "bind", "listen"):
                check((name, 0, "success") in seen, "missing success for " + name)
            check(("unlink", errno.ENOENT, "failure") in seen, "missing failed unlink")
            print(json.dumps(dict(syscall_events=len(seen), kernel=health["kernel"], shutdown_s=elapsed)))
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
