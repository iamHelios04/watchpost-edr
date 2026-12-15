import argparse
import ctypes
import json
import mmap
import os
from pathlib import Path
import uuid

from linux_exec import Session, check, resource_sample


def workload(group=None):
    pid = os.fork()
    if not pid:
        try:
            protect = ctypes.CDLL(None, use_errno=True).mprotect
            protect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            size = mmap.PAGESIZE
            with mmap.mmap(-1, size, prot=mmap.PROT_READ | mmap.PROT_WRITE) as page:
                address = ctypes.addressof(ctypes.c_char.from_buffer(page))
                if group is not None:
                    (group / "cgroup.procs").write_text(str(os.getpid()))
                assert protect(address, size, mmap.PROT_READ) == 0
                assert protect(address, size, 0) == 0
                assert protect(address + 1, size, mmap.PROT_READ) == -1
                assert protect(address, 0, mmap.PROT_READ) == 0
        except (OSError, AssertionError):
            os._exit(3)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "memory fixture failed")
    return pid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    args = parser.parse_args()
    group = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    group.mkdir()
    try:
        with Session(args.binary, memory_cgroup=group.name) as session:
            session.ready()
            workload()
            child = workload(group)
            events = lambda: [e for e in session.events if e["type"] == "memory.protect"]
            check(session.until(lambda: len(events()) >= 2, 2), "missing memory observations")
            rss = resource_sample(session.proc.pid)[4]
            health, elapsed = session.finish()
            check(len(events()) == 2 and health["state"] == "stopped", "unexpected memory events or loss")
            for event, protection in zip(events(), (mmap.PROT_READ, 0)):
                check(event["process"]["pid"] == child and event["process"]["entity_id"], "wrong process")
                check(event["memory"] == {"length": str(mmap.PAGESIZE), "requested_protection": protection}, "wrong memory metadata")
                check(event["extensions"]["linux"]["cgroup_id"] == str(group.stat().st_ino), "wrong scope")
            print(json.dumps(dict(memory_events=2, negative_controls=3, kernel=health["kernel"],
                                  peak_rss_bytes=rss, shutdown_s=round(elapsed, 3))))
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
