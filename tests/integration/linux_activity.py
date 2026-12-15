"""Use only private UNIX sockets and a synthetic child's UTS namespace."""
import argparse
import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import uuid

from linux_exec import Session, check, resource_sample


def exercise(group=None):
    read, write = os.pipe()
    child = os.fork()
    if not child:
        os.close(read)
        try:
            if group is not None:
                (group / "cgroup.procs").write_text(str(os.getpid()))
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
                a, b = socket.socketpair(socket.AF_UNIX, kind)
                a.close()
                b.close()
            try:
                socket.socketpair(socket.AF_INET)
            except OSError:
                pass
            else:
                os._exit(4)
            syscall = ctypes.CDLL(None, use_errno=True).unshare
            before = os.stat("/proc/self/ns/uts").st_ino
            if syscall(0x04000000) != 0:
                os._exit(3)
            after = os.stat("/proc/self/ns/uts").st_ino
            if before == after or syscall(-1) != -1 or ctypes.get_errno() != errno.EINVAL:
                os._exit(5)
            os.write(write, str(after).encode())
        except OSError:
            os._exit(2)
        os._exit(0)
    os.close(write)
    data = os.read(read, 64)
    os.close(read)
    _, status = os.waitpid(child, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "synthetic IPC or namespace controls failed")
    return child, int(data)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    args = p.parse_args()
    group = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    group.mkdir()
    try:
        with Session(args.binary, activity_group=group.name) as session:
            session.ready()
            exercise()
            pid, inode = exercise(group)
            selected = lambda: [e for e in session.events if e["type"] in
                                {"ipc.socketpair", "namespace.uts_create", "kernel.module_lifecycle"}]
            check(session.until(lambda: len(selected()) >= 4, 3), "missing IPC or namespace observations")
            rss = resource_sample(session.proc.pid)[4]
            health, elapsed = session.finish()
            records = selected()
            check(len(records) == 4 and health["state"] == "stopped", "unexpected events or loss")
            for e in records:
                check(e["process"]["pid"] == pid and e["process"]["entity_id"] and e["outcome"] == "success",
                      "wrong activity provenance")
            check([e["ipc"]["socket_type"] for e in records[:3]] == ["stream", "datagram", "seqpacket"],
                  "socket types differ")
            check(records[3]["namespace"]["inode"] == inode, "UTS inode differs")
            print(json.dumps(dict(ipc=3, uts=1, kernel=health["kernel"], peak_rss_bytes=rss,
                                  shutdown_s=round(elapsed, 3))))
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
