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


def exercise(group=None, netns=False):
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
            initial_net = os.stat("/proc/self/ns/net").st_ino
            before = os.stat("/proc/self/ns/uts").st_ino
            if syscall(0x04000000 | (0x40000000 if netns else 0)) != 0:
                os._exit(3)
            after = os.stat("/proc/self/ns/uts").st_ino
            if before == after or syscall(-1) != -1 or ctypes.get_errno() != errno.EINVAL:
                os._exit(5)
            after_net = os.stat("/proc/self/ns/net").st_ino
            if netns and initial_net == after_net:
                os._exit(6)
            os.write(write, json.dumps([after, after_net]).encode())
        except OSError:
            os._exit(2)
        os._exit(0)
    os.close(write)
    data = os.read(read, 64)
    os.close(read)
    _, status = os.waitpid(child, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "synthetic IPC or namespace controls failed")
    return child, json.loads(data)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--include-netns", action="store_true")
    args = p.parse_args()
    group = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    group.mkdir()
    try:
        with Session(args.binary, activity_group=group.name, netns_cgroup=group.name if args.include_netns else "") as session:
            session.ready()
            exercise(netns=args.include_netns)
            pid, (inode, net_inode) = exercise(group, args.include_netns)
            count = 5 if args.include_netns else 4
            selected = lambda: [e for e in session.events if e["type"] in
                                {"ipc.socketpair", "namespace.uts_create", "namespace.net_create", "kernel.module_lifecycle"}]
            check(session.until(lambda: len(selected()) >= count, 3), "missing IPC or namespace observations")
            rss = resource_sample(session.proc.pid)[4]
            health, elapsed = session.finish()
            records = selected()
            check(len(records) == count and health["state"] == "stopped", "unexpected events or loss")
            for e in records:
                check(e["process"]["pid"] == pid and e["process"]["entity_id"] and e["outcome"] == "success",
                      "wrong activity provenance")
            check([e["ipc"]["socket_type"] for e in records[:3]] == ["stream", "datagram", "seqpacket"],
                  "socket types differ")
            namespaces = {e["type"]: e["namespace"]["inode"] for e in records[3:]}
            expected = {"namespace.uts_create": inode}
            if args.include_netns:
                expected["namespace.net_create"] = net_inode
            check(namespaces == expected, "namespace inodes differ")
            print(json.dumps(dict(ipc=3, uts=1, netns=int(args.include_netns), kernel=health["kernel"], peak_rss_bytes=rss,
                                  shutdown_s=round(elapsed, 3))))
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
