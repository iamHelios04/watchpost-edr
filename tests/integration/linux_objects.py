#!/usr/bin/env python3
"""Check high-value scoped object and evidence observations on the disposable guest."""
import argparse
from collections import Counter
import ctypes
import json
import mmap
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import uuid

from linux_exec import Session, check


def shared_memory():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.shmat.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    libc.shmat.restype = ctypes.c_void_p
    libc.shmdt.argtypes = (ctypes.c_void_p,)
    segment = libc.shmget(0, 4096, 0o1600)
    check(segment >= 0, "shmget")
    try:
        pointer = libc.shmat(segment, None, 0)
        check(pointer not in (None, ctypes.c_void_p(-1).value), "shmat")
        check(libc.shmdt(pointer) == 0, "shmdt")
    finally:
        check(libc.shmctl(segment, 0, None) == 0, "shm removal")
    return segment


def operate(directory, group=None, *, extended_evidence=False):
    witness = directory / "private-witness.json"
    pid = os.fork()
    if pid == 0:
        try:
            if group:
                (group / "cgroup.procs").write_text(str(os.getpid()))
            source = directory / "private-original"
            renamed = directory / "private-renamed"
            alias = directory / "private-alias"
            with open(source, "w+b", buffering=0) as handle:
                check(os.writev(handle.fileno(), [b"abc", b"de"]) == 5, "writev")
                handle.seek(0)
                data = bytearray(5)
                check(os.readv(handle.fileno(), [data]) == 5 and data == b"abcde", "readv")
            os.rename(source, renamed)
            os.link(renamed, alias)
            os.chmod(alias, 0o640)
            os.unlink(alias)
            os.unlink(renamed)
            fifo = directory / "private-fifo"
            os.mkfifo(fifo)
            os.close(os.open(fifo, os.O_RDWR | os.O_NONBLOCK))
            fifo.unlink()
            with socket.socket() as listener, socket.socket() as client:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                client.connect(listener.getsockname())
                server, _ = listener.accept()
                with server:
                    client.sendall(b"sample")
                    check(server.recv(32) == b"sample", "TCP result")
                    client.shutdown(socket.SHUT_WR)
            for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                with socket.socket(family, socket.SOCK_DGRAM) as listener, socket.socket(family, socket.SOCK_DGRAM) as client:
                    listener.bind((address, 0))
                    check(client.sendto(b"udp", listener.getsockname()) == 3, "UDP send")
                    check(listener.recvfrom(16)[0] == b"udp", "UDP receive")
            with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
                path = str(directory / "private-socket")
                listener.bind(path)
                listener.listen(1)
                client.connect(path)
                listener.accept()[0].close()
                os.unlink(path)
            with socket.socket(socket.AF_UNIX) as client:
                try:
                    client.connect("/run/dbus/system_bus_socket")
                except (ConnectionRefusedError, FileNotFoundError):
                    pass
            with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS):
                pass
            os.setgroups([0, 100, 101, 102, 103])
            names = ("uts", "mnt", "ipc", "net", "cgroup", "pid_for_children", "time", "time_for_children")
            with subprocess.Popen(["/usr/bin/unshare", "--uts", "/usr/bin/stat", "-Lc", "%i",
                                   *(f"/proc/self/ns/{name}" for name in names)],
                                  stdout=subprocess.PIPE) as namespaced:
                output, _ = namespaced.communicate(timeout=3)
                check(namespaced.returncode == 0, "namespace witness")
                inodes = dict(zip(names, map(int, output.split()), strict=True))
                inodes["mount"] = inodes.pop("mnt")
                inodes["network"] = inodes.pop("net")
                namespace = (namespaced.pid, inodes)
            observations = {"namespace": namespace}
            if extended_evidence:
                observations["segment"] = shared_memory()
                with subprocess.Popen(["/usr/sbin/bpftool", "prog", "show"], stdout=subprocess.DEVNULL) as probe:
                    check(probe.wait(timeout=3) == 0, "read-only BPF inventory")
                    observations["bpf_pid"] = probe.pid
            witness.write_text(json.dumps(observations))
        except Exception as exc:
            print(f"fixture operation failed: {type(exc).__name__}", flush=True)
            os._exit(3)
        os._exit(0)
    check(os.waitpid(pid, 0)[1] == 0, "object workload failed")
    data = json.loads(witness.read_text())
    witness.unlink()
    return pid, data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("profile", choices=("mutation", "socket", "context", "evidence", "extended"))
    args = parser.parse_args()
    extended = args.profile == "extended"
    profile = "evidence" if extended else args.profile
    group = Path("/sys/fs/cgroup") / f"helios-lab-{uuid.uuid4()}"
    group.mkdir()
    try:
        with tempfile.TemporaryDirectory() as temporary, Session(
            args.binary, object_scope=group.name, object_profiles=(profile,),
            syscall_cgroup=group.name if extended else "",
        ) as session:
            session.ready()
            excluded, _ = operate(Path(temporary))
            pid, witness = operate(Path(temporary), group, extended_evidence=profile == "evidence")
            health, _ = session.finish()
            check(health["state"] == "stopped", "unexpected loss")
            rows = [e for e in session.events if e["type"] != "process.exec"]
            check(rows and all(e["process"]["pid"] != excluded for e in rows), "missing rows or scope leak")
            check(all(e["extensions"]["linux"]["cgroup_id"] == str(group.stat().st_ino) and
                      "private-" not in json.dumps(e) for e in rows), "scope or privacy mismatch")
            if profile == "context":
                ns_pid, inodes = witness["namespace"]
                switches = [e for e in rows if e["process"]["pid"] == ns_pid and e["type"] == "namespace.switch"]
                check(any(e["schema_version"] == "0.19" and e["target_namespaces"] == inodes for e in switches),
                      "incoming namespace identity differs from the procfs witness")
            if profile == "evidence":
                check(any(e["process"]["pid"] == witness["bpf_pid"] and e["type"] == "kernel.bpf_check"
                          for e in rows), "missing read-only BPF check")
            rows = [e for e in rows if e["process"]["pid"] == pid]
            cases = {
                "mutation": {"rename", "link", "unlink", "attributes", "readv", "writev"},
                "socket": {"bind", "listen", "accept", "shutdown", "connect", "close", "send", "receive"},
                "context": {"map", "commit"},
                "evidence": {"close", "open", "connect", "send", "receive", "set", "sample"},
                "extended": {"setgroups", "mmap"},
            }
            actions = Counter(e["action"] for e in rows)
            check(cases[args.profile] <= actions.keys(), f"missing actions {sorted(cases[args.profile] - actions.keys())}")
            if profile == "evidence":
                segments = [e["evidence"]["linux_shmid"] for e in rows if e["type"] == "ipc.shared_memory_check"]
                check(segments == [witness["segment"]], "shared memory identifier mismatch")
                groups = [e["evidence"]["target_groups"] for e in rows if e["type"] == "process.group_request"]
                check(len(groups) == 1 and groups[0] == {
                    "count": 5, "initial_namespace_gid_prefix": [0, 100, 101, 102], "truncated": True,
                }, "group prefix mismatch")
                tcp = [e for e in rows if e["type"] == "network.tcp_transfer"]
                check({(e["action"], e["evidence"]["tcp"]["result_bytes"]) for e in tcp}
                      == {("send", 6), ("receive", 6)}, "TCP byte or direction mismatch")
                parent = [e["process"] for e in rows if e["type"] == "process.parent_snapshot"]
                check(len(parent) == 1 and parent[0]["ppid"] == os.getpid()
                      and parent[0]["parent_entity_id"], "wrong parent snapshot")
            if profile == "socket":
                udp = [e for e in rows if e.get("socket_activity", {}).get("protocol") == "udp"
                       and e["action"] in ("send", "receive")]
                check(Counter((e["socket_activity"]["family"], e["action"], e["socket_activity"]["result_bytes"])
                              for e in udp) == Counter((family, action, 3) for family in ("ipv4", "ipv6")
                                                       for action in ("send", "receive")), "UDP result coverage")
            if profile == "mutation":
                check({e["file_activity"]["bytes"] for e in rows if e["action"] in ("readv", "writev")} == {5},
                      "vectored I/O size mismatch")
            if extended:
                check(any(e.get("syscall", {}).get("name") == "setgroups" for e in rows), "baseline syscall missing")
                check(any(e.get("syscall", {}).get("name") == "link" and e["schema_version"] == "0.18"
                          for e in rows), "extended syscall missing")
            print(json.dumps({"profile": args.profile, "scoped_records": len(rows), "actions": actions,
                              "kernel": health["kernel"], "reconciled": True}), flush=True)
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
