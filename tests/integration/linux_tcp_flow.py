#!/usr/bin/env python3
"""Verify scoped IPv4/IPv6 active opens on the disposable guest."""
import argparse
from collections import defaultdict
import errno
import json
import os
from pathlib import Path
import socket
import uuid

from linux_exec import Session, check


def connect(scope=None):
    pid = os.fork()
    if pid == 0:
        try:
            if scope:
                (scope / "cgroup.procs").write_text(str(os.getpid()))
            for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                with socket.socket(family) as listener, socket.socket(family) as client:
                    listener.settimeout(2)
                    client.settimeout(2)
                    listener.bind((address, 0))
                    listener.listen()
                    client.connect(listener.getsockname())
                    server, _ = listener.accept()
                    with server:
                        server.settimeout(2)
                        client.sendall(b"sample")
                        check(server.recv(32) == b"sample", "TCP data fixture")
                with socket.socket(family) as reserved, socket.socket(family) as client:
                    reserved.bind((address, 0))
                    client.settimeout(2)
                    check(client.connect_ex(reserved.getsockname()) == errno.ECONNREFUSED,
                          "refused connection fixture")
        except Exception as exc:
            print(str(exc), flush=True)
            os._exit(1)
        os._exit(0)
    check(os.waitpid(pid, 0)[1] == 0, "TCP workload failed")
    return pid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    args = parser.parse_args()
    group = Path("/sys/fs/cgroup") / f"helios-lab-{uuid.uuid4()}"
    group.mkdir()
    try:
        with Session(args.binary, object_scope=group.name, object_profiles=("tcp-flow",)) as session:
            session.ready()
            excluded = connect()
            opener = connect(group)
            final, _ = session.finish()
            check(final["state"] == "stopped", "TCP fixture reported loss")
        flows = defaultdict(list)
        for event in session.events:
            if event["type"] != "network.tcp_flow":
                continue
            check(opener != excluded and event["process"]["pid"] == opener, "wrong TCP opener")
            check(event["extensions"]["linux"]["cgroup_id"] == str(group.stat().st_ino), "TCP scope")
            flow = event["evidence"]["tcp_flow"]
            flows[flow["linux_socket_cookie"], flow["opened_monotonic_ns"]].append(flow)
        check(len(flows) == 4, "expected four active opens and no passive or out-of-scope flows")
        established = 0
        for rows in flows.values():
            changes = [(row["previous_linux_tcp_state"], row["next_linux_tcp_state"]) for row in rows]
            check(changes[0] == (7, 2), "missing active opening transition")
            established += any(new == 1 for _, new in changes)
            check(changes[-1][1] == 7, "missing terminal TCP transition")
        check(established == 2, "expected two established and two refused TCP flows")
        print(json.dumps({"correlated_flows": len(flows), "established": established,
                          "refused": len(flows) - established, "kernel": final["kernel"]}))
    finally:
        group.rmdir()


if __name__ == "__main__":
    main()
