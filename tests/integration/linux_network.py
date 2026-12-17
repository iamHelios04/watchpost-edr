#!/usr/bin/env python3
"""Verify scoped IPv4 and IPv6 stream connections over lab loopback."""

import argparse
import errno
import json
import os
from pathlib import Path
import socket
import uuid

from linux_exec import Session, check, resource_sample


def listener(family, address, listening=True):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(2)
    s.bind((address, 0))
    if listening:
        s.listen(4)
    return s


def workload(cgroup, ipv4, ipv6, unavailable, results):
    child = os.fork()
    if not child:
        try:
            (cgroup / "cgroup.procs").write_text(str(os.getpid()))
            for family, address in ((socket.AF_INET, ipv4), (socket.AF_INET6, ipv6)):
                # A blocking connect gives an independently verified return value.
                with socket.socket(family, socket.SOCK_STREAM) as client:
                    client.connect(address)
            if results:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                    client.setblocking(False)
                    if client.connect_ex(ipv4) != errno.EINPROGRESS:
                        os._exit(5)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                datagram.connect(ipv4)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                try:
                    client.connect(unavailable)
                except OSError as error:
                    os._exit(0 if error.errno == errno.ECONNREFUSED else 3)
            os._exit(2)
        except OSError:
            os._exit(4)
    _, status = os.waitpid(child, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "scoped socket workload failed")
    return child


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    p.add_argument("--results", action="store_true")
    args = p.parse_args()
    cgroup = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    cgroup.mkdir()
    try:
        with (listener(socket.AF_INET, "127.0.0.1") as v4,
              listener(socket.AF_INET6, "::1") as v6,
              listener(socket.AF_INET, "127.0.0.1", False) as unavailable,
              Session(args.binary, network_cgroup=cgroup.name, network_results=args.results) as session):
            session.ready()
            expected = [v4.getsockname(), v6.getsockname()]
            # Same peer, but a task outside the collection scope.
            with socket.create_connection(expected[0], timeout=2):
                pass
            v4.accept()[0].close()
            child = workload(cgroup, *expected, unavailable.getsockname(), args.results)
            v4.accept()[0].close()
            v6.accept()[0].close()
            connects = lambda: [e for e in session.events if e["type"] == "network.connect"]
            check(session.until(lambda: len(connects()) >= 2, 2), "missing network events")
            rss = resource_sample(session.proc.pid)[4]
            final, elapsed = session.finish()
            returns = [e for e in session.events if e["type"] == "network.connect_result"]
            check(len(returns) == (2 if args.results else 0), "incorrect network result count")
            if args.results:
                for row, code, outcome, address in zip(returns, (errno.EINPROGRESS, errno.ECONNREFUSED),
                                                       ("pending", "failure"), (expected[0], unavailable.getsockname())):
                    check(row["network"]["linux_errno"] == code and row["outcome"] == outcome and
                          row["process"]["pid"] == child and row["network"]["peer_port"] == address[1] and
                          row["network"]["peer_address"] == address[0], "stream connect result mismatch")
            events = connects()
            check(len(events) == 2 and final["state"] == "stopped", "network events lost or duplicated")
            for e, address, family in zip(events, expected, ("ipv4", "ipv6")):
                peer = e["network"]
                check(peer["peer_address"] == address[0] and peer["peer_port"] == address[1] and peer["family"] == family,
                      "network peer metadata mismatch")
                check(e["process"]["pid"] == child and "entity_id" in e["process"] and
                      e["extensions"]["linux"]["cgroup_id"] == str(cgroup.stat().st_ino),
                      "incorrect network attribution or cgroup")
                check(e["source"] == "linux.inet_stream_connect" and e["outcome"] == "success",
                      "incorrect network source or outcome")
            print(json.dumps({"connects": 2, "families": ["ipv4", "ipv6"], "negative_controls": 2 if args.results else 3, "results": len(returns),
                              "kernel": final["kernel"], "collector_peak_rss_bytes": rss,
                              "shutdown_s": round(elapsed, 3)}))
    finally:
        cgroup.rmdir()


if __name__ == "__main__":
    main()
