#!/usr/bin/env python3
"""Exercise authenticated live spool delivery on the disposable Linux guest."""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

MAX_LINE = 4096


def receiver(directory, port, endpoint, drop_receipt):
    database = sqlite3.connect(directory / "accepted.sqlite")
    database.execute("PRAGMA synchronous=FULL")
    database.executescript("""
        CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, digest TEXT NOT NULL, body BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS duplicates (id TEXT NOT NULL);
    """)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(directory / "server.pem", directory / "server.key")
    context.load_verify_locations(directory / "ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            if self.path != "/events" or ("URI", f"spiffe://helios.lab/{endpoint}") not in self.connection.getpeercert().get("subjectAltName", ()):
                self.send_error(403)
                return
            try:
                size = int(self.headers["Content-Length"])
                assert 0 < size <= MAX_LINE
                body = self.rfile.read(size)
                assert len(body) == size and body.endswith(b"\n")
                record = json.loads(body)
                identifier = record["event_id"]
                assert uuid.UUID(identifier).version == 4 and record["host"]["endpoint_id"] == endpoint
            except (AssertionError, TypeError, ValueError, KeyError):
                self.send_error(400)
                return
            digest = hashlib.sha256(body).hexdigest()
            with database:
                known = database.execute("SELECT digest, body FROM events WHERE id = ?", (identifier,)).fetchone()
                if known is None:
                    database.execute("INSERT INTO events VALUES (?, ?, ?)", (identifier, digest, body))
                elif known != (digest, body):
                    self.send_error(409)
                    return
                else:
                    database.execute("INSERT INTO duplicates VALUES (?)", (identifier,))
            # Also persist the directory entry for the database before the first receipt.
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            if drop_receipt:
                os._exit(91)
            data = json.dumps({"event_id": identifier, "sha256": digest}, separators=(",", ":")).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                pass

    class Server(http.server.HTTPServer):
        def get_request(self):
            sock, addr = self.socket.accept()
            sock.settimeout(2)
            try:
                return context.wrap_socket(sock, server_side=True), addr
            except OSError:
                sock.close()
                raise

    with Server(("127.0.0.1", port), Handler) as server:
        print("ready", flush=True)
        server.serve_forever()


def make_identity(root, receiver_dir, endpoint, gid):
    def ssl_command(*args):
        subprocess.run(["openssl", *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=8, cwd=root)

    ssl_command("req", "-x509", "-newkey", "ed25519", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
                "-subj", "/CN=HELIOS delivery lab", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE")
    for name, usage, san in (
        ("server", "serverAuth", "IP:127.0.0.1"),
        ("client", "clientAuth", f"URI:spiffe://helios.lab/{endpoint}"),
    ):
        (root / "extensions").write_text(f"extendedKeyUsage={usage}\nsubjectAltName={san}\n")
        ssl_command("req", "-new", "-newkey", "ed25519", "-nodes", "-keyout", name + ".key",
                    "-out", name + ".csr", "-subj", "/CN=HELIOS fixture")
        ssl_command("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-CAcreateserial", "-out", name + ".pem", "-days", "1", "-extfile", "extensions")
    for name in ("ca.pem", "server.pem", "server.key"):
        target = receiver_dir / name
        shutil.copyfile(root / name, target)
        os.chown(target, 0, gid)
        target.chmod(0o440)


def wait_for(test, seconds, message, interval=0.1):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return
        time.sleep(interval)
    raise RuntimeError(message)



def allocated_spool_bytes(path):
    # The writer may rename a staging file while the filesystem is scanned.
    # Count the directory and published records, then allow one staging file.
    blocks = path.stat().st_blocks
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.name.endswith(".evt") and not entry.name.startswith(".pending-"):
                blocks += entry.stat(follow_symlinks=False).st_blocks
    block_size = os.statvfs(path).f_frsize
    stage_allowance = ((MAX_LINE + 28 + block_size - 1) // block_size) * block_size
    return blocks * 512 + stage_allowance

def timing_witness(stop):
    # Independent of the collector, subprocess waits and systemd status probes.
    previous = time.monotonic()
    longest = 0
    gaps = 0
    while not stop.wait(0.25):
        now = time.monotonic()
        elapsed = now - previous
        previous = now
        longest = max(longest, elapsed)
        if elapsed >= 1:
            gaps += 1
            print(json.dumps({"guest_sample_gap_ms": round(elapsed * 1000),
                              "unix_seconds": round(time.time(), 3)}), flush=True)
    print(json.dumps({"max_guest_sample_interval_ms": round(longest * 1000),
                      "guest_gaps_over_1s": gaps}), flush=True)


class ServiceInterrupted(RuntimeError):
    """A service restart invalidates the entire continuity measurement."""


def launches(total, interval, check_service=None, *, completed=None):
    # Keep the independent PID witness available if a later check interrupts us.
    pids = set() if completed is None else completed
    start = time.monotonic()
    next_slot = start
    for index in range(total):
        if check_service is not None and index % 300 == 0:
            check_service()
        if total >= 18000 and index % 1500 == 0:
            from linux_exec import resource_sample
            resource_sample()
            disk = os.statvfs("/var/lib")
            assert disk.f_bavail * disk.f_frsize >= 768 * 1024 * 1024
            print(json.dumps({"offline_launches": index, "elapsed_seconds": round(time.monotonic() - start)}, sort_keys=True), flush=True)
        # A guest pause must not cause a burst of catch-up launches during restart.
        time.sleep(max(0, next_slot - time.monotonic()))
        now = time.monotonic()
        if now - next_slot >= 1:
            print(json.dumps({"delayed_launch_ms": round((now - next_slot) * 1000),
                              "completed_launches": index, "unix_seconds": round(time.time(), 3)}), flush=True)
            if check_service is not None:
                check_service()
        next_slot = max(next_slot + interval, time.monotonic() + interval * 0.95)
        with subprocess.Popen(["/usr/bin/true"]) as proc:
            assert proc.wait(timeout=3) == 0 and proc.pid not in pids
            pids.add(proc.pid)
    time.sleep(max(0, next_slot - time.monotonic()))
    return pids


def mixed_launch(scope, sample):
    # Move only the isolated child after Python has loaded its modules.
    program = """
import os, socket, sys
with open(sys.argv[1], "w") as out:
    out.write(str(os.getpid()))
fd = os.open(sys.argv[2], os.O_RDWR)
assert os.read(fd, 1) == b"x" and os.write(fd, b"x") == 1
os.close(fd)
a, b = socket.socketpair()
a.close()
b.close()
for fd in os.pipe():
    os.close(fd)
with socket.socket() as client:
    client.connect(("127.0.0.1", int(sys.argv[3])))
"""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(3)
        with subprocess.Popen([sys.executable, "-I", "-S", "-c", program, scope / "cgroup.procs",
                               sample, str(listener.getsockname()[1])]) as proc:
            try:
                assert proc.wait(timeout=6) == 0
                listener.accept()[0].close()
                return proc.pid
            finally:
                if proc.poll() is None:
                    proc.kill()


def verify_mixed(records, pids, inode, scope_id, tcp_flow=False):
    expected = Counter({"process.create": 1, "process.exec": 1, "process.exit": 1,
                        "file.open": 1, "file.read": 1, "file.write": 1,
                        "network.connect": 1, "ipc.pipe": 1, "ipc.socketpair": 1})
    counts = {pid: Counter() for pid in pids}
    entities = {pid: set() for pid in pids}
    parents = {pid: set() for pid in pids}
    flows = {pid: [] for pid in pids}
    for body in records.values():
        event = json.loads(body)
        pid = event["process"]["pid"]
        if pid not in counts:
            continue
        kind = event["type"]
        if kind.startswith("file.") and event["file"]["inode"] != inode:
            continue
        if not kind.startswith("process."):
            assert event["extensions"]["linux"]["cgroup_id"] == scope_id
        process = event["process"]
        assert process.get("entity_id")
        entities[pid].add(process["entity_id"])
        if kind in ("process.create", "process.exec"):
            assert process["ppid"] == os.getpid() and process["parent_entity_id"]
            parents[pid].add(process["parent_entity_id"])
            assert "name" not in process and "exec_filename" not in process and "user" not in event
        if kind == "network.tcp_flow" and tcp_flow:
            flows[pid].append(event["evidence"]["tcp_flow"])
        else:
            counts[pid][kind] += 1
    assert all(len(keys) == 1 for keys in entities.values())
    assert len(set().union(*entities.values())) == len(pids)
    assert len(set().union(*parents.values())) == 1
    assert len(counts) == 2 and all(count == expected for count in counts.values())
    if tcp_flow:
        for rows in flows.values():
            assert len({(row["linux_socket_cookie"], row["opened_monotonic_ns"]) for row in rows}) == 1
            assert sum(row["previous_linux_tcp_state"] == 7 and row["next_linux_tcp_state"] == 2 for row in rows) == 1
            assert sum(row["next_linux_tcp_state"] == 1 for row in rows) == 1


def exercise(endpoint, total, watchdog_regression, limited_cpu, mixed, expected_kernel, diagnostic=False, restart_replay=False, tcp_flow=False):
    long_run = total >= 18000
    import linux_guest_service as fixture

    assert os.geteuid() == 0
    assert fixture.run("systemd-detect-virt", capture=True).strip() == "oracle"
    assert fixture.run("uname", "-r", capture=True).strip() == expected_kernel, "guest kernel differs from the approved test target"
    assert uuid.UUID(endpoint).version == 4
    fixture.UNIT_FILE = fixture.UNIT_FILE.with_name("helios-durable@.service")
    unit = fixture.unit(endpoint)
    stage = Path.cwd()
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    spool = fixture.SPOOL_ROOT / endpoint
    receiver_user = pwd.getpwnam("nobody")

    with tempfile.TemporaryDirectory(prefix="helios-receive-", dir="/var/tmp") as tmp:
        root = Path(tmp)
        root.chmod(0o711)
        private = root / "private"
        private.mkdir(mode=0o700)
        dbdir = root / "receiver"
        dbdir.mkdir(mode=0o700)
        os.chown(dbdir, receiver_user.pw_uid, receiver_user.pw_gid)
        server_program = root / "fixture.py"
        shutil.copyfile(__file__, server_program)
        server_program.chmod(0o755)
        make_identity(private, dbdir, endpoint, receiver_user.pw_gid)
        scope = Path("/sys/fs/cgroup") / ("helios-lab-" + endpoint)
        created_scope = False
        sample = private / "sample"
        mixed_pids = []
        service = None
        child = None
        dropin = Path("/etc/systemd/system") / (unit + ".d")
        config = dropin / "lab-delivery.conf"

        def start_receiver(mode):
            import select
            proc = subprocess.Popen(
                [sys.executable, server_program, "receiver", str(dbdir), str(port), endpoint, mode],
                stdout=subprocess.PIPE, user=receiver_user.pw_uid, group=receiver_user.pw_gid, extra_groups=(),
            )
            try:
                if not select.select([proc.stdout], [], [], 5)[0] or proc.stdout.readline() != b"ready\n":
                    raise RuntimeError("test receiver failed to become ready")
            except BaseException:
                proc.kill()
                proc.wait(timeout=5)
                raise
            return proc

        def queued():
            # pathlib globs also match hidden .pending-*.evt staging files.
            # Only the published timestamp-prefixed records form a backlog.
            result = set()
            with os.scandir(spool) as entries:
                for entry in entries:
                    if entry.name.startswith(".") or not entry.name.endswith(".evt"):
                        continue
                    stamp, _, identifier = entry.name[:-4].partition("-")
                    assert len(stamp) == 19 and stamp.isascii() and stamp.isdecimal()
                    assert uuid.UUID(identifier).version == 4
                    result.add(identifier)
            return result

        def read_db(sql):
            with closing(sqlite3.connect(f"file:{dbdir / 'accepted.sqlite'}?mode=ro", uri=True)) as reader:
                return reader.execute(sql).fetchall()

        try:
            extra = ""
            if mixed:
                scope.mkdir()
                created_scope = True
                sample.write_bytes(b"xx")
                extra = f"-durable-latency -durable-lifecycle -durable-ancestry -durable-mixed-cgroup {scope.name} "
                if tcp_flow:
                    extra += "-durable-tcp-flow "
            fixture.install(endpoint, stage, True, release_seconds=4 * 3600, state_dir=private)
            service = unit
            fixture.run("systemctl", "stop", unit)

            def observed(state):
                probe_result = subprocess.run(
                    [str(fixture.EXECUTABLE), "check-service", endpoint],
                    user=receiver_user.pw_uid, group=receiver_user.pw_gid, extra_groups=(),
                    capture_output=True, timeout=4, cwd="/",
                )
                health = json.loads(probe_result.stdout)
                if state == "outage":
                    return (probe_result.returncode == 1 and health["state"] == "degraded"
                            and health.get("capture") == "normal"
                            and health.get("spool_pressure") == "normal"
                            and health.get("delivery") == "retrying")
                return probe_result.returncode == (0 if state == "running" else 1) and health["state"] == state

            if watchdog_regression and not observed("down"):
                raise RuntimeError("independent check missed stopped unit")
            dropin.mkdir(mode=0o755)
            base = next(line for line in fixture.UNIT_FILE.read_text().splitlines() if line.startswith("ExecStart="))
            command, operation = base.rsplit(" ", 1)
            cpu_settings = "CPUAffinity=0 1\nEnvironment=GOMAXPROCS=1\n" if limited_cpu else ""
            config.write_text(
                "[Service]\nRestrictAddressFamilies=AF_INET\nIPAddressDeny=any\nIPAddressAllow=localhost\n"
                f"{cpu_settings}TimeoutStartSec=120s\nWatchdogSec=25s\nExecStart=\n"
                f"{command} {extra}-spool-max-records 50000 -spool-max-bytes 268435456 -spool-reserve-bytes 536870912"
                f" -lab-pause-recovery -deliver-to https://127.0.0.1:{port}/events {operation}\n"
                + "".join(f"LoadCredential=delivery-{label}.pem:{private / source}\n"
                          for label, source in (("ca", "ca.pem"), ("cert", "client.pem"), ("key", "client.key")))
            )
            fixture.run("systemctl", "daemon-reload")
            fixture.run("systemctl", "start", unit, timeout=125)
            threads = fixture.live_check(endpoint)
            if limited_cpu:
                main = int(fixture.service_property(endpoint, "MainPID"))
                assert main > 1 and os.sched_getaffinity(main) == {0, 1}
                print(json.dumps({"service_cpus": [0, 1], "supervisor_gomaxprocs": 1}), flush=True)
            original_invocation = fixture.service_property(endpoint, "InvocationID")
            assert original_invocation

            def same_invocation():
                if (fixture.service_property(endpoint, "InvocationID") != original_invocation or
                        fixture.service_property(endpoint, "ActiveState") != "active"):
                    print(json.dumps({"alert": "service_interrupted", "unix_seconds": round(time.time(), 3)}),
                          flush=True)
                    raise ServiceInterrupted("collector interrupted during the delivery test")

            if diagnostic:
                print(json.dumps({"diagnostic_ready": True, "unix_seconds": round(time.time(), 3)}), flush=True)

            if watchdog_regression:
                wait_for(lambda: observed("outage"), 10, "no independent heartbeat with delivery retry health")
                fixture.run("systemctl", "kill", "--kill-whom=all", "--signal=SIGSTOP", unit)
                try:
                    time.sleep(12)
                finally:
                    fixture.run("systemctl", "kill", "--kill-whom=all", "--signal=SIGCONT", unit)
                # Observe multiple heartbeat intervals before evaluating the unit.
                time.sleep(4)
                same_invocation()

            started = time.monotonic()
            if mixed:
                mixed_pids.append(mixed_launch(scope, sample))
            pids = set()
            continuity_failed = False
            try:
                launches(total, 0.2, same_invocation if long_run or diagnostic else None, completed=pids)
                same_invocation()
                wait_for(lambda: len(queued()) >= total, 15, "events were not persisted during outage")
                same_invocation()
            except ServiceInterrupted:
                if not long_run:
                    raise
                # Stop generating work. Keep the receiver offline until the
                # replacement has reopened the spool. Continuity stays failed
                # even if every saved event subsequently reaches the receiver.
                continuity_failed = True
                saved_ids = queued()
                print(json.dumps({"continuity_failed": True, "completed_launches": len(pids),
                                  "published_at_interruption": len(saved_ids)}), flush=True)
                wait_for(lambda: fixture.service_property(endpoint, "ActiveState") == "active" and
                         fixture.service_property(endpoint, "InvocationID") not in ("", original_invocation),
                         125, "service did not restart for diagnostic replay", interval=1)
                threads = fixture.live_check(endpoint)
                original_invocation = fixture.service_property(endpoint, "InvocationID")
                assert original_invocation
                wait_for(lambda: observed("outage"), 10, "restarted collector did not report offline delivery")
            offline_seconds = time.monotonic() - started
            backlog = queued()
            if continuity_failed:
                print(json.dumps({"diagnostic_replay_backlog": len(backlog),
                                  "missing_after_restart": len(saved_ids - backlog)}), flush=True)
                assert backlog and saved_ids <= backlog
            if restart_replay:
                group = fixture.service_property(endpoint, "ControlGroup")
                main = int(fixture.service_property(endpoint, "MainPID"))
                assert group.startswith("/") and main > 1
                processes = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs"
                [collector] = {int(pid) for pid in processes.read_text().split()} - {main}
                owned_before_restart = fixture.service_bpf_ids(endpoint)
                assert owned_before_restart["map"] and owned_before_restart["prog"]
                # The receiver is still offline and published files cannot be retired.
                saved = {entry for entry in spool.glob("*.evt")
                         if not entry.name.startswith(".") and entry.stem[20:] in backlog}
                assert len(saved) == len(backlog)
                before = {entry: hashlib.sha256(entry.read_bytes()).digest() for entry in saved}
                os.kill(collector, signal.SIGSTOP)
                stopped_invocation = original_invocation
                wait_for(lambda: fixture.service_property(endpoint, "ActiveState") == "active" and
                         fixture.service_property(endpoint, "InvocationID") != stopped_invocation,
                         24, "systemd did not restart during the outage")
                threads = fixture.live_check(endpoint)
                fixture.check_bpf_cleanup(owned_before_restart)
                original_invocation = fixture.service_property(endpoint, "InvocationID")
                assert all(hashlib.sha256(entry.read_bytes()).digest() == digest
                           for entry, digest in before.items())
                journal = fixture.run("journalctl", "-b", "-u", unit, "-o", "cat", "--no-pager", capture=True)
                receipts = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')]
                assert any(row["durability"].get("failure") == "heartbeat_missing" and
                           row["durability"]["unknown_tail"] for row in receipts)
                # Pre-restart records and any additional committed records must
                # all replay after reconnection. The new invocation must stay live.
                assert backlog <= queued()
                backlog = queued()
                print(json.dumps({"restarted_before_reconnect": True,
                                  "unchanged_pre_restart_records": len(before),
                                  "unknown_tail_reported": True}), flush=True)
            allocated = allocated_spool_bytes(spool)
            assert allocated <= 256 * 1024 * 1024

            if not continuity_failed:
                print(json.dumps({"offline_complete": total, "backlog": len(backlog),
                                  "allocated_bytes": allocated}), flush=True)
            probe.close()
            child = start_receiver("drop")
            assert child.wait(timeout=15) == 91
            [(interrupted,)] = read_db("SELECT id FROM events")
            assert interrupted in backlog and interrupted in queued()
            child = start_receiver("normal")
            if mixed:
                mixed_pids.append(mixed_launch(scope, sample))
            recovery_pids = set() if continuity_failed else launches(20, 0.15)
            next_progress = time.monotonic() + 30

            def drained():
                nonlocal next_progress
                if child.poll() is not None:
                    raise RuntimeError("receiver stopped during replay")
                if long_run and time.monotonic() >= next_progress:
                    [(received_count,)] = read_db("SELECT count(*) FROM events")
                    print(json.dumps({"replay_receiver_records": received_count,
                                      "continuity_failed": continuity_failed}), flush=True)
                    same_invocation()
                    next_progress = time.monotonic() + 30
                # Avoid materializing the whole queue on every poll during replay.
                with os.scandir(spool) as entries:
                    for entry in entries:
                        if entry.name.endswith(".evt") and entry.name[:-4].partition("-")[2] in backlog:
                            return False
                # Directory enumeration can race with new appends and retirement.
                # Also require the receiver's durable ID witness before passing.
                return backlog <= {row[0] for row in read_db("SELECT id FROM events")}

            try:
                wait_for(drained, 5400 if long_run else 25, "offline backlog did not drain",
                         interval=1 if long_run else 0.1)
            except (RuntimeError, subprocess.SubprocessError):
                received_ids = {row[0] for row in read_db("SELECT id FROM events")}
                print(json.dumps({"replay_interrupted": True, "offline_records": len(backlog),
                                  "offline_ids_delivered": len(backlog & received_ids),
                                  "offline_ids_still_queued": len(backlog & queued())}), flush=True)
                raise
            late = False
            try:
                wait_for(lambda: len(queued()) <= 1, 10, "live backlog did not catch up")
            except RuntimeError:
                late = True
                print(json.dumps({"live_deadline_missed": True, "pending": len(queued())}), flush=True)
                # Allow bounded diagnostic recovery while preserving the failed gate.
                wait_for(lambda: len(queued()) <= 1, 120, "diagnostic drain failed")
            unchanged = fixture.service_property(endpoint, "InvocationID") == original_invocation
            if late or not unchanged:
                # Preserve aggregate evidence before cleanup. Always fail the continuity gate.
                received = dict(read_db("SELECT id, body FROM events"))
                counts = Counter(e["process"]["pid"] for e in map(json.loads, received.values()) if e["type"] == "process.exec")
                print(json.dumps({"same_service_invocation": unchanged and not continuity_failed and not restart_replay,
                                  "receiver_unique_records": len(received),
                                  "missing_offline_ids": len(backlog - received.keys()),
                                  "controlled_pid_mismatches": sum(counts[pid] != 1 for pid in pids | recovery_pids)}),
                      flush=True)
                raise RuntimeError("delivery continuity or live catch-up deadline failed")
            owned = fixture.service_bpf_ids(endpoint)
            assert owned["map"] and owned["prog"]
            fixture.run("systemctl", "stop", unit)
            fixture.check_bpf_cleanup(owned)
            records = dict(read_db("SELECT id, body FROM events"))
            stored_pids = Counter(e["process"]["pid"] for e in map(json.loads, records.values()) if e["type"] == "process.exec")
            mismatches = sum(stored_pids[pid] != 1 for pid in pids | recovery_pids)
            if not continuity_failed:
                assert mismatches == 0
            if mixed:
                verify_mixed(records, mixed_pids, str(sample.stat().st_ino), str(scope.stat().st_ino), tcp_flow)
            assert backlog <= records.keys()
            duplicate_ids = {row[0] for row in read_db("SELECT id FROM duplicates")}
            assert interrupted in duplicate_ids
            conflict = json.loads(records[interrupted])
            conflict["process"]["pid"] = (conflict["process"]["pid"] % 1000) + 1
            body = json.dumps(conflict, separators=(",", ":")).encode() + b"\n"
            ctx = ssl.create_default_context(cafile=private / "ca.pem")
            ctx.load_cert_chain(private / "client.pem", private / "client.key")
            connection = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=3)
            try:
                connection.request("POST", "/events", body)
                assert connection.getresponse().status == 409
            finally:
                connection.close()
            assert dict(read_db("SELECT id, body FROM events")) == records
            journal = fixture.run("journalctl", "-b", "-u", unit, "-o", "cat", "--no-pager", capture=True)
            terminal = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')][-1]
            delivery = terminal["delivery"]
            durability = terminal["durability"]
            assert terminal["reconciled"] and delivery["reconciled"]
            pending = queued()
            assert delivery["unconfirmed_attempts"] >= 2
            assert delivery["pending"]["records"] == len(pending) and not (backlog & pending)
            # Stop can cancel an in-flight response after the receiver has
            # committed. Those exact IDs must still exist in the spool.
            assert delivery["durably_retired"] == len(records.keys() - pending)
            replay = fixture.spool_command(endpoint, "replay")
            replayed = {json.loads(line)["event_id"]: line for line in replay.stdout.splitlines(keepends=True)}
            assert replayed.keys() == pending
            for identifier in pending & records.keys():
                assert replayed[identifier] == records[identifier]
            if continuity_failed:
                print(json.dumps({"continuity_failed": True, "diagnostic_replay_complete": True,
                                  "offline_ids_delivered": len(backlog),
                                  "receiver_unique_records": len(records),
                                  "controlled_pid_mismatches": mismatches,
                                  "replacement_terminal": terminal}, sort_keys=True), flush=True)
                raise ServiceInterrupted("replay reconciled after restart, continuity failed")
            assert durability["kernel"]["reservation_failures"] == durability["kernel"]["discarded"] == 0
            if mixed:
                latency = durability["latency"]
                assert latency["clock_errors"] == latency["sensor"]["clock_errors"] == 0
                for section in ("capture_to_sync", "append_to_sync"):
                    assert latency[section]["samples"] == durability["persisted"]
            if watchdog_regression:
                assert durability["health_gaps"] == 1
            print(json.dumps({"mixed_children": len(mixed_pids), "offline_controlled_execs": total, "recovery_controlled_execs": len(recovery_pids),
                              "offline_spool_records": len(backlog), "offline_allocated_bytes": allocated,
                              "offline_seconds": round(offline_seconds, 2),
                              "receiver_unique_records": len(records), "lost_receipt_retried": True,
                              "conflicting_duplicate_rejected": True, "same_service_invocation": not restart_replay,
                              "same_invocation_during_replay": True,
                              "capability_free_threads": threads, "terminal": terminal}, sort_keys=True))

            if watchdog_regression:
                fixture.run("systemctl", "start", unit, timeout=125)
                invocation = fixture.service_property(endpoint, "InvocationID")
                main = int(fixture.service_property(endpoint, "MainPID"))
                group = fixture.service_property(endpoint, "ControlGroup")
                assert group.startswith("/") and main > 1
                processes = Path("/sys/fs/cgroup") / group.lstrip("/") / "cgroup.procs"
                children = {int(pid) for pid in processes.read_text().split()} - {main}
                [collector] = children
                # Only stop the collector. Its supervisor remains scheduled
                # and must apply the ordinary missing-heartbeat deadline.
                os.kill(collector, signal.SIGSTOP)
                wait_for(lambda: fixture.service_property(endpoint, "ActiveState") == "active" and
                         fixture.service_property(endpoint, "InvocationID") != invocation, 24,
                         "systemd did not restart the stalled collector")
                wait_for(lambda: observed("running"), 10, "independent heartbeat did not recover")
                journal = fixture.run("journalctl", "-b", "-u", unit, "-o", "cat", "--no-pager", capture=True)
                receipts = [json.loads(line) for line in journal.splitlines() if line.startswith('{"attempts":')]
                failure = next((row["durability"] for row in reversed(receipts)
                                if row["durability"].get("failure") == "heartbeat_missing"
                                and row["durability"]["unknown_tail"]), None)
                assert failure is not None
                expiry = failure["heartbeat_expiry"]
                assert expiry["trigger"] == "timer" and expiry["deadline_overrun_ms"] >= 0
                assert not expiry["awaiting_fresh_sample"]
                print(json.dumps({"guest_pause_seconds": 12, "same_invocation_after_pause": True,
                                  "stalled_collector_restarted": True, "unknown_tail_reported": True,
                                  "heartbeat_expiry": expiry}), flush=True)
        finally:
            probe.close()
            if child is not None:
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=5)
                child.stdout.close()
            try:
                if service is not None:
                    config.unlink(missing_ok=True)
                    if dropin.exists():
                        dropin.rmdir()
                    fixture.remove(endpoint, private, True)
            finally:
                if created_scope:
                    scope.rmdir()


def main():
    if len(sys.argv) == 6 and sys.argv[1] == "receiver":
        receiver(Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5] == "drop")
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("endpoint")
    parser.add_argument("--expected-kernel", required=True, help="kernel release observed during SSH preflight")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--one-hour", dest="total", action="store_const", const=18000)
    mode.add_argument("--two-hours", dest="total", action="store_const", const=36000)
    parser.set_defaults(total=25)
    mode.add_argument("--diagnostic", action="store_true", help="short 180-launch outage with a timing witness")
    mode.add_argument("--watchdog-regression", action="store_true")
    mode.add_argument("--restart-replay", action="store_true",
                      help="restart the stalled collector while offline and verify backlog replay")
    parser.add_argument("--limited-cpu", action="store_true",
                        help="restrict the guest service to CPUs 0 and 1 with one Go execution slot per process")
    mode.add_argument("--mixed", action="store_true", help="short scoped mixed workload and host process lifecycle")
    mode.add_argument("--mixed-tcp-flow", action="store_true", help="short mixed workload with active-open TCP flow replay")
    args = parser.parse_args()
    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    stop_sampling = threading.Event()
    witness = threading.Thread(target=timing_witness, args=(stop_sampling,))
    witness.start()
    try:
        total = 180 if args.diagnostic else args.total
        exercise(args.endpoint, total, args.watchdog_regression, args.limited_cpu, args.mixed or args.mixed_tcp_flow,
                 args.expected_kernel, diagnostic=args.diagnostic, restart_replay=args.restart_replay,
                 tcp_flow=args.mixed_tcp_flow)
    finally:
        stop_sampling.set()
        witness.join()


if __name__ == "__main__":
    main()
