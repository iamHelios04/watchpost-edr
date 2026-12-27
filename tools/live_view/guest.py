"""Supervisor for a preverified lab agent on a disposable Ubuntu guest.
Run unprivileged with an SSH output pipe and a root-owned agent.
"""

import hashlib
import json
import os
import re
import select
import signal
import stat
import subprocess as sp
import sys
import time
import uuid
from pathlib import Path


def arguments():
    endpoint, tag, digest, n = sys.argv[1:]
    if (
        str(uuid.UUID(endpoint, version=4)) != endpoint
        or not re.fullmatch("[A-Za-z0-9]{8}", tag)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        or not 1 <= int(n) <= 30
    ):
        raise ValueError("invalid lab scope")
    if os.geteuid() == 0 or not (
        stat.S_ISFIFO(os.fstat(1).st_mode) or stat.S_ISSOCK(os.fstat(1).st_mode)
    ):
        raise PermissionError("unprivileged pipe required")
    return endpoint, tag, digest, int(n)


endpoint, tag, expected, sessions = arguments()
unit = f"watchpost-detail-{tag}.service"
path = Path(f"/usr/local/lib/watchpost-detail-{tag}/agent")
caps = "CAP_BPF CAP_PERFMON CAP_SYS_PTRACE CAP_DAC_READ_SEARCH"
settings = [
    "DynamicUser=yes",
    "AmbientCapabilities=" + caps,
    "CapabilityBoundingSet=" + caps,
    "NoNewPrivileges=yes",
    "LimitCORE=0",
    "RuntimeMaxSec=130s",
    "TimeoutStopSec=4s",
    "TasksMax=48",
    "MemoryMax=144M",
    "ProtectHome=yes",
    "ProtectSystem=strict",
    "RestrictAddressFamilies=AF_UNIX",
    "Environment=GOMAXPROCS=1",
]


def send(x):
    data = (json.dumps(x, separators=(",", ":"), ensure_ascii=False) + "\n").encode()
    if len(data) > 8192:
        raise ValueError("oversize frame")
    deadline = time.monotonic() + 3
    while data:
        if not select.select([], [1], [], max(0, deadline - time.monotonic()))[1]:
            raise TimeoutError("output blocked")
        data = data[os.write(1, data) :]


def control(*args):
    return (
        sp.check_output(
            ["sudo", "-n", "systemctl", *args, unit], timeout=5, stderr=sp.DEVNULL
        )
        .decode()
        .strip()
    )


fixture_code = """
import socket, tempfile, subprocess, os, time, json
with tempfile.TemporaryFile() as f:
    f.write(b'watchpost lab sample')
    f.flush()
    f.seek(0)
    assert f.read()==b'watchpost lab sample'
    inode=str(os.fstat(f.fileno()).st_ino)
with socket.socket() as s:
    s.bind(('127.0.0.1',0))
    s.listen(1)
    s.settimeout(3)
    port=s.getsockname()[1]
    with socket.socket() as client:
        client.connect(s.getsockname())
        conn,_=s.accept()
        conn.close()
runs=[]
for path,arg in [('/usr/bin/date','-u'),('/usr/bin/uname','-r'),('/usr/bin/id','-u')]:
    before=time.monotonic_ns()
    p=subprocess.Popen([path,arg],stdout=subprocess.DEVNULL)
    assert p.wait(timeout=2)==0
    runs.append([p.pid,path,arg,before,time.monotonic_ns()])
print(json.dumps(dict(runs=runs,pid=os.getpid(),inode=inode,port=port)),flush=True)
"""
fixture_unit = f"watchpost-workload-{tag}"
bootstrap = """import sys,os
print(open('/proc/self/cgroup').read().split('::')[1].strip()[1:],flush=True)
for line in sys.stdin:
    if line.strip()=='exercise':
        os.execv('/usr/bin/python3',['/usr/bin/python3','-I','-B','-c',sys.argv[1]])
"""


def start_workload():
    p = sp.Popen(
        [
            "systemd-run",
            "--user",
            "--quiet",
            "--pipe",
            "--wait",
            "--collect",
            "--unit=" + fixture_unit,
            "-pRuntimeMaxSec=140s",
            "-pNoNewPrivileges=yes",
            "-pLimitCORE=0",
            "-pMemoryMax=64M",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c",
            bootstrap,
            fixture_code,
        ],
        stdin=sp.PIPE,
        stdout=sp.PIPE,
    )
    try:
        if not select.select([p.stdout], [], [], 7)[0]:
            raise TimeoutError("workload")
        group = p.stdout.readline(512).decode().strip()
        if not group.startswith(
            f"user.slice/user-{os.getuid()}.slice/"
        ) or not group.endswith("/" + fixture_unit + ".service"):
            raise ValueError("workload")
    except BaseException:
        p.stdin.close()
        p.wait(timeout=5)
        raise
    return p, group


def names(path):
    with Path(path).open() as f:
        return {
            int(r[2]): r[0]
            for line in f
            if len(r := line.split(":")) >= 3 and r[2].isdigit()
        }


users = names("/etc/passwd")
groups = names("/etc/group")


def fields(row, keys):
    return {k: row[k] for k in keys.split() if k in row}


def event(r):
    if r["host"]["endpoint_id"] != endpoint:
        raise ValueError("endpoint")
    row = fields(r, "observed_at type outcome source event_id session_id")
    row["ns"] = r["time"]["monotonic_ns"]
    row.update(
        fields(r["process"], "pid ppid entity_id parent_entity_id name exec_filename")
    )
    row.update(fields(r["process"].get("termination", {}), "code signal"))
    row.update(fields(r.get("user", {}), "uid gid"))
    if row.get("uid") in users:
        row["user"] = users[row["uid"]]
    if row.get("gid") in groups:
        row["group"] = groups[row["gid"]]
    row.update(fields(r.get("file", {}), "inode device_major device_minor access"))
    row.update(
        fields(r.get("network", {}), "family peer_address peer_port linux_errno")
    )
    row.update(fields(r["extensions"]["linux"], "cgroup_id"))
    send({"event": row})


def run(group, workload, first):
    for parent in path.parents:
        meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022:
            raise PermissionError("unsafe agent directory")
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid or meta.st_mode & 0o6022:
        raise PermissionError("unsafe agent")
    with path.open("rb") as binary:
        actual = hashlib.file_digest(binary, "sha256").hexdigest()
    if actual != expected:
        raise ValueError("artifact")
    args = (
        [
            "sudo",
            "-n",
            "systemd-run",
            "--quiet",
            "--pipe",
            "--wait",
            "--collect",
            "--unit=" + unit,
        ]
        + ["-p" + p for p in settings]
        + [
            path,
            "-endpoint-id",
            endpoint,
            "-duration",
            "120s",
            "-health-interval",
            "5s",
            "-drop-capabilities",
        ]
    )
    args += [
        "-process-details",
        "-process-lifecycle",
        "-file-cgroup",
        group,
        "-file-io",
        "-network-cgroup",
        group,
        "-network-results",
        "-queue-depth",
        "64",
    ]
    p = sp.Popen(args, stdout=sp.PIPE, stderr=sp.PIPE, stdin=sp.DEVNULL, bufsize=0)
    buffers = {p.stdout: b"", p.stderr: b""}
    ready = False
    pending = []
    final = None
    rows = 0
    try:
        while buffers:
            streams, _, _ = select.select(list(buffers), [], [], 15)
            if not streams:
                raise TimeoutError()
            for stream in streams:
                chunk = os.read(stream.fileno(), 16384)
                if not chunk:
                    if buffers.pop(stream):
                        raise ValueError("partial")
                    continue
                lines = (buffers[stream] + chunk).split(b"\n")
                buffers[stream] = lines.pop()
                if len(buffers[stream]) > 16384:
                    raise ValueError("oversize")
                for line in lines:
                    if len(line) > 4096:
                        raise ValueError("oversize agent frame")
                    r = json.loads(line)
                    if stream is p.stdout:
                        rows += 1
                        # Readiness and telemetry use distinct pipes. Readable
                        # telemetry may win the race even if readiness was sent first.
                        if ready:
                            event(r)
                        elif len(pending) < 64:
                            pending.append(r)
                        else:
                            raise ValueError("pre-readiness queue exhausted")
                        continue
                    if r["state"] == "running" and not ready:
                        pid = int(control("show", "-p", "MainPID", "--value"))
                        status = sp.check_output(
                            ["sudo", "-n", "cat", f"/proc/{pid}/status"], timeout=3
                        ).decode()
                        fields = dict(i.split(":", 1) for i in status.splitlines())
                        if (
                            int(fields["Uid"].split()[0]) == 0
                            or any(
                                int(fields[k], 16)
                                for k in ["CapEff", "CapAmb", "CapPrm", "CapInh"]
                            )
                            or int(fields["NoNewPrivs"]) != 1
                        ):
                            raise ValueError("privileges")
                        ready = True
                        send(
                            {
                                "session_id": r["session_id"],
                                "ready": True,
                                "nonroot": True,
                                "caps_cleared": True,
                            }
                        )
                        for early in pending:
                            event(early)
                        pending.clear()
                        if first:
                            workload.stdin.write(b"exercise\n")
                            workload.stdin.flush()
                            if not select.select([workload.stdout], [], [], 5)[0]:
                                raise TimeoutError("exercise")
                            send(
                                {"fixture": json.loads(workload.stdout.readline(1024))}
                            )
                    elif r["state"] == "running" and r.get("sampled_at"):
                        send(
                            {
                                k: r[k]
                                for k in (
                                    "state",
                                    "session_id",
                                    "sampled_at",
                                    "counts",
                                    "kernel",
                                )
                            }
                        )
                    elif r["state"] == "stopped":
                        final = (
                            r["counts"]["written"]
                            if r.get("reconciled") is True
                            else None
                        )
                    else:
                        send(
                            {
                                "error": r.get("stage", "unknown"),
                                "class": r.get("error_class", "unknown"),
                            }
                        )
                        raise ValueError("agent")
        if p.wait(timeout=5) or not ready or final != rows:
            raise ValueError("session")
        if control("show", "-p", "ActiveState", "--value") != "inactive":
            raise ValueError("still active")
        send({"stopped": True, "rows": rows, "reconciled": True})
    finally:
        if p.poll() is None:
            sp.run(
                check=False,
                args=["sudo", "-n", "systemctl", "stop", unit],
                timeout=8,
                stderr=sp.DEVNULL,
            )
            p.wait(timeout=7)


def stop(*args):
    raise SystemExit(0)


os.set_blocking(1, False)
signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGHUP, stop)
for i in range(sessions):
    workload, group = start_workload()
    try:
        run(group, workload, i == 0)
    finally:
        workload.stdin.close()
        if workload.wait(timeout=5):
            raise RuntimeError("workload failed")
    if i + 1 < sessions:
        time.sleep(2)
