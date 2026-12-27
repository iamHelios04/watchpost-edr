"""Trusted Linux supervisor adapter for one dedicated worker per approval.

The supervisor supplies its own launch and wait functions. No command, user
identity, environment or executable is selected by the approval document.
"""
import hashlib
import json
import os
import stat
import fcntl
import subprocess
import tempfile
import time
import uuid
from pathlib import Path


def claim_task(directory, scope, digest):
    """Consume the approval before launch, including on interrupted attempts."""
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise PermissionError("expected a private supervisor-owned claim directory")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with os.scandir(fd) as entries:
            for index, _ in enumerate(entries):
                if index >= 4095:
                    raise RuntimeError("task claim directory full")
        name = hashlib.sha256((scope[0] + "/" + scope[1] + "/" + scope[3]).encode()).hexdigest()
        claim = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        with os.fdopen(claim, "wb") as record:
            record.write(digest)
            record.flush()
            os.fsync(record.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)


def supervise(approval, signature, pinned_approver, scope, claims, launch, wait, sign, on_start=None):
    """Return the exit status, exact receipt bytes and detached signature.

    launch() returns a fresh subprocess.Popen. wait(child) must reap the
    worker. sign(bytes) uses a runtime key inaccessible to the worker.
    scope is the supervisor's expected tenant, endpoint, session and task.
    """
    if len(approval) > 128 * 1024 or len(signature) != 64:
        raise ValueError("invalid approval size")
    with tempfile.TemporaryDirectory(prefix="wp-approval-") as temp:
        body = Path(temp) / "approval"
        sig = Path(temp) / "signature"
        body.write_bytes(approval)
        sig.write_bytes(signature)
        subprocess.run(["/usr/bin/openssl", "pkeyutl", "-verify", "-pubin",
                        "-inkey", pinned_approver, "-rawin", "-in", body, "-sigfile", sig],
                       check=True, timeout=5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate approval field")
        return result

    doc = json.loads(approval.decode("utf-8"), object_pairs_hook=unique)
    fields = ("tenant_id", "endpoint_id", "session_id", "task_id")
    if (doc["version"] != "WP-APPROVAL-1" or tuple(doc[k] for k in fields) != scope
            or any(uuid.UUID(value).version != 4 or str(uuid.UUID(value)) != value for value in scope)
            or type(doc["valid_from"]) is not int or type(doc["valid_until"]) is not int
            or doc["valid_until"] - doc["valid_from"] > 86400):
        raise ValueError("incorrect approval scope")
    started = int(time.time())
    if not doc["valid_from"] <= started < doc["valid_until"]:
        raise ValueError("approval outside validity window")
    claim_task(claims, scope, hashlib.sha256(approval).digest())
    started = int(time.time())
    if not doc["valid_from"] <= started < doc["valid_until"]:
        raise ValueError("approval expired before launch")
    start_ns = time.monotonic_ns()
    child = launch()
    try:
        if on_start is not None:
            start = dict(version="WP-START-1", approval_sha256=hashlib.sha256(approval).hexdigest(),
                         pid=child.pid, start_ns=str(start_ns), end_ns="0",
                         started_unix=started, finished_unix=0)
            body = json.dumps(start, separators=(",", ":")).encode()
            on_start(body, sign(body))
    finally:
        wait(child)
    if child.returncode is None:
        raise RuntimeError("worker not reaped")
    end_ns = time.monotonic_ns()
    finished = int(time.time())
    if not started <= finished < doc["valid_until"]:
        raise ValueError("worker ended outside approval window")
    receipt = dict(version="WP-LAUNCH-1", approval_sha256=hashlib.sha256(approval).hexdigest(),
                   pid=child.pid, start_ns=str(start_ns), end_ns=str(end_ns),
                   started_unix=started, finished_unix=finished)
    raw = json.dumps(receipt, separators=(",", ":")).encode()
    detached = sign(raw)
    if len(detached) != 64:
        raise ValueError("invalid runtime signature size")
    return child.returncode, raw, detached
