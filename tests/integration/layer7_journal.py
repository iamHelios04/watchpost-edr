"""Test real disk reopen, failed delivery, duplicate receipts and evidence corruption."""
import hashlib
import secrets
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from task_journal import Journal


def rejected(operation):
    try:
        operation()
    except ValueError:
        return
    raise AssertionError("invalid operation accepted")


with tempfile.TemporaryDirectory() as directory:
    config = directory, secrets.token_bytes(32), "tenant", "endpoint"
    log = Journal(*config)
    record = dict(version="WP-LIVE-1", tenant_id="tenant", endpoint_id="endpoint",
                  root_task_id="task", event_id="source")
    event = log.append(record)
    assert log.append(record) == event
    rejected(lambda: log.append(dict(record, action="conflict")))
    rejected(lambda: log.append(dict(record, tenant_id="other")))
    log.append(dict(version="WP-CODEX-1", scope=["tenant", "endpoint", "session", "task"], sequence=1))
    anchor = log.verify()
    remote = {}

    def receive(identifier, body):
        assert remote.setdefault(identifier, body) == body
        return identifier, hashlib.sha256(body).hexdigest()

    def outage(identifier, body):
        receive(identifier, body)
        raise ConnectionError("lost receipt")

    try:
        log.drain(outage)
    except ConnectionError:
        pass
    assert len(remote) == 1
    log.close()
    log = Journal(*config)
    rejected(lambda: log.drain(lambda key, body: (key, "wrong")))
    assert log.drain(receive, anchor) == 2 and len(remote) == 2
    assert log.drain(receive) == 0
    with log.db:
        log.db.execute("DELETE FROM records WHERE seq=2")
    rejected(lambda: log.verify(anchor))
    with log.db:
        log.db.execute("UPDATE records SET body=x'00'")
    rejected(log.verify)
    log.close()
    print("PASS journal reopen, duplicate suppression, receipt loss, scope denial, tamper and rollback checks")
