"""Exercise a local ephemeral Codex thread without sending a turn to a model."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import signal

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from codex_permissions import Permissions


def run(binary, directory):
    records = []
    observer = Permissions(("synthetic",), records.append)
    with subprocess.Popen([binary, "app-server", "--listen", "stdio://"], cwd=directory,
                          env={"HOME": directory, "PATH": "/usr/bin:/bin"},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as server:
        def send(message):
            observer.client(message)
            server.stdin.write(json.dumps(message).encode() + b"\n")
            server.stdin.flush()

        def receive(rpc):
            for _ in range(64):
                line = server.stdout.readline(1 << 20)
                if not line.endswith(b"\n"):
                    raise RuntimeError("invalid app-server framing")
                data = json.loads(line)
                observer.server(data)
                if data.get("id") == rpc:
                    return
            raise RuntimeError("missing RPC response")

        try:
            send(dict(id=1, method="initialize", params=dict(clientInfo=dict(name="watchpost", version="1"))))
            receive(1)
            send(dict(method="initialized", params={}))
            send(dict(id=2, method="thread/start", params=dict(ephemeral=True, approvalPolicy="on-request",
                                                              sandbox="read-only", cwd=directory)))
            receive(2)
            assert records[0]["approval_policy"] == "on-request" and records[0]["sandbox"] == "readOnly"
            observer.server(dict(id=3, method="item/commandExecution/requestApproval",
                                 params=dict(threadId=observer.thread, command="private-marker")))
            observer.client(dict(id=3, result=dict(decision="acceptForSession")))
            observer.finish()
            assert records[2]["decision"] == "acceptForSession" and records[-1]["unresolved"] == 0
            assert "private-marker" not in json.dumps(records) and directory not in json.dumps(records)
            print("PASS real Codex read-only/on-request thread, synthetic approval decision, metadata minimization")
        finally:
            server.terminate()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    def timeout(*_):
        raise TimeoutError("app-server timeout")
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(15)
    with tempfile.TemporaryDirectory() as temp:
        run(os.path.abspath(sys.argv[1]), temp)
