"""A disposable authenticated receiver deliberately loses its first reply."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import json
import sys
import tempfile
import threading

from layer3_snapshot import certificate
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from task_journal import Journal, Relay, wire


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        assert self.path == "/v1/governance/events"
        key = self.headers["Idempotency-Key"]
        body = self.rfile.read(int(self.headers["Content-Length"]))
        digest = hashlib.sha256(body).hexdigest()
        target = self.server.directory / key
        if not target.exists():
            with target.open("xb") as out:
                out.write(body)
                out.flush()
                os.fsync(out.fileno())
            fd = os.open(target.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            return
        assert target.read_bytes() == body
        self.send_response(200)
        self.end_headers()
        self.wfile.write(wire(dict(event_id=key, sha256=digest)))


def run(d):
    server, skey = certificate(d, "server", "subjectAltName=IP:127.0.0.1")
    client, ckey = certificate(d, "client", "extendedKeyUsage=clientAuth")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(server, skey)
    ctx.load_verify_locations(cafile=client)
    ctx.verify_mode = ssl.CERT_REQUIRED
    with HTTPServer(("127.0.0.1", 0), Handler) as receiver:
        receiver.directory = d / "delivered"
        receiver.directory.mkdir()
        receiver.socket = ctx.wrap_socket(receiver.socket, server_side=True)
        thread = threading.Thread(target=receiver.serve_forever, daemon=True)
        thread.start()
        try:
            relay = Relay(*receiver.server_address, server, client, ckey)
            key = d / "journal.key"
            key.write_bytes(secrets.token_bytes(32))
            command = [sys.executable, "-B", str(Path(__file__).resolve().parents[2]/"tools"/"task_journal.py"),
                       str(d), "--tenant", "tenant", "--endpoint", "endpoint", "--key", str(key)]
            record = dict(version="WP-LIVE-1", tenant_id="tenant", endpoint_id="endpoint",
                          root_task_id="task", event_id="source")
            stored = subprocess.check_output(command + ["store"], input=wire(record) + b"\n")
            assert json.loads(stored)["checkpoint"][0] == 1
            config = d, key.read_bytes(), "tenant", "endpoint"
            log = Journal(*config)
            log.append(dict(version="WP-LIVE-1", tenant_id="tenant", endpoint_id="endpoint",
                            root_task_id="task", event_id="source"))
            try:
                log.drain(relay)
            except ConnectionError:
                pass
            else:
                raise AssertionError("lost receipt accepted")
            log.close()
            log = Journal(*config)
            reply = subprocess.check_output(command + ["drain", "--host", receiver.server_address[0],
                "--port", str(receiver.server_address[1]), "--ca", str(server), "--cert", str(client),
                "--private-key", str(ckey)])
            assert json.loads(reply.splitlines()[0])["acknowledged"] == 1 and log.drain(relay) == 0
            assert len(list(receiver.directory.iterdir())) == 1
            log.close()
        finally:
            receiver.shutdown()
            thread.join(timeout=2)
    print("PASS TLS 1.3 mutual authentication, durable retry after lost reply, single remote copy")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        run(Path(temp))
