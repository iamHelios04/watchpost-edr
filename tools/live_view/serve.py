"""Attach a trusted local supervisor pipe to a loopback Watchpost console."""

import argparse
import fcntl
import os
import signal
import socketserver
import sqlite3
import ssl
import stat
import sys
import threading
import time
from contextlib import ExitStack, closing
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from console.server import LIVE_ASSETS, STATIC, Server, inventory
from console.store import SCHEMA, connect, digest, wire
from tools.task_journal import Relay

from .history import History
from .stream import Stream


class PrivateView(BaseHTTPRequestHandler):
    """Optional private socket for the lab owner. Never a TCP listener."""

    def log_message(self, *args):
        pass

    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def do_GET(self):
        if self.headers.get_all("Host") != ["127.0.0.1:8787"] or self.headers.get(
            "Sec-Fetch-Site", "none"
        ) not in ("same-origin", "none"):
            self.send_error(403)
            return
        if self.path.startswith("/history?") and self.server.live.history is not None:
            try:
                params = parse_qs(urlsplit(self.path).query, max_num_fields=1)
                body = wire(
                    self.server.live.history.page(params.get("before", [None])[0])
                )
            except ValueError:
                self.send_error(400)
                return
            except (sqlite3.Error, OSError):
                self.send_error(503)
                return
            content = "application/json"
        elif self.path == "/events":
            body = wire(self.server.live.snapshot())
            content = "application/json"
        elif self.path in ("/", "/screen.css", "/screen.js"):
            file, content = LIVE_ASSETS["/activity" if self.path == "/" else self.path]
            body = (STATIC / "activity" / file).read_bytes()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def listen(resources, server, stream):
    server.live = stream
    resources.enter_context(server)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    resources.callback(server.shutdown)


def private_listener(resources, path, stream):
    info = path.parent.lstat()
    if (
        info.st_uid != os.geteuid()
        or not stat.S_ISDIR(info.st_mode)
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise PermissionError("private socket requires an owned 0700 directory")
    web = socketserver.UnixStreamServer(str(path), PrivateView)
    resources.callback(path.unlink, missing_ok=True)
    listen(resources, web, stream)


def run(args, source):
    stream = Stream(args.tenant, args.endpoint, args.sessions)
    with ExitStack() as resources:
        db = resources.enter_context(closing(connect(args.state)))
        leader = resources.enter_context((args.state / "leader.lock").open("a"))
        fcntl.flock(leader, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db.executescript(SCHEMA)
        relay_pin = digest(ssl.PEM_cert_to_DER_cert(args.relay_cert.read_text()))
        if not db.execute(
            """SELECT 1 FROM identities i WHERE i.pin=? AND i.enabled=1 AND i.role='relay'
               AND i.tenant=? AND i.endpoint=? AND NOT EXISTS (
                SELECT 1 FROM decommissioned d WHERE d.tenant=i.tenant AND d.endpoint=i.endpoint)""",
            (relay_pin, stream.tenant, stream.endpoint),
        ).fetchone():
            raise PermissionError("expected the enrolled endpoint relay")
        if args.history:
            stream.history = resources.enter_context(
                closing(
                    History(
                        args.history, args.history_key, stream.tenant, stream.endpoint
                    )
                )
            )
        app = Server(args.state, args.port, args.cert, args.key, args.ca)
        listen(resources, app, stream)
        relay = Relay(
            "127.0.0.1",
            app.server_port,
            args.server_ca or args.ca,
            args.relay_cert,
            args.relay_key,
        )
        if args.socket:
            private_listener(resources, args.socket, stream)

        def acknowledge(frame):
            relay.heartbeat(stream.tenant, stream.endpoint, frame)
            return next(
                r
                for r in inventory(db, stream.tenant, time.time())
                if r["id"] == stream.endpoint and r["retired"] is None
            )

        try:
            stream.consume(source, acknowledge)
        except Exception:
            # Close the pipe immediately so the supervisor cannot block writing
            # while operators inspect the last confirmed rows.
            source.close()
            print(
                "Activity interrupted. Capture continuity unknown.",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(args.linger)
            raise
        print(
            "Completed",
            stream.completed,
            "sessions,",
            stream.snapshot()["total"],
            "events",
            flush=True,
        )
        time.sleep(args.linger)


def stop(*_):
    raise SystemExit(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("state", "cert", "key", "ca", "relay-cert", "relay-key"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("tenant", "endpoint"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--port", type=int, default=9444)
    parser.add_argument(
        "--server-ca", type=Path, help="Server trust bundle if different from client CA"
    )
    parser.add_argument("--socket", type=Path)
    parser.add_argument(
        "--history", type=Path, help="Dedicated single-writer private directory"
    )
    parser.add_argument(
        "--history-key",
        type=Path,
        help="Dedicated 32-byte owner-only key outside history directory",
    )
    parser.add_argument("--sessions", type=int, default=30)
    parser.add_argument("--linger", type=int, default=0)
    args = parser.parse_args()
    if bool(args.history) != bool(args.history_key):
        parser.error("history and history key must be provided together")
    if os.geteuid() == 0 or not stat.S_ISFIFO(os.fstat(0).st_mode):
        parser.error("run unprivileged with a dedicated input pipe")
    if not 1 <= args.sessions <= 30 or not 0 <= args.linger <= 300:
        parser.error("invalid lab limits")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, stop)
    run(args, sys.stdin.buffer)


if __name__ == "__main__":
    main()
