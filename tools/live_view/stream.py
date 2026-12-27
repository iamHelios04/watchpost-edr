"""One explicitly selected VM, independent of any sample or demo database."""

import time
import uuid
from threading import Lock

from console.store import identifier, parse

from .feed import Feed


class Stream:
    def __init__(self, tenant, endpoint, limit=30):
        self.history = None
        self.tenant = identifier(tenant)
        self.endpoint = identifier(endpoint)
        self.limit = limit
        self.instance = uuid.uuid4().hex
        self._feed = Feed()
        self._lock = Lock()
        self.state = "Waiting for VM"
        self.sessions = self.completed = self.start_count = 0
        self.health = None

    def snapshot(self, cursor=None):
        with self._lock:
            revision = f"{self.instance}-{self._feed.total}-{len(self._feed.examples)}"
            return dict(
                {} if cursor == revision else self._feed.snapshot(),
                cursor=revision,
                retained=self.history.count if self.history is not None else None,
                state=self.state,
                endpoint=self.endpoint,
                now=time.time(),
                sessions=self.sessions,
                limit=self.limit,
                reconciled=self.completed,
                health=self.health,
            )

    def finish(self, state):
        with self._lock:
            self.state = state

    def ingest(self, frame, acknowledge):
        if not isinstance(frame, dict):
            raise TypeError("missing frame")
        if "error" in frame:
            raise ValueError("guest reported a collector error")
        if "event" in frame:
            if set(frame) != {"event"}:
                raise ValueError("bad envelope")
            row = frame["event"]
            with self._lock:
                if self.sessions == self.completed:
                    raise ValueError("event before readiness")
                self._feed.add(row, self.history)
        elif "fixture" in frame:
            with self._lock:
                if self.sessions == self.completed:
                    raise ValueError("unexpected exercise")
                self._feed.fixture(frame["fixture"])
        elif frame.get("ready") is True:
            session = identifier(frame["session_id"])
            with self._lock:
                if (
                    self.sessions != self.completed
                    or self.sessions >= self.limit
                    or frame.get("nonroot") is not True
                    or frame.get("caps_cleared") is not True
                ):
                    raise ValueError("unexpected readiness")
                self._feed.start(session)
                self.sessions += 1
                self.state, self.health = "Waiting for sample", None
        elif frame.get("state") == "running":
            if (
                self.sessions == self.completed
                or frame["session_id"] != self._feed.session
            ):
                raise ValueError("unexpected heartbeat")
            # The TLS round trip must not hold the reader lock.
            sample = acknowledge(frame)
            if (
                sample["id"] != self.endpoint
                or sample["written"] != frame["counts"]["written"]
            ):
                raise ValueError("unconfirmed heartbeat")
            with self._lock:
                self.health = {k: sample[k] for k in ("sampled", "written", "failures")}
                self.state = "Receiving"
        elif frame.get("stopped") is True and frame.get("reconciled") is True:
            with self._lock:
                if (
                    self.sessions == self.completed
                    or type(frame["rows"]) is not int
                    or self._feed.total - self.start_count != frame["rows"]
                ):
                    raise ValueError("unreconciled rows")
                self.start_count = self._feed.total
                self._feed.start(None)
                self.completed += 1
                self.state = (
                    "Ended" if self.completed == self.limit else "Between sessions"
                )
        else:
            raise ValueError("unexpected frame")

    def consume(self, source, acknowledge):
        try:
            while line := source.readline(8193):
                if len(line) > 8192 or not line.endswith(b"\n"):
                    raise ValueError("invalid frame")
                self.ingest(parse(line), acknowledge)
            if self.completed != self.limit or self._feed.session:
                raise ValueError("unexpected end of stream")
        except Exception:
            self.finish("Interrupted")
            raise
