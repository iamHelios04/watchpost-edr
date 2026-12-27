"""Bounded, memory-only process context for an SSH-private Linux lab view."""

from collections import OrderedDict, deque
from datetime import UTC, datetime
from uuid import UUID

KINDS = {
    "process.exec",
    "process.create",
    "process.exit",
    "file.open",
    "file.read",
    "file.write",
    "network.connect",
    "network.connect_result",
}
COMMANDS = {"/usr/bin/date": "-u", "/usr/bin/uname": "-r", "/usr/bin/id": "-u"}
TEXT = {
    "source",
    "name",
    "exec_filename",
    "user",
    "group",
    "family",
    "peer_address",
    "access",
}
NUMBERS = {
    "pid",
    "ppid",
    "uid",
    "gid",
    "code",
    "signal",
    "device_major",
    "device_minor",
    "peer_port",
    "linux_errno",
}
DECIMALS = {"ns", "cgroup_id", "inode"}
IDENTITIES = {"entity_id", "parent_entity_id"}
LIMIT = 500


def validate(row):
    """Reject unexpected fields, including raw argv, before admission."""
    if not isinstance(row, dict) or row["type"] not in KINDS:
        raise ValueError("unsupported view event")
    if row["outcome"] not in ("success", "observed", "failure", "unknown", "pending"):
        raise ValueError("outcome")
    for field in ("event_id", "session_id"):
        if str(UUID(row[field], version=4)) != row[field]:
            raise ValueError("identity")
    if not row["pid"] or not row["source"] or not row["ns"]:
        raise ValueError("incomplete event")
    if (
        not row["observed_at"].endswith("Z")
        or datetime.fromisoformat(row["observed_at"]).tzinfo != UTC
    ):
        raise ValueError("UTC observation required")
    for key, value in row.items():
        if key in TEXT:
            if (
                not isinstance(value, str)
                or len(value) > 512
                or not value.isprintable()
            ):
                raise ValueError("unsafe text")
        elif key in NUMBERS:
            if type(value) is not int or not 0 <= value < 2**32:
                raise ValueError("invalid integer")
        elif key in DECIMALS:
            if (
                not isinstance(value, str)
                or not value.isascii()
                or not value.isdecimal()
                or len(value) > 20
                or int(value) >= 2**64
            ):
                raise ValueError("invalid counter")
        elif key in IDENTITIES:
            if (
                not isinstance(value, str)
                or len(value) != 64
                or any(c not in "0123456789abcdef" for c in value)
            ):
                raise ValueError("invalid lifetime")
        elif key not in {"observed_at", "event_id", "session_id", "type", "outcome"}:
            raise ValueError("unknown field")


class Feed:
    def __init__(self):
        self.rows = deque(maxlen=LIMIT)
        self.images = OrderedDict()
        self.examples = {}
        self.witness = None
        self.total = 0
        self.session = None

    def start(self, session):
        self.session = session
        self.images.clear()
        self.witness = None

    def fixture(self, report):
        # Trusted fixture supplies expected arguments and monotonic bounds. Never
        # display its input as a command or assign an argv using PID alone.
        if (
            self.witness
            or not isinstance(report, dict)
            or len(report["runs"]) != len(COMMANDS)
            or {r[1] for r in report["runs"]} != set(COMMANDS)
            or not isinstance(report["inode"], str)
            or not report["inode"].isdecimal()
            or type(report["pid"]) is not int
            or not 0 < report["pid"] < 2**32
            or type(report["port"]) is not int
            or not 0 < report["port"] < 65536
        ):
            raise ValueError("unexpected exercise")
        for pid, path, arg, lo, hi in report["runs"]:
            if (
                arg != COMMANDS[path]
                or any(type(n) is not int for n in (pid, lo, hi))
                or not 0 < pid < 2**32
                or not 0 < lo <= hi < 2**64
                or hi - lo > 5_000_000_000
            ):
                raise ValueError("unconfirmed command")
        if not self.session:
            raise ValueError("unexpected workload")
        self.witness = report
        for row in reversed(self.rows):
            if row["session_id"] == self.session:
                self._match(row)

    def _match(self, row):
        w = self.witness
        if not w:
            return
        kind = row["type"]
        if kind == "process.exec" and row.get("ppid") == w["pid"]:
            path = row.get("exec_filename")
            for pid, exe, arg, lo, hi in w["runs"]:
                if (
                    path in COMMANDS
                    and path == exe
                    and COMMANDS[path] == arg
                    and row["pid"] == pid
                    and lo <= int(row["ns"]) <= hi
                ):
                    row["fixture_command"] = path + " " + COMMANDS[path]
                    self.examples[path] = row
        if row["pid"] == w["pid"] and row.get("cgroup_id"):
            if kind.startswith("file.") and row.get("inode") == w["inode"]:
                self.examples.setdefault(kind, row)
            if (
                kind == "network.connect"
                and row.get("peer_address") == "127.0.0.1"
                and row.get("peer_port") == w["port"]
            ):
                self.examples[kind] = row

    def add(self, event, history=None):
        validate(event)
        if event["session_id"] != self.session:
            raise ValueError("wrong session")
        row = dict(event)
        lifetime = row.get("entity_id")
        # Enrich only from previously seen, time-ordered events with an exact
        # lifetime match. Never bind a process by a recycled PID.
        image = self.images.get(lifetime)
        if (
            image
            and image["type"] == "process.exec"
            and image["pid"] == row["pid"]
            and int(image["ns"]) <= int(row["ns"])
            and row["type"] not in ("process.create", "process.exec")
        ):
            row["last_exec"] = {
                k: image[k]
                for k in (
                    "name",
                    "exec_filename",
                    "ppid",
                    "uid",
                    "gid",
                    "user",
                    "group",
                    "observed_at",
                    "parent_entity_id",
                )
                if k in image
            }
        cursor = (
            row if "parent_entity_id" in row else image if "last_exec" in row else None
        )
        parents = []
        seen = {lifetime}
        while (
            cursor and len(parents) < 8 and cursor.get("parent_entity_id") not in seen
        ):
            key = cursor.get("parent_entity_id")
            if not key:
                break
            seen.add(key)
            parent = self.images.get(key)
            if (
                not parent
                or int(parent["ns"]) > int(cursor["ns"])
                or parent["pid"] != cursor.get("ppid")
            ):
                break
            parents.append(
                {
                    k: parent[k]
                    for k in ("pid", "name", "entity_id", "observed_at")
                    if k in parent
                }
            )
            cursor = parent
        if parents:
            row["ancestors"] = parents
        if history is not None:
            history.append(event, row)
        if (
            lifetime
            and row["type"] in ("process.create", "process.exec")
            and (not image or int(image["ns"]) <= int(row["ns"]))
        ):
            self.images[lifetime] = event
            self.images.move_to_end(lifetime)
            if len(self.images) > LIMIT:
                self.images.popitem(last=False)
        self._match(row)
        self.rows.appendleft(row)
        self.total += 1

    def snapshot(self):
        return {
            "events": list(self.rows),
            "examples": list(self.examples.values()),
            "total": self.total,
            "evicted": self.total - len(self.rows),
        }
