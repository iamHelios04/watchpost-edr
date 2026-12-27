"""Metadata-only observer for a trusted Codex app-server client."""
import hashlib
import json

REQUESTS = {
    "item/commandExecution/requestApproval": "command",
    "item/fileChange/requestApproval": "file_change",
    "item/permissions/requestApproval": "permissions",
}
DECISIONS = {"accept", "acceptForSession", "decline", "cancel"}


class Permissions:
    """Observe one dedicated thread. The embedding client owns the RPC transport."""

    def __init__(self, scope, publish):
        self.scope = scope
        self.publish = publish
        self.start_id = None
        self.thread = None
        self.pending = {}
        self.sequence = 0

    def emit(self, kind, **fields):
        self.sequence += 1
        if self.sequence > 4096:
            raise ValueError("permission evidence budget exceeded")
        self.publish(dict(version="WP-CODEX-1", scope=self.scope, sequence=self.sequence,
                          kind=kind, **fields))

    def client(self, message):
        if message.get("method") == "thread/start":
            if self.thread is not None or self.start_id is not None or message.get("id") is None:
                raise ValueError("expected a dedicated thread")
            self.start_id = message["id"]
            return
        if "method" in message or message.get("id") not in self.pending:
            return
        kind, request = self.pending.pop(message["id"])
        result = message.get("result") or {}
        value = result.get("decision")
        decision = value if isinstance(value, str) and value in DECISIONS else "unknown"
        if kind == "permissions":
            grants = result.get("permissions")
            decision = "unknown"
            if isinstance(grants, dict):
                decision = "grants_returned" if grants else "no_grants"
        self.emit("decision", operation=kind, request=request, decision=decision)

    def server(self, message):
        if self.start_id is not None and message.get("id") == self.start_id and "method" not in message:
            self.start_id = None
            result = message.get("result") or {}
            self.thread = (result.get("thread") or {}).get("id")
            if not self.thread:
                raise ValueError("thread start failed")
            policy = result.get("approvalPolicy")
            if policy not in ("untrusted", "on-failure", "on-request", "never"):
                policy = "unknown"
            sandbox = (result.get("sandbox") or {}).get("type")
            if sandbox not in ("readOnly", "workspaceWrite", "dangerFullAccess", "externalSandbox"):
                sandbox = "unknown"
            self.emit("thread_start", approval_policy=policy, sandbox=sandbox)
            return
        operation = REQUESTS.get(message.get("method"))
        if not operation:
            return
        params = message.get("params") or {}
        if not self.thread or params.get("threadId") != self.thread:
            raise ValueError("approval outside monitored thread")
        rpc = message.get("id")
        if type(rpc) not in (str, int) or len(str(rpc)) > 128 or rpc in self.pending or len(self.pending) >= 128:
            raise ValueError("ambiguous or excessive approval requests")
        request = hashlib.sha256(json.dumps([self.thread, rpc, self.sequence]).encode()).hexdigest()
        self.pending[rpc] = (operation, request)
        self.emit("request", operation=operation, request=request)

    def finish(self):
        self.emit("closed", unresolved=len(self.pending), thread_observed=self.thread is not None)
