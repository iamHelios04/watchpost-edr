"""Forward sampled collector health from the supervisor's private health feed."""

import argparse
import json
import sys

from .task_journal import Relay


def main():
    parser = argparse.ArgumentParser()
    for name in ("tenant", "endpoint", "host", "ca", "cert", "private-key"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", type=int, default=9443)
    args = parser.parse_args()
    relay = Relay(args.host, args.port, args.ca, args.cert, args.private_key)
    while True:
        line = sys.stdin.buffer.readline(4097)
        if not line:
            return
        if len(line) > 4096 or not line.endswith(b"\n"):
            raise ValueError("invalid health frame")
        sample = json.loads(line)
        if sample.get("state") == "running" and sample.get("sampled_at"):
            relay.heartbeat(args.tenant, args.endpoint, sample)


if __name__ == "__main__":
    main()
