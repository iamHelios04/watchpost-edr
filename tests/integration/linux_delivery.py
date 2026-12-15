import argparse
import json

from linux_exec import Session, TRUE, check, launch


def main():
    p = argparse.ArgumentParser()
    p.add_argument("binary")
    args = p.parse_args()
    with Session(args.binary, delivery=True) as session:
        session.ready()
        children = [launch(TRUE) for _ in range(4)]
        for sample in children:
            check(sample[1] == 0 and not sample[2], "exec control failed")
            session.wait_pid(sample[0])
        check(session.until(lambda: any(h.get("sampled_at") for h in session.health), 3), "no health sample")
        beat = next(h for h in session.health if h.get("sampled_at"))
        check(beat["platform"] == "linux/amd64" and beat["profiles"] == ["process.exec"],
              "incorrect capability report")
        check(beat["kernel"]["hits"] >= 4 and beat["counts"]["written"] >= 4 and not beat["reconciled"],
              "invalid running counters")
        final, elapsed = session.finish()
        check(final["state"] == "stopped" and final["counts"].get("abandoned", 0) == 0,
              "drain and queue counts differ")
        print(json.dumps(dict(events=4, heartbeat=True, kernel=final["kernel"], shutdown_s=round(elapsed, 3))))


if __name__ == "__main__":
    main()
