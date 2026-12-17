import argparse
import json
import os
from pathlib import Path
import uuid

from linux_exec import Session, check, resource_sample


def snapshot():
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    uid, euid, suid = os.getresuid()
    gid, egid, sgid = os.getresgid()
    return dict(uid=uid, gid=gid, effective_uid=euid, effective_gid=egid,
                details=dict(saved_uid=suid, saved_gid=sgid, filesystem_uid=int(status["Uid"].split()[3]),
                             filesystem_gid=int(status["Gid"].split()[3]), ambient_caps=str(int(status["CapAmb"], 16)),
                             inheritable_caps=str(int(status["CapInh"], 16)), bounding_caps=str(int(status["CapBnd"], 16))),
                effective_caps=str(int(status["CapEff"], 16)), permitted_caps=str(int(status["CapPrm"], 16)))


def child(scope=None):
    r, w = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(r)
        try:
            if scope is not None:
                (scope / "cgroup.procs").write_text(str(os.getpid()))
            first = snapshot()
            os.setresgid(0, 0, 0)
            os.setresgid(1000, 1000, 1000)
            second = snapshot()
            os.setresuid(1000, 1000, 1000)
            third = snapshot()
            os.write(w, json.dumps([first, second, third]).encode())
        except (OSError, ValueError):
            os._exit(2)
        os._exit(0)
    os.close(w)
    data = os.read(r, 4096)
    os.close(r)
    _, status = os.waitpid(pid, 0)
    check(os.waitstatus_to_exitcode(status) == 0, "credential fixture failed")
    return pid, json.loads(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    args = parser.parse_args()
    scope = Path("/sys/fs/cgroup", "helios-lab-" + str(uuid.uuid4()))
    scope.mkdir()
    try:
        with Session(args.binary, credential_cgroup=scope.name) as session:
            session.ready()
            child()
            pid, states = child(scope)
            check(int(states[0]["effective_caps"]) > int(states[2]["effective_caps"]), "capability drop missing")
            events = lambda: [e for e in session.events if e["type"] == "process.credential_commit"]
            check(session.until(lambda: len(events()) >= 2, 2), "missing credential observations")
            rss = resource_sample(session.proc.pid)[4]
            health, elapsed = session.finish()
            check(len(events()) == 2 and health["state"] == "stopped", "unexpected credential events or loss")
            for e, before, after in zip(events(), states, states[1:]):
                check(e["process"]["pid"] == pid and e["process"]["entity_id"], "wrong process")
                check(e["credentials"] == {"before": before, "next": after}, "wrong credential snapshot")
                check(e["outcome"] == "observed" and e["extensions"]["linux"]["cgroup_id"] == str(scope.stat().st_ino),
                      "wrong outcome or scope")
            print(json.dumps(dict(transitions=2, negative_controls=2, kernel=health["kernel"],
                                  peak_rss_bytes=rss, shutdown_s=round(elapsed, 3))))
    finally:
        scope.rmdir()


if __name__ == "__main__":
    main()
