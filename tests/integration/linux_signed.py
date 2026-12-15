"""Exercise signed configuration at the native CLI boundary."""
import base64
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time

from linux_exec import CAPS, TRUE, check, launch


def signed_material(endpoint):
    with tempfile.TemporaryDirectory(prefix="helios-config-") as name:
        root = Path(name)
        key = root / "fixture.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", key], check=True, timeout=4)
        public = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=4)
        check(public.startswith(bytes.fromhex("302a300506032b6570032100")), "unexpected public key format")
        now = int(time.time())
        payload = json.dumps(dict(version=1, endpoint=endpoint, audience="linux/amd64", sequence=3,
                                  not_before=now-1, expires=now+30, duration_seconds=8, ring_bytes=4096),
                             separators=(",", ":")).encode()
        framed = root / "payload"
        framed.write_bytes(b"HELIOS lab collector config v1\0" + payload)
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key,
                                              "-in", framed], timeout=4)
        data = dict(payload=base64.b64encode(payload).decode(), signature=base64.b64encode(signature).decode())
        return json.dumps(data, separators=(",", ":")).encode(), public[-32:]


def start(binary, endpoint, data, key, sequence):
    def pipe(content):
        read, write = os.pipe()
        os.write(write, content)
        os.close(write)
        return read

    config_fd, key_fd = pipe(data), pipe(key)
    try:
        return subprocess.Popen(["setpriv", "--no-new-privs", "--bounding-set=" + CAPS, binary,
                                 "-endpoint-id", endpoint, "-signed-config-fd", str(config_fd),
                                 "-config-key-fd", str(key_fd), "-config-min-sequence", str(sequence)],
                                pass_fds=(config_fd,key_fd), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    finally:
        os.close(config_fd)
        os.close(key_fd)


def main():
    binary = sys.argv[1]
    endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
    data, key = signed_material(endpoint)
    for sequence, expected in ((4, False), (3, True)):
        with start(binary, endpoint, data, key, sequence) as proc:
            try:
                check(select.select([proc.stderr], [], [], 4)[0], "missing signed startup status")
                status = json.loads(proc.stderr.readline())
                if not expected:
                    out, _ = proc.communicate(timeout=4)
                    check(proc.returncode == 2 and status["stage"] == "signed_configuration" and not out,
                          "signed configuration below sequence floor was accepted")
                    continue
                check(status["state"] == "running", "signed scope did not start")
                sample = launch(TRUE)
                check(sample[1] == 0 and not sample[2], "exec control failed")
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=5)
                final = json.loads(err.splitlines()[-1])
                check(proc.returncode == 0 and final["reconciled"] and final["state"] == "stopped", "signed session accounting failed")
                matched = [e for e in map(json.loads,out.splitlines()) if e["process"]["pid"] == sample[0]]
                check(len(matched) == 1 and matched[0]["host"]["endpoint_id"] == endpoint,
                      "signed session did not deliver expected event")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.communicate(timeout=4)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.communicate(timeout=2)
    print(json.dumps(dict(signed_session=True, sequence_floor=True, matched_exec=1)))


if __name__ == "__main__":
    main()
