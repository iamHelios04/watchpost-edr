"""Exercise offline operator authorization via the real CLI without BPF."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid


def run(binary, directory):
    endpoint = str(uuid.uuid4())

    def keypair(name):
        path = directory / name
        subprocess.run(["openssl", "genpkey", "-algorithm", "Ed25519", "-out", path],
                       check=True, timeout=5)
        public = subprocess.check_output(["openssl", "pkey", "-in", path, "-pubout",
                                          "-outform", "DER"], timeout=5)
        if len(public) != 44 or not public.startswith(bytes.fromhex("302a300506032b6570032100")):
            raise ValueError("invalid Ed25519 public key")
        return path, public[-32:]

    root, public = keypair("root")
    first, first_pub = keypair("first")
    _, second_pub = keypair("second")
    state = directory / "state"
    state.mkdir(mode=0o700)
    now = int(time.time())

    def encode(value):
        return base64.b64encode(value).decode("ascii")

    def sign(key, domain, **values):
        body = json.dumps(dict(version=1, endpoint=endpoint, audience="linux/amd64", **values),
                          separators=(",", ":")).encode()
        message = directory / "message"
        message.write_bytes(domain + body)
        signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                                             key, "-in", message], timeout=5)
        return json.dumps(dict(payload=encode(body), signature=encode(signature)),
                          separators=(",", ":")).encode()

    def policy(revision, signer=None):
        options = {} if signer is None else {"signer": encode(signer)}
        return sign(root, b"HELIOS lab configuration authority v1\0", revision=revision,
                    minimum=10, maximum=20, not_before=now-10, expires=now+300, **options)

    def invoke(data, expected, *args):
        descriptors = []
        try:
            for content in (data, public):
                read, write = os.pipe()
                descriptors.append(read)
                with os.fdopen(write, "wb") as output:
                    output.write(content)
            result = subprocess.run([binary, "-endpoint-id", endpoint, "-config-state-dir", state,
                                     "-signed-config-fd", str(descriptors[0]), "-config-key-fd",
                                     str(descriptors[1]), *args], pass_fds=descriptors,
                                    capture_output=True, timeout=5)
            if result.returncode != expected or result.stdout:
                raise RuntimeError("unexpected command result")
            if expected and json.loads(result.stderr)["stage"] != "signed_configuration":
                raise RuntimeError("expected denial before attachment")
        finally:
            for fd in descriptors:
                os.close(fd)

    update = "-install-config-authority"
    original = policy(1, first_pub)
    invoke(original, 0, update)
    invoke(original, 0, update)
    invoke(policy(1, second_pub), 2, update)
    invoke(policy(2, second_pub), 0, update)
    invoke(original, 2, update)
    session = sign(first, b"HELIOS lab collector config v1\0", sequence=10, not_before=now-1,
                   expires=now+60, duration_seconds=5, ring_bytes=4096)
    invoke(session, 2, "-config-min-sequence", "10", "-config-min-authority", "2")
    invoke(policy(3), 0, update)
    invoke(policy(2, second_pub), 2, update)
    invoke(policy(4, first_pub), 2, update, "-process-details")
    print("PASS authority import, retry, conflict, rotation, retired signer, suspension and override denial")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        run(sys.argv[1], Path(temp))
