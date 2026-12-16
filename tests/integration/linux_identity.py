#!/usr/bin/env python3
"""Verify the offline managed identity CLI with an ephemeral operator CA."""

import json
import pathlib
import subprocess
import sys
import tempfile


def main(binary):
    identity = "spiffe://helios.lab/endpoint/1f7d4b67-091d-4026-a4fc-d481230b45ad"
    with tempfile.TemporaryDirectory() as work:
        lab = pathlib.Path(work)
        directory = lab / "identity"
        directory.mkdir(mode=0o700)
        ca, key = lab / "ca.pem", lab / "ca.key"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "ed25519", "-noenc", "-subj", "/CN=ephemeral issuer",
            "-days", "4", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", key, "-out", ca,
        ], check=True, capture_output=True, timeout=5)
        base = [binary, "-identity-dir", directory, "-identity-uri", identity]
        request = lab / "request.pem"
        issued = lab / "issued.pem"
        extensions = lab / "extensions"
        state = directory / "active-identity.pem"
        active_before = None
        for days in (1, 2):
            csr = subprocess.check_output([*base, "request-identity"], timeout=5)
            assert csr == subprocess.check_output([*base, "request-identity"], timeout=5)
            request.write_bytes(csr)
            for uri in ("spiffe://other.lab/endpoint/one", identity):
                extensions.write_text(f"subjectAltName=URI:{uri}\nextendedKeyUsage=clientAuth\n"
                                      "keyUsage=digitalSignature\nbasicConstraints=CA:FALSE\n")
                subprocess.run([
                    "openssl", "x509", "-req", "-in", request, "-CA", ca, "-CAkey", key,
                    "-set_serial", str(days), "-days", str(days), "-extfile", extensions, "-out", issued,
                ], check=True, timeout=5, capture_output=True)
                result = subprocess.run([*base, "-identity-ca", ca, "-tls-cert", issued, "activate-identity"],
                                        timeout=5, capture_output=True)
                if uri != identity:
                    assert result.returncode == 1
                    assert (state.read_bytes() if state.exists() else None) == active_before
                else:
                    assert result.returncode == 0 and not result.stdout
                    after = state.read_bytes()
                    assert after != active_before and state.stat().st_mode & 0o777 == 0o600
                    active_before = after
        print(json.dumps({"initial_enrollment": True, "renewal": True, "wrong_trust_domain_denied": True,
                          "pending_key_stable_across_commands": True}))


if __name__ == "__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve()))
