#!/usr/bin/env python3
"""Verify the offline managed identity CLI with an ephemeral operator CA."""

import json
import pathlib
import subprocess
import sys
import tempfile
import time


def main(binary):
    identity = "spiffe://helios.lab/1f7d4b67-091d-4026-a4fc-d481230b45ad"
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
        state = directory / "active-identity.pem"
        signing = [binary, "-identity-ca", ca, "-tls-key", key]
        prior, latest = lab / "prior.crl", lab / "latest.crl"
        issuer_state = lab / "issuer"
        issuer_state.mkdir(mode=0o700)
        publish = [*signing, "-issuer-state", issuer_state]
        prior.write_bytes(subprocess.check_output([*publish, "publish-revocations"], timeout=5))
        assert prior.read_bytes() == (issuer_state / "current.crl").read_bytes()
        renewal = [*base, "-identity-ca", ca, "-identity-crl", prior, "-identity-min-crl", "1"]
        active_before = None
        leaves = []
        for hours in (1, 2):
            if hours == 1:
                csr = subprocess.check_output([*base, "request-identity"], timeout=5)
            else:
                assert not subprocess.check_output([*renewal, "renew-identity"], timeout=5)
                csr = subprocess.check_output([*renewal, "-renew-before", "65m", "renew-identity"], timeout=5)
                assert csr.startswith(b"-----BEGIN CERTIFICATE REQUEST")
                assert state.read_bytes() == active_before
            assert csr == subprocess.check_output([*base, "request-identity"], timeout=5)
            request.write_bytes(csr)
            issuance = [*signing, "-identity-request", request, "-identity-life", f"{hours}h", "-identity-uri"]
            bad = subprocess.run([*issuance, "spiffe://other.lab/endpoint/one", "issue-identity"],
                                 timeout=5, capture_output=True)
            assert bad.returncode == 1 and not bad.stdout
            issued.write_bytes(subprocess.check_output([*issuance, identity, "issue-identity"], timeout=5))
            if hours == 1:
                activate = [*base, "-identity-ca", ca, "-tls-cert", issued, "activate-identity"]
            else:
                activate = [*renewal, "-tls-cert", issued, "renew-identity"]
            subprocess.run(activate, timeout=5, check=True, capture_output=True)
            subprocess.run(activate, timeout=5, check=True, capture_output=True)
            after = state.read_bytes()
            assert after != active_before and state.stat().st_mode & 0o777 == 0o600
            active_before = after
            leaf = lab / f"leaf-{hours}.pem"
            leaf.write_bytes(issued.read_bytes())
            leaves.append(leaf)
        time.sleep(1.05)
        latest.write_bytes(subprocess.check_output(
            [*publish, "-tls-cert", leaves[0], "publish-revocations"], timeout=5))
        assert latest.read_bytes() == (issuer_state / "current.crl").read_bytes()
        assert b"0x02" in subprocess.check_output(
            ["openssl", "crl", "-in", latest, "-noout", "-crlnumber"], timeout=5)
        distribution = lab / "distribution"
        distribution.mkdir(mode=0o700)
        consumer = [binary, "-identity-dir", distribution, "-identity-ca", ca, "-identity-crl"]
        for candidate in (prior, latest, latest):
            subprocess.run([*consumer, candidate, "import-revocations"], check=True, timeout=5)
        stale = subprocess.run([*consumer, prior, "import-revocations"], timeout=5, capture_output=True)
        assert stale.returncode == 1 and (distribution / "current.crl").read_bytes() == latest.read_bytes()
        wrong_issuer = subprocess.run([binary, "-identity-dir", distribution, "-identity-ca", leaves[1],
                                       "-identity-crl", latest, "import-revocations"], timeout=5, capture_output=True)
        assert wrong_issuer.returncode == 1 and (distribution / "current.crl").read_bytes() == latest.read_bytes()
        for index, leaf in enumerate(leaves):
            verified = subprocess.run(["openssl", "verify", "-crl_check", "-CAfile", ca, "-CRLfile", latest, leaf],
                                      capture_output=True, timeout=5)
            assert (verified.returncode == 0) == (index == 1), verified.stderr
            if index == 0:
                assert b"certificate revoked" in verified.stderr
        time.sleep(1.05)
        revoked = lab / "revoked.crl"
        revoked.write_bytes(subprocess.check_output(
            [*publish, "-tls-cert", leaves[1], "publish-revocations"], timeout=5))
        denied = subprocess.run([*base, "-identity-ca", ca, "-identity-crl", revoked, "-identity-min-crl", "3",
                                 "-renew-before", "3h", "renew-identity"], capture_output=True, timeout=5)
        assert denied.returncode == 1 and not denied.stdout and state.read_bytes() == active_before
        print(json.dumps({"due_renewal": True, "revoked_renewal_denied": True, "initial_enrollment": True, "renewal": True, "wrong_trust_domain_denied": True,
                          "revoked_original_denied": True, "renewed_accepted": True, "distribution_rollback_denied": True}))



if __name__ == "__main__":
    main(str(pathlib.Path(sys.argv[1]).resolve()))
