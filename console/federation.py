"""OIDC authorization-code flow for pre-enrolled, certificate-bound operators."""

import base64
import hashlib
import http.client
import secrets
import ssl
import threading
import time
from urllib.parse import urlencode, urlsplit

from .store import parse, text


def https(value):
    url = urlsplit(text(value, 1024))
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.fragment
        or url.query
    ):
        raise ValueError("expected an absolute HTTPS URL without query or credentials")
    return url


class Provider:
    def __init__(self, config):
        import jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        self.jwt = jwt
        self.issuer = config["issuer"]
        https(self.issuer)
        self.authorization = https(config["authorization_endpoint"]).geturl()
        self.token = https(config["token_endpoint"])
        self.client = text(config["client_id"], 256)
        self.context = ssl.create_default_context(cafile=config.get("ca"))
        self.key = serialization.load_pem_public_key(config["public_key"].encode())
        if not isinstance(self.key, rsa.RSAPublicKey) or self.key.key_size < 2048:
            raise ValueError("expected a pinned RSA signing key")
        self.pending = {}
        self.lock = threading.Lock()

    def begin(self, pin, redirect):
        state, nonce, verifier = [secrets.token_urlsafe(32) for _ in range(3)]
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
        with self.lock:
            now = time.monotonic()
            self.pending = {s: data for s, data in self.pending.items() if data[0] > now}
            if len(self.pending) >= 256:
                raise PermissionError
            self.pending[state] = (now + 180, pin, nonce, verifier, redirect)
        return (
            self.authorization
            + "?"
            + urlencode(
                {
                    "response_type": "code",
                    "scope": "openid",
                    "client_id": self.client,
                    "redirect_uri": redirect,
                    "state": state,
                    "nonce": nonce,
                    "code_challenge_method": "S256",
                    "code_challenge": challenge,
                }
            )
        )

    def complete(self, pin, subject, state, code):
        with self.lock:
            attempt = self.pending.pop(state, None)
        if not attempt or attempt[0] <= time.monotonic() or attempt[1] != pin:
            raise PermissionError
        _, _, nonce, verifier, redirect = attempt
        body = urlencode(
            {
                "grant_type": "authorization_code",
                "code": text(code, 2048),
                "client_id": self.client,
                "code_verifier": verifier,
                "redirect_uri": redirect,
            }
        )
        conn = http.client.HTTPSConnection(
            self.token.hostname, self.token.port, context=self.context, timeout=5
        )
        try:
            conn.request(
                "POST",
                self.token.path or "/",
                body,
                {"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = conn.getresponse()
            raw = response.read(65537)
            if response.status != 200 or len(raw) > 65536:
                raise PermissionError
            encoded = parse(raw)["id_token"]
            claims = self.jwt.decode(
                encoded,
                self.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.client,
                options={"require": ["iss", "aud", "exp", "iat", "nonce", "sub"]},
            )
            if (
                claims["iss"] != self.issuer
                or claims["sub"] != subject
                or claims["nonce"] != nonce
                or claims["aud"] not in (self.client, [self.client])
                or claims.get("azp", self.client) != self.client
                or type(claims["iat"]) is not int
                or type(claims["exp"]) is not int
                or claims["iat"] < time.time() - 300
                or claims["iat"] > time.time()
            ):
                raise PermissionError
            return claims["exp"]
        except (
            self.jwt.PyJWTError,
            http.client.HTTPException,
            OSError,
            ValueError,
            TypeError,
            KeyError,
        ):
            raise PermissionError from None
        finally:
            conn.close()
