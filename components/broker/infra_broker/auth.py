"""Verify an OIDC JWT against a registered issuer and normalize it to a `Principal`.

Policy code only ever sees a `Principal`; another issuer is added by registering it.
"""

import base64
import binascii
from dataclasses import dataclass
import re
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .transport import Denied, fetch, json_object

GITHUB_ACTIONS = "https://token.actions.githubusercontent.com"
GITHUB_ACTIONS_JWKS = GITHUB_ACTIONS + "/.well-known/jwks"
SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
MAX_TOKEN = 16384
LEEWAY = 30
MAX_LIFETIME = 900
JWKS_TTL = 3600
REFETCH_INTERVAL = 60


@dataclass(frozen=True)
class Principal:
    issuer: str
    subject: str
    claims: dict


def invalid():
    return Denied(401, "invalid_token")


def decode(segment):
    if not isinstance(segment, str) or not SEGMENT.fullmatch(segment):
        raise invalid()
    try:
        return base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise invalid() from None


def signing_keys(document):
    """RS256 verification keys by `kid`; a `kid` listed twice is dropped as ambiguous."""
    keys, ambiguous = {}, set()
    for jwk in document.get("keys", []) if isinstance(document.get("keys"), list) else []:
        kid = jwk.get("kid") if isinstance(jwk, dict) else None
        if (
            not isinstance(kid, str)
            or not kid
            or jwk.get("kty") != "RSA"
            or jwk.get("use", "sig") != "sig"
            or jwk.get("alg", "RS256") != "RS256"
        ):
            continue
        try:
            numbers = rsa.RSAPublicNumbers(int.from_bytes(decode(jwk.get("e"))), int.from_bytes(decode(jwk.get("n"))))
            key = numbers.public_key()
        except (Denied, ValueError):
            continue
        if key.key_size < 2048:
            continue
        if kid in keys:
            ambiguous.add(kid)
        keys[kid] = key
    return {kid: key for kid, key in keys.items() if kid not in ambiguous}


class Issuer:
    """A registered issuer: where its keys are and which audience its tokens must name."""

    def __init__(self, jwks_url, audience):
        self.jwks_url, self.audience = jwks_url, audience
        self._keys, self._loaded, self._attempted = {}, None, None
        self._lock = threading.Lock()

    def key(self, kid, now):
        with self._lock:
            stale = self._loaded is None or now - self._loaded >= JWKS_TTL
            due = self._attempted is None or now - self._attempted >= REFETCH_INTERVAL
            # One fetch per interval, whether it is for an expired cache or an unknown `kid`,
            # and whether or not the previous one succeeded.
            if (stale or kid not in self._keys) and due:
                self._attempted = now
                status, body = fetch("GET", self.jwks_url)
                keys = signing_keys(json_object(body) or {}) if status == 200 else {}
                if keys:
                    self._keys, self._loaded = keys, now
            if self._loaded is None or now - self._loaded >= JWKS_TTL:
                raise Denied(503, "keys_unavailable")
            if kid not in self._keys:
                raise invalid()
            return self._keys[kid]


def timestamp(claims, name):
    value = claims.get(name)
    if type(value) is not int:
        raise invalid()
    return value


def verify(token, issuers, now=None):
    """Return the token's `Principal`, or raise `Denied`. `issuers` maps issuer URL to `Issuer`."""
    now = time.time() if now is None else now
    if not isinstance(token, str) or not 0 < len(token) <= MAX_TOKEN:
        raise invalid()
    parts = token.split(".")
    if len(parts) != 3:
        raise invalid()
    header, claims, signature = json_object(decode(parts[0])), json_object(decode(parts[1])), decode(parts[2])
    # No critical header extension is understood, so a token that requires one is refused.
    if header is None or claims is None or header.get("alg") != "RS256" or "crit" in header:
        raise invalid()
    kid, name = header.get("kid"), claims.get("iss")
    issuer = issuers.get(name) if isinstance(name, str) else None
    if issuer is None or not isinstance(kid, str) or not kid:
        raise invalid()
    try:
        issuer.key(kid, now).verify(
            signature, (parts[0] + "." + parts[1]).encode("ascii"), padding.PKCS1v15(), hashes.SHA256()
        )
    except InvalidSignature:
        raise invalid() from None
    audience, subject = claims.get("aud"), claims.get("sub")
    issued, starts, expires = (timestamp(claims, name) for name in ("iat", "nbf", "exp"))
    if (
        not isinstance(audience, str)
        or audience != issuer.audience
        or not isinstance(subject, str)
        or not subject
        or not issued <= expires <= issued + MAX_LIFETIME
        or expires <= now - LEEWAY
        or starts > now + LEEWAY
        or issued > now + LEEWAY
    ):
        raise invalid()
    return Principal(name, subject, claims)
