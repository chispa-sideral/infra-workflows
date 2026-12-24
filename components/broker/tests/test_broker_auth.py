"""Token verification: which tokens become a Principal, and how signing keys are selected."""

import base64
import json
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from infra_broker import auth
from infra_broker.transport import Denied

ISSUER = "https://issuer.example"
NOW = 1_800_000_000
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)
WEAK = rsa.generate_private_key(public_exponent=65537, key_size=1024)


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk(key, kid, **extra):
    numbers = key.public_key().public_numbers()
    encode = lambda number: b64url(number.to_bytes((number.bit_length() + 7) // 8))  # noqa: E731
    return {"kty": "RSA", "kid": kid, "n": encode(numbers.n), "e": encode(numbers.e)} | extra


def claims(**changes):
    base = {"iss": ISSUER, "aud": "broker", "sub": "repo:tenant/project", "iat": NOW, "nbf": NOW, "exp": NOW + 300}
    return {name: value for name, value in (base | changes).items() if value is not None}


def token(payload=None, key=KEY, header=None, payload_json=None):
    header = {"alg": "RS256", "kid": "current"} if header is None else header
    body = payload_json if payload_json is not None else json.dumps(claims() if payload is None else payload)
    unsigned = b64url(json.dumps(header).encode()) + "." + b64url(body.encode())
    return unsigned + "." + b64url(key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256()))


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.documents = [{"keys": [jwk(KEY, "current")]}]
        self.fetches = 0
        self.issuer = auth.Issuer(ISSUER + "/jwks", "broker")
        patcher = patch.object(auth, "fetch", side_effect=self.fetch)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fetch(self, method, url):
        self.assertEqual((method, url), ("GET", ISSUER + "/jwks"))
        self.fetches += 1
        document = self.documents[min(self.fetches, len(self.documents)) - 1]
        return (200, json.dumps(document).encode()) if document is not None else (503, b"")

    def verify(self, value, now=NOW):
        return auth.verify(value, {ISSUER: self.issuer}, now)

    def test_valid_token_becomes_a_principal_with_its_claims(self):
        principal = self.verify(token())
        self.assertEqual((principal.issuer, principal.subject), (ISSUER, "repo:tenant/project"))
        self.assertEqual(principal.claims, claims())

    def test_only_rs256_signed_by_the_registered_issuer_key_is_accepted(self):
        unsigned = token().rsplit(".", 1)[0] + "."
        for name, value in {
            "another key": token(key=OTHER),
            "no signature": unsigned,
            "alg none": token(header={"alg": "none", "kid": "current"}),
            "alg hs256": token(header={"alg": "HS256", "kid": "current"}),
            "no kid": token(header={"alg": "RS256"}),
            "empty kid": token(header={"alg": "RS256", "kid": ""}),
            "embedded key": token(key=OTHER, header={"alg": "RS256", "kid": "x", "jwk": jwk(OTHER, "x")}),
            "critical extension": token(header={"alg": "RS256", "kid": "current", "crit": ["exp"]}),
            "two segments": token().rsplit(".", 1)[0],
            "four segments": token() + ".AAAA",
            "padded": token().replace(".", "=.", 1),
            "oversized": token({**claims(), "pad": "a" * auth.MAX_TOKEN}),
            "not text": None,
        }.items():
            with self.subTest(name), self.assertRaises(Denied) as denied:
                self.verify(value)
            self.assertEqual((denied.exception.status, denied.exception.category), (401, "invalid_token"))

    def test_unregistered_issuer_is_refused_before_any_key_is_fetched(self):
        with self.assertRaises(Denied):
            self.verify(token(claims(iss="https://other.example")))
        self.assertEqual(self.fetches, 0)

    def test_claims_must_be_exact(self):
        duplicate = json.dumps(claims())[:-1] + ', "aud": "broker"}'
        for name, value in {
            "other audience": token(claims(aud="other")),
            "audience list": token(claims(aud=["broker"])),
            "missing subject": token(claims(sub=None)),
            "empty subject": token(claims(sub="")),
            "expired": token(claims(iat=NOW - 600, nbf=NOW - 600, exp=NOW - auth.LEEWAY)),
            "not yet valid": token(claims(nbf=NOW + auth.LEEWAY + 1)),
            "issued in the future": token(claims(iat=NOW + auth.LEEWAY + 1, exp=NOW + 400)),
            "too long lived": token(claims(exp=NOW + auth.MAX_LIFETIME + 1)),
            "expires before issue": token(claims(iat=NOW + 10, exp=NOW + 5)),
            "text expiry": token(claims(exp=str(NOW + 300))),
            "float expiry": token(claims(exp=NOW + 300.0)),
            "boolean issue time": token(claims(iat=True)),
            "missing not-before": token(claims(nbf=None)),
            "duplicate member": token(payload_json=duplicate),
            "array payload": token(payload_json="[]"),
        }.items():
            with self.subTest(name), self.assertRaises(Denied):
                self.verify(value)
        self.verify(token(claims(exp=NOW + 300)), now=NOW + 300 + auth.LEEWAY - 1)

    def test_unusable_published_keys_are_ignored(self):
        for name, published in {
            "short modulus": jwk(WEAK, "current"),
            "encryption use": jwk(KEY, "current", use="enc"),
            "other algorithm": jwk(KEY, "current", alg="PS256"),
            "not rsa": jwk(KEY, "current") | {"kty": "EC"},
        }.items():
            with self.subTest(name):
                self.assertEqual(auth.signing_keys({"keys": [published, jwk(OTHER, "other")]}).keys(), {"other"})
        self.assertEqual(auth.signing_keys({"keys": [jwk(KEY, "same"), jwk(OTHER, "same")]}), {})

    def test_unknown_kid_refetches_at_most_once_per_interval(self):
        self.documents = [{"keys": [jwk(OTHER, "old")]}, None, {"keys": [jwk(KEY, "current")]}]
        with self.assertRaises(Denied):
            self.verify(token())
        with self.assertRaises(Denied):
            self.verify(token(), now=NOW + auth.REFETCH_INTERVAL - 1)
        self.assertEqual(self.fetches, 1)
        # The failed refetch still counts against the interval and keeps the keys already held.
        with self.assertRaises(Denied):
            self.verify(token(), now=NOW + auth.REFETCH_INTERVAL)
        with self.assertRaises(Denied):
            self.verify(token(), now=NOW + auth.REFETCH_INTERVAL + 1)
        self.assertEqual(self.fetches, 2)
        self.verify(token(claims(iat=NOW + 120, nbf=NOW + 120, exp=NOW + 420)), now=NOW + 2 * auth.REFETCH_INTERVAL)
        self.assertEqual(self.fetches, 3)

    def test_expired_keys_that_cannot_be_refreshed_deny(self):
        self.documents = [{"keys": [jwk(KEY, "current")]}, None]
        self.verify(token())
        later = NOW + auth.JWKS_TTL
        with self.assertRaises(Denied) as denied:
            self.verify(token(claims(iat=later, nbf=later, exp=later + 300)), now=later)
        self.assertEqual((denied.exception.status, denied.exception.category), (503, "keys_unavailable"))
