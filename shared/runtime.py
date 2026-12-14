"""Bootstrap credentials and derived keys from the workflow `INFRA_BOOTSTRAP` secret."""

import base64
from dataclasses import dataclass
import hashlib
import hmac
import json
import re

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .contracts import require

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = {char: index for index, char in enumerate(BECH32_CHARSET)}
REPO_PATTERN = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+")
APP_ID_PATTERN = re.compile(r"(?:[1-9][0-9]{0,19}|Iv[0-9A-Za-z]{6,64})")
AGE_SECRET_PATTERN = re.compile(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}")
AGE_RECIPIENT_PATTERN = re.compile(r"age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}")
BOOTSTRAP_FIELDS = {"state_repository", "state_age_key", "app_id", "app_private_key"}


def _bech32_polymod(values):
    generators = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for value in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ value
        for bit in range(5):
            if (top >> bit) & 1:
                chk ^= generators[bit]
    return chk


def _bech32_hrp_expand(hrp):
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def _convert_bits(data, from_bits, to_bits, pad):
    acc, bits, result = 0, 0, []
    maxv = (1 << to_bits) - 1
    for value in data:
        require(0 <= value < (1 << from_bits), "invalid Bech32 bit group")
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & maxv)
    if pad:
        if bits:
            result.append((acc << (to_bits - bits)) & maxv)
    else:
        require(bits < from_bits and not ((acc << (to_bits - bits)) & maxv), "invalid Bech32 padding")
    return bytes(result)


def decode_age_secret(key):
    """Verify Bech32 checksum of an age secret key and return its 32-byte X25519 scalar."""
    require(isinstance(key, str) and AGE_SECRET_PATTERN.fullmatch(key.strip()), "invalid state age identity")
    lower = key.strip().lower()
    hrp, data_part = lower.rsplit("1", 1)
    require(hrp == "age-secret-key-", "invalid state age identity")
    values = [BECH32_MAP[char] for char in data_part]
    require(_bech32_polymod(_bech32_hrp_expand(hrp) + values) == 1, "invalid state age identity checksum")
    scalar = _convert_bits(values[:-6], 5, 8, pad=False)
    require(len(scalar) == 32, "invalid state age identity length")
    return scalar


def encode_age_recipient(public_bytes):
    require(isinstance(public_bytes, bytes) and len(public_bytes) == 32, "invalid X25519 public key")
    hrp = "age"
    data = list(_convert_bits(public_bytes, 8, 5, pad=True))
    checksum = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ 1
    combined = data + [(checksum >> 5 * (5 - i)) & 31 for i in range(6)]
    recipient = hrp + "1" + "".join(BECH32_CHARSET[val] for val in combined)
    require(AGE_RECIPIENT_PATTERN.fullmatch(recipient), "invalid derived age recipient")
    return recipient


def derive_age_recipient(secret_key):
    """Derive the `age1...` public recipient from an `AGE-SECRET-KEY-1...` identity."""
    scalar = decode_age_secret(secret_key)
    public = X25519PrivateKey.from_private_bytes(scalar).public_key().public_bytes_raw()
    return encode_age_recipient(public)


def derive_saved_plans_master(secret_key):
    """Derive a 32-byte base64 saved-plan master key from the age identity scalar via HKDF-SHA256."""
    scalar = decode_age_secret(secret_key)
    prk = hmac.new(b"\0" * 32, scalar, hashlib.sha256).digest()
    okm = hmac.new(prk, b"infra-workflows saved-plan master v1\x01", hashlib.sha256).digest()
    return base64.b64encode(okm).decode()


def valid_repository(value):
    return isinstance(value, str) and bool(REPO_PATTERN.fullmatch(value)) and value.split("/", 1)[1] not in {".", ".."}


@dataclass(frozen=True)
class Bootstrap:
    state_repository: str
    state_age_key: str
    app_id: str
    app_private_key: str
    state_age_recipient: str
    saved_plans_master: str


def bootstrap(env):
    """Parse and validate `INFRA_BOOTSTRAP` JSON secret."""
    raw = env.get("INFRA_BOOTSTRAP", "")
    require(isinstance(raw, str) and 0 < len(raw.encode()) <= 32768, "bootstrap secret missing or oversized")
    try:
        data = json.loads(raw)
    except ValueError:
        require(False, "bootstrap secret must be valid JSON")
    require(isinstance(data, dict) and set(data) == BOOTSTRAP_FIELDS, "bootstrap secret fields invalid")
    state_repository = data["state_repository"]
    require(valid_repository(state_repository), "invalid bootstrap state_repository")
    state_age_key = data["state_age_key"].strip() if isinstance(data["state_age_key"], str) else ""
    recipient = derive_age_recipient(state_age_key)
    saved_plans_master = derive_saved_plans_master(state_age_key)
    app_id = (
        str(data["app_id"]).strip()
        if isinstance(data["app_id"], (str, int)) and type(data["app_id"]) is not bool
        else ""
    )
    require(APP_ID_PATTERN.fullmatch(app_id), "invalid bootstrap app_id")
    app_private_key = data["app_private_key"]
    require(
        isinstance(app_private_key, str)
        and "BEGIN" in app_private_key
        and "PRIVATE KEY" in app_private_key
        and 64 <= len(app_private_key) <= 16384,
        "invalid bootstrap app_private_key",
    )
    return Bootstrap(
        state_repository=state_repository,
        state_age_key=state_age_key,
        app_id=app_id,
        app_private_key=app_private_key,
        state_age_recipient=recipient,
        saved_plans_master=saved_plans_master,
    )
