"""Install the pinned SOPS binary in private runner scratch."""

import fcntl
import hashlib
import json
import subprocess
from urllib.request import urlopen

SOPS_ASSET = "https://github.com/getsops/sops/releases/download/v3.13.3/sops-v3.13.3.linux.amd64"
SOPS_SHA256 = "e5bec3346a873ae91d871550f3e698c1aad962aff462a080e40f25fde17fef6b"


def binary(directory):
    """One pinned SOPS binary per workflow scratch area, for state operations."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    executable = directory / "sops"
    with (directory / "sops-download.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if executable.is_file():
            with executable.open("rb") as first:
                if hashlib.file_digest(first, "sha256").hexdigest() != SOPS_SHA256:
                    raise ValueError("cached SOPS package digest differs")
            return executable
        with urlopen(SOPS_ASSET, timeout=60) as response:
            data = response.read(64 * (1 << 20) + 1)
        if hashlib.sha256(data).hexdigest() != SOPS_SHA256:
            raise ValueError("SOPS package digest differs")
        temporary = executable.with_suffix(".download")
        temporary.write_bytes(data)
        temporary.chmod(0o500)
        temporary.replace(executable)
    return executable


def encrypt_recovery(executable, raw, recipients):
    """Encrypt any bytes whole: a recovery snapshot, an export, or a state or plan without its own encryption."""
    from .contracts import require

    result = subprocess.run(
        [
            str(executable),
            "--config",
            "/dev/null",
            "encrypt",
            "--age",
            ",".join(recipients),
            "--input-type",
            "binary",
            "--output-type",
            "json",
            "/dev/stdin",
        ],
        input=raw,
        capture_output=True,
        env={},
        timeout=60,
    )
    require(result.returncode == 0, "could not encrypt state recovery snapshot")
    return result.stdout


def _decrypt(executable, ciphertext, identity, output_type):
    return subprocess.run(
        [
            str(executable),
            "--config",
            "/dev/null",
            "decrypt",
            "--input-type",
            "json",
            "--output-type",
            output_type,
            "/dev/stdin",
        ],
        input=ciphertext,
        capture_output=True,
        env={"SOPS_AGE_KEY": identity},
        timeout=60,
    )


def decrypt_recovery(executable, ciphertext, identity):
    """The exact bytes `encrypt_recovery` was given."""
    from .contracts import require

    result = _decrypt(executable, ciphertext, identity, "binary")
    require(result.returncode == 0, "could not decrypt SOPS document")
    return result.stdout


def decrypt_json(executable, ciphertext, identity):
    """Decrypt a SOPS-encrypted JSON config file using an age identity."""
    from .contracts import require

    require(isinstance(ciphertext, bytes) and 0 < len(ciphertext) <= 131072, "encrypted config missing or oversized")
    result = _decrypt(executable, ciphertext, identity, "json")
    require(result.returncode == 0, "could not decrypt SOPS config")
    try:
        return json.loads(result.stdout)
    except ValueError:
        require(False, "decrypted SOPS config is not valid JSON")
