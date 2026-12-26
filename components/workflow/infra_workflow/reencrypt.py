"""Re-encrypt a state snapshot for new age recipients on an administrator's machine, without the broker."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from . import state_codec
from .contracts import Rejected, require


def replace_file(path, contents):
    """Write through a private (0600) sibling file, so `path` holds either its old contents or all of the new."""
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(contents)
            stream.flush()
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def arguments(argv):
    parser = argparse.ArgumentParser(prog="python -m infra_workflow.reencrypt", description=__doc__)
    parser.add_argument("snapshot", type=Path, help="the .enc.tfstate or .sops.json file to read")
    parser.add_argument("--identity", type=Path, required=True, help="age identity file that decrypts the snapshot")
    parser.add_argument(
        "--recipient", action="append", required=True, help="age1... public key to encrypt to; repeat for each (1-3)"
    )
    parser.add_argument("--verify-identity", type=Path, help="age identity file that must decrypt the result")
    parser.add_argument("--output", type=Path, required=True, help="file to write, replaced only on success")
    # Usage and file errors, and the output's name, would repeat a key given in place of its file.
    if any("AGE-SECRET-KEY-" in argument.upper() for argument in argv):
        parser.error("an argument contains a private key; pass the path of an identity file")
    return parser.parse_args(argv)


def main(argv=None):
    options = arguments(sys.argv[1:] if argv is None else argv)
    try:
        executable = shutil.which("sops")
        require(executable, "sops is not on PATH")
        encrypted = state_codec.reencrypt_state(
            executable,
            options.snapshot.read_bytes(),
            options.identity.read_text(),
            options.recipient,
            options.verify_identity.read_text() if options.verify_identity else None,
        )
        replace_file(options.output, encrypted)
    except (Rejected, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except (ValueError, LookupError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError):
        # These can quote the input they failed on.
        print("error: the snapshot or an identity file is malformed", file=sys.stderr)
        return 1
    print(f"wrote {options.output} for {', '.join(options.recipient)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
