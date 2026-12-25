"""The SOPS binary the tests run."""

from pathlib import Path
import shutil
import tempfile

from infra_workflow import sops

DOWNLOADS = tempfile.TemporaryDirectory()


def executable():
    """SOPS from PATH, or the pinned 50 MB release, downloaded once for all tests of a run."""
    return shutil.which("sops") or str(sops.binary(Path(DOWNLOADS.name)))
