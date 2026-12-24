"""The source check accepts known text types and reports each defect by path."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).resolve().parents[1] / "check.py"


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.root = Path(self.area.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        (self.root / "scripts").mkdir()
        shutil.copy(CHECK, self.root / "scripts" / "check.py")

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")

    def check(self):
        result = subprocess.run([sys.executable, "scripts/check.py"], cwd=self.root, capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr.splitlines()

    def test_known_types_valid_links_and_deleted_tracked_files_pass(self):
        self.write("README.md", "[docs](docs/a.md) [web](https://example.test/x) [anchor](#top)\n")
        self.write("docs/a.md", "[back](../README.md) [space](<b%20c.md>)\n")
        self.write("docs/b c.md", "text\n")
        self.write("ruff.toml", "[lint]\n")
        self.write("justfile", "check:\n")
        # A component's project file, dependency lock and container build files, in any directory.
        self.write("components/broker/pyproject.toml", "[project]\n")
        self.write("components/broker/uv.lock", "version = 1\n")
        self.write("components/broker/Dockerfile", "FROM scratch\n")
        self.write("components/broker/.dockerignore", "*\n")
        self.write(".gitignore", "ignored.bin\n")
        self.write("ignored.bin", b"\xff")
        self.write("gone.md", "tracked then deleted\n")
        subprocess.run(["git", "-C", str(self.root), "add", "gone.md"], check=True)
        (self.root / "gone.md").unlink()
        self.assertEqual(self.check(), (0, "Source text, Python syntax and local-link checks passed\n", []))

    def test_each_defect_is_reported_by_path_and_fails(self):
        self.write("AGENTS.md", "instructions\n")
        self.write("CLAUDE.md", "instructions\n")
        self.write("other.cfg", "x = 1\n")
        self.write("latin.md", b"caf\xe9\n")
        self.write("conflict.yml", "a: 1\n<<<<<<< ours\n")
        self.write("broken.py", "def f(:\n")
        self.write("links.md", "[missing](missing.md) [outside](../outside.md)\n")
        os.symlink("links.md", self.root / "alias.md")
        code, stdout, errors = self.check()
        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(
            errors,
            [
                "AGENTS.md: use project procedures and native skills instead of standing instruction files",
                "CLAUDE.md: use project procedures and native skills instead of standing instruction files",
                "alias.md: symlink requires explicit validation coverage",
                "broken.py:1: invalid syntax",
                "conflict.yml: unresolved conflict marker",
                "latin.md: expected UTF-8 text",
                "links.md: unresolved local link missing.md",
                "links.md: unresolved local link ../outside.md",
                "other.cfg: add validation for this source type",
            ],
        )


if __name__ == "__main__":
    unittest.main()
