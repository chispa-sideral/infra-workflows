"""Text, Python syntax and local-link checks; scripts/verify.py owns interface validation."""

import ast
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


INSTRUCTION_FILES = {"AGENTS.md", "AGENTS.override.md", "CLAUDE.md"}
SUFFIXES = {".md", ".py", ".yml", ".yaml", ".json", ".toml", ".tf", ".hcl", ".mjs", ".allowed_signers", ".sig"}
NAMES = {".gitignore", "justfile"}
# Admitted in any directory: a component's dependency lock and container build files.
FILE_NAMES = {"uv.lock", "Dockerfile", ".dockerignore"}


def admission(name, path):
    if path.name in INSTRUCTION_FILES:
        return f"{name}: use project procedures and native skills instead of standing instruction files"
    if path.is_symlink():
        return f"{name}: symlink requires explicit validation coverage"
    if path.suffix not in SUFFIXES and name not in NAMES and path.name not in FILE_NAMES:
        return f"{name}: add validation for this source type"
    return None


def links(root, name, path, content):
    errors = []
    for target in re.findall(r"\]\(([^\s)]+)\)", content):
        url = urlsplit(target.strip("<>"))
        if url.scheme or url.netloc or not url.path:
            continue
        destination = (path.parent / unquote(url.path)).resolve()
        if not destination.is_relative_to(root) or not destination.exists():
            errors.append(f"{name}: unresolved local link {target}")
    return errors


def content_errors(root, name, path, content):
    errors = []
    if re.search(r"^(?:<{7}|={7}|>{7})(?: |$)", content, re.MULTILINE):
        errors.append(f"{name}: unresolved conflict marker")
    if path.suffix == ".py":
        try:
            ast.parse(content, filename=name)
        except SyntaxError as exc:
            errors.append(f"{name}:{exc.lineno}: {exc.msg}")
    if path.suffix == ".md":
        errors += links(root, name, path, content)
    return errors


def file_errors(root, name):
    path = root / name
    if not path.exists():
        # Deleted files are checked through the final Git diff.
        return []
    refusal = admission(name, path)
    if refusal:
        return [refusal]
    try:
        content = path.read_text(encoding="utf-8")
    except UnicodeError:
        return [f"{name}: expected UTF-8 text"]
    return content_errors(root, name, path, content)


def main():
    root = Path(__file__).resolve().parents[1]
    paths = (
        subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            cwd=root,
        )
        .decode()
        .split("\0")
    )
    errors = []
    for name in sorted(set(filter(None, paths))):
        errors += file_errors(root, name)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("Source text, Python syntax and local-link checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
