# /// script
# requires-python = ">=3.12"
# dependencies = ["PyYAML==6.0.3", "ruff==0.17.3", "ty==1.4.0", "vulture==2.16"]
# ///
"""Product checks; consumer fixture validation belongs to the example repository.

`--static` leaves out the test suites.
"""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "components/workflow"))
from infra_workflow.contracts import UniqueLoader  # noqa: E402
import yaml  # noqa: E402

# owner-approved: framework callback overrides called by urllib and sentry_sdk; no local call site.
FRAMEWORK_CALLBACKS = "redirect_request,capture_envelope"

# Each component is checked on its own import path, with the code outside it that imports it.
COMPONENTS = {"components/workflow": [".github", "scripts"], "components/broker": []}
# The one suite that imports both components: the workflow's client against the broker itself.
CONTRACT = "tests/contract"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def run_tests(suites):
    # The `github-token` action is JavaScript without dependencies; Node runs its own tests.
    run("node", "--test", ".github/actions/github-token/test/*.test.mjs")
    isolated = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"}
    for suite, roots in [*((suite, roots) for suite, (roots, _) in suites.items()), ("scripts", ["scripts"])]:
        subprocess.run(["uv", "run", "--script", "scripts/test.py", suite, *roots], cwd=ROOT, check=True, env=isolated)


def main():
    parser = argparse.ArgumentParser(description="Run the product checks.")
    parser.add_argument("--static", action="store_true", help="skip the test suites")
    static = parser.parse_args().static
    run(sys.executable, "scripts/check.py")
    run(sys.executable, "-m", "ruff", "format", "--check", ".")
    run(sys.executable, "-m", "ruff", "check", ".")
    tracked = (
        subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT)
        .decode()
        .split("\0")
    )
    python = []
    for name in sorted(set(filter(None, tracked))):
        path = ROOT / name
        if not path.exists():
            continue
        if path.suffix == ".py":
            python.append(name)
        if path.suffix in {".yml", ".yaml"}:
            yaml.load(path.read_text(), Loader=UniqueLoader)
        if path.suffix == ".json":
            json.loads(path.read_text())
        if path.suffix == ".toml" or path.name == "uv.lock":
            tomllib.loads(path.read_text())
    run(sys.executable, "-m", "vulture", "--ignore-names", FRAMEWORK_CALLBACKS, *python)
    # The test script declares every dependency the jobs import; types resolve against its environment.
    run("uv", "sync", "--script", "scripts/test.py")
    interpreter = subprocess.check_output(["uv", "python", "find", "--script", "scripts/test.py"], cwd=ROOT, text=True)
    environment = ["--python", interpreter.strip(), "--python-version", "3.12"]
    # A suite resolves imports from its own roots only, so neither `import other_component` nor
    # `import components.other...` type-checks or runs anywhere but in the contract suite.
    suites = {component: ([component], importers) for component, importers in COMPONENTS.items()}
    suites[CONTRACT] = (list(COMPONENTS), [])
    for suite, (roots, importers) in suites.items():
        run(
            sys.executable,
            "-m",
            "ty",
            "check",
            *environment,
            "--config",
            f"environment.root={roots}",
            suite,
            *importers,
        )
    run(sys.executable, "scripts/lint_workflows.py")
    if not static:
        run_tests(suites)
    run("git", "diff", "HEAD", "--check")


if __name__ == "__main__":
    main()
