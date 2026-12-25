# /// script
# requires-python = ">=3.12"
# dependencies = [
#   "PyYAML==6.0.3",
#   "python-hcl2==8.1.4",
#   "simplejson==3.20.2",
#   "sentry-sdk==3.0.0",
#   "cryptography==46.0.5",
#   "waitress==3.0.2",
# ]
# ///
"""Run one directory's behavioral checks with only the given import roots importable.

`test.py components/workflow components/workflow` runs a component against itself;
`test.py tests/contract components/workflow components/broker` is the one suite that sees both.
Tests run in one process per CPU, one test at a time in each.
Without roots, a suite gets the ones it has in the full check; `-k` keeps the tests whose name matches.
A run that finds no test fails.
"""

import argparse
from concurrent.futures import ProcessPoolExecutor
import inspect
from io import StringIO
import multiprocessing
import os
from pathlib import Path
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Filled before the workers fork, so each of them holds the same discovered tests.
TESTS = []


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def size(index):
    """Code size of the test method: a long scenario that starts last would leave the other CPUs idle."""
    test = TESTS[index]
    return len(inspect.unwrap(getattr(test, test._testMethodName)).__code__.co_code)


def run_test(index):
    output = StringIO()
    try:
        result = unittest.TextTestRunner(stream=output, verbosity=2).run(unittest.TestSuite([TESTS[index]]))
    except SystemExit as exc:
        # Raised by a class or module fixture; the parent would exit with its code.
        raise RuntimeError(f"{TESTS[index].id()} exited with {exc.code!r}") from exc
    passed = result.wasSuccessful() and result.testsRun == 1
    report = output.getvalue()
    # A passing test's own line; its one-test summary adds nothing.
    return passed, len(result.skipped), report.partition(result.separator2)[0].strip() if passed else report


def default_roots(base):
    if base == "tests/contract":
        return sorted(str(path.relative_to(ROOT)) for path in (ROOT / "components").iterdir() if path.is_dir())
    return [base]


def main():
    parser = argparse.ArgumentParser(description="Run one directory's tests.")
    parser.add_argument("suite")
    parser.add_argument("roots", nargs="*")
    parser.add_argument("-k", dest="patterns", action="append", help="substring or glob of the test name")
    args = parser.parse_args()
    base = args.suite.rstrip("/")
    roots = args.roots or default_roots(base)
    patterns = [pattern if "*" in pattern else f"*{pattern}*" for pattern in args.patterns or []]
    directories = sorted({p.parent for p in (ROOT / base).rglob("test_*.py")})
    sys.path[:0] = [*(str(ROOT / root) for root in roots), *map(str, directories)]
    for directory in directories:
        # A loader each: before Python 3.14 one keeps the first directory as the top level of the later ones.
        loader = unittest.TestLoader()
        # Without `-k` it keeps its own default, which matches every test.
        loader.testNamePatterns = patterns or loader.testNamePatterns
        TESTS.extend(flatten(loader.discover(str(directory))))
    if not TESTS:
        print(f"No tests ran for {base}", file=sys.stderr)
        return 1
    order = sorted(range(len(TESTS)), key=size, reverse=True)
    started = time.monotonic()
    failed = skipped = 0
    # Forked workers inherit TESTS. A worker that dies raises BrokenProcessPool here.
    with ProcessPoolExecutor(os.cpu_count(), mp_context=multiprocessing.get_context("fork")) as pool:
        for passed, skips, report in pool.map(run_test, order):
            print(report, flush=True)
            failed += not passed
            skipped += skips
    print(f"\nRan {len(TESTS)} tests in {time.monotonic() - started:.3f}s")
    print(f"{'FAILED' if failed else 'OK'} (failed={failed}, skipped={skipped})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
