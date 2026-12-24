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
"""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


def main():
    base, *roots = sys.argv[1:]
    directories = sorted({p.parent for p in (ROOT / base).rglob("test_*.py")})
    sys.path[:0] = [*(str(ROOT / root) for root in roots), *map(str, directories)]
    suite = unittest.TestSuite()
    for directory in directories:
        suite.addTests(unittest.TestLoader().discover(str(directory)))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
