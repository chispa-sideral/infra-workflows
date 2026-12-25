# CI runs the same check script. docs/verification.md says where agents run check, lint and test.

# Format, lint, dead-code, type, workflow and test checks. Needs OpenTofu, actionlint, age, ssh-keygen and Node.js 24 on PATH.
check:
    uv run --script scripts/verify.py

# One suite, optionally only the matching tests: `just test components/broker -k lease`.
[positional-arguments]
test suite *args:
    env -u PYTHONPATH uv run --script scripts/test.py "$@"

# Create .venv with the language server and the dependencies it resolves, and enable the Claude Code Python plugin.
claude-setup:
    test -x .venv/bin/python || uv venv --python 3.12 .venv
    uv pip install --quiet --python .venv --requirements scripts/test.py 'pyright==1.1.414'
    claude plugin marketplace list --json | grep -q '"claude-plugins-official"' || claude plugin marketplace add anthropics/claude-plugins-official
    claude plugin install pyright-lsp@claude-plugins-official --scope project

# The static checks of `check` alone, without the test suites.
lint:
    uv run --script scripts/verify.py --static

# Start Claude Code with the project's language server and interpreter on PATH.
claude *args:
    PATH="{{justfile_directory()}}/.venv/bin:$PATH" command claude {{args}}

# Apply the formatting and safe lint fixes `check` asks for, with the Ruff that scripts/verify.py pins.
fmt:
    uv sync --quiet --script scripts/verify.py
    "$(uv python find --script scripts/verify.py)" -m ruff check --fix --exit-zero .
    "$(uv python find --script scripts/verify.py)" -m ruff format .
