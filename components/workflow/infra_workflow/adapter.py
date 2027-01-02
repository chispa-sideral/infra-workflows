"""The contract between the workflow and one kind of stack; docs/adapters.md describes it for consumers."""

from pathlib import Path

from . import sops
from .git_state import private_write


class Adapter:
    """One stack's tool, run by the workflow in a private copy of the reviewed source.

    A subclass defines five things:

    1. Structure: `discover` refuses a stack directory that lacks a required file or holds a forbidden one.
    2. Tool: `initialize` checks the pinned tool; `preview` and `apply` run its fixed commands.
    3. Providers: `env` holds only this stack's logins, `set_inputs` receives only its project inputs.
    4. State: `STATE` and `state_file`, or neither for a stateless tool.
    5. Outputs: `preview` returns redacted effects and writes `plan`; `resources` and `outputs` read back.

    The defaults encrypt state and plan whole with SOPS. A tool with better encryption overrides them.
    """

    # Suffix of the stack's state name on the state branch: `.enc.tfstate`, `.sops.json`, or None.
    STATE: str | None = None
    # Whether signed `exports` can name this tool's outputs.
    EXPORTS = False

    def __init__(self, directory, scratch, env, plan_key=None, tokens=None):
        """`plan_key` is this stack's key for this run, for a tool that encrypts its own plans.

        `tokens` is a context manager factory with the short-lived login variables of file profiles.
        """
        self.directory = Path(directory)
        self.scratch = Path(scratch)
        self.scratch.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.env = dict(env)
        self.plan_key = plan_key
        self.tokens = tokens
        self.plan = self.scratch / "saved.plan"
        self.state_file: Path | None = None

    @staticmethod
    def discover(directory) -> list[str] | None:
        """Validate the stack directory. Returns the provider keys the source names, None if it names none."""
        raise NotImplementedError

    def initialize(self):
        raise NotImplementedError

    def set_inputs(self, values):
        raise NotImplementedError

    def set_ephemeral_inputs(self, values):
        """More inputs, for a tool that can refuse a source that would keep them in its plan or state."""
        raise NotImplementedError

    def preview(self) -> dict:
        """Change nothing, write `plan`, and return `status`, `effects.resources`, `limitations`, `drift_observed`.

        A tool without a saved plan writes the preview record here, so the approval still covers it, and
        its `apply` runs the reviewed source again.
        """
        raise NotImplementedError

    def apply(self):
        raise NotImplementedError

    def resources(self) -> list:
        raise NotImplementedError

    def outputs(self) -> dict:
        """Only outputs that are not sensitive."""
        return {}

    def seal_plan(self, executable, recipient):
        """The saved plan as it leaves the job."""
        return sops.encrypt_recovery(executable, self.plan.read_bytes(), [recipient])

    def open_plan(self, sealed, executable, identity):
        """Restore a plan whose digest was approved: encryption to a public recipient authenticates nothing."""
        private_write(self.plan, sops.decrypt_recovery(executable, sealed, identity))

    @staticmethod
    def decrypt_state(executable, ciphertext, identity):
        return sops.decrypt_recovery(executable, ciphertext, identity)

    def encrypt_state(self, executable, raw, recipients):
        return sops.encrypt_recovery(executable, raw, recipients)

    @staticmethod
    def state_changed(before, after):
        return before != after
