class Refusal(Exception):
    """A gate refused. Nothing was sent."""

class Kill(Exception):
    """A stop condition fired. End the run and wait for a new run policy."""

class Stop(Exception):
    """Pause and report to the operator (project stop conditions)."""

class StepFailed(Exception):
    """A step did not reach its expected result. Counts toward the 8-failure ceiling."""


class FaucetRefused(Exception):
    """The testnet faucet did not fund the request."""

class AccountNotFound(Exception):
    """account_info returned actNotFound (e.g. after a testnet reset)."""
