class Refusal(Exception):
    """A gate refused. Nothing was sent."""

class Kill(Exception):
    """A design kill line fired. End the run, wait for a new run authorization."""

class Stop(Exception):
    """Pause and report to the operator (design/PROJECT stop conditions)."""

class StepFailed(Exception):
    """A step did not reach its expected result. Counts toward the 8-failure ceiling."""


class FaucetRefused(Exception):
    """The testnet faucet did not fund the request."""

class AccountNotFound(Exception):
    """account_info returned actNotFound (e.g. after a testnet reset)."""
