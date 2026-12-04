"""Kill checks run by the runner after every step. Pure functions of the step's facts.

Design kill lines (DESIGN rewrite 5, "Kill line (facts)"):
 1. step-2 pre-check: DID, Credentials, DepositAuth or DepositPreauth not enabled.
 2. step 7: non-tes, or delivered_amount differs from the amount.
 3. any step 8 / step 9 payment succeeds while DEVICE_B is above reserve.
Refusals (tx type not allowed, non-testnet endpoint) are raised by the gates before
sending and end the run in the runner.
"""
from .errors import Kill, Stop, StepFailed


def _require_tes(step, facts):
    bad = [t for t in facts.get("required_tes", []) if t["code"] != "tesSUCCESS"]
    if bad:
        raise StepFailed(f"step {step}: " + ", ".join(f"{t['what']}={t['code']}" for t in bad))


def kill_check(step, facts):
    if step == 2:
        off = [k for k, v in facts["amendments"].items() if not v]
        if off:
            raise Kill("amendment not enabled: " + ", ".join(off))
    if step == 7:
        for r in facts["runs"]:
            if r["code"] != "tesSUCCESS" or r["delivered"] != r["amount"]:
                raise Kill(f"step 7 run {r['run']}: code={r['code']} delivered={r['delivered']} "
                           f"expected {r['amount']}")
        if len(facts["runs"]) != facts["planned"]:
            raise Kill(f"step 7 ran {len(facts['runs'])} of {facts['planned']} payments")
    if step in (8, 9):
        for p in facts["payments"]:
            if p["code"] == "tesSUCCESS" and p["guard_ok"]:
                raise Kill(f"{p['id']}: uncredentialed or revoked payment succeeded while "
                           "DEVICE_B was above reserve")
            if p["code"] == "tesSUCCESS":
                raise Stop(f"{p['id']}: succeeded without a passing reserve guard; test void")
        if step == 8 and facts.get("deposit_authorized") is True:
            raise Kill("8c: deposit_authorized(NOCRED -> DEVICE_B) is true")
    if step == 5:
        if facts["lines"] or facts["offers"]:
            raise Stop("DEVICE_B has trust lines or offers; steps 8-9 would prove nothing")
        if not facts["depositauth_flag"]:
            raise StepFailed("lsfDepositAuth not set on DEVICE_B")
    if step == 4 and not facts.get("accepted"):
        _require_tes(step, facts)
        raise StepFailed("credential not shown as accepted (lsfAccepted)")
    _require_tes(step, facts)
