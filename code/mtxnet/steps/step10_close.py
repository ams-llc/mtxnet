"""Step 10: end balances and this run's test XRP spent (start-of-run balances after any
top-up, minus end balances; payments only move XRP between the four accounts)."""
STEP = 10
TITLE = "close the run (read-only balances)"


def run(ctx):
    names = ("ISSUER", "DEVICE_A", "DEVICE_B", "NOCRED")
    end = {n: ctx.balance_drops(ctx.address(n)) for n in names}
    ctx.log.write("10", "end balances (drops) " + ", ".join(f"{k}={v}" for k, v in end.items()))
    facts = {"end": end}
    if ctx.start_balances:
        spent = sum(ctx.start_balances.values()) - sum(end.values())
        facts["spent_drops"] = spent
        ctx.log.write("10", f"test XRP spent this run = {spent} drops ({spent / 1_000_000:.6f} test XRP); "
                            f"fees logged this run = {ctx.client.fee_run} drops; real XRP 0, USD 0. RUN COMPLETE")
    else:
        ctx.log.write("10", "start balances unknown (step 1 not run in this session). RUN COMPLETE")
    return facts
