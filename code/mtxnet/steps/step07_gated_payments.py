"""Step 7: DEVICE_A pays DEVICE_B 0.1 test XRP with CredentialIDs=[CRED_ID], N=5.
Each must be tesSUCCESS with delivered_amount == amount. Stops at the first miss."""
from ..config import STEP7_AMOUNT_DROPS, STEP7_RUNS

STEP = 7
TITLE = f"gated payments, {STEP7_RUNS} x 0.1 test XRP DEVICE_A -> DEVICE_B"


def run(ctx):
    cred_id = ctx.read_state("cred_id.txt")
    A, B = ctx.address("DEVICE_A"), ctx.address("DEVICE_B")
    runs = []
    for i in range(STEP7_RUNS):
        out = ctx.client.submit("7", "Payment", {"account": A, "destination": B,
                                "amount": STEP7_AMOUNT_DROPS, "credential_ids": [cred_id]},
                                ctx.wallet("DEVICE_A"))
        runs.append({"run": i + 1, "code": out.code, "delivered": out.delivered,
                     "amount": STEP7_AMOUNT_DROPS})
        ctx.log.write("7", f"run {i + 1} delivered={out.delivered}", out.code, out.tx_hash)
        if not out.ok or out.delivered != STEP7_AMOUNT_DROPS:
            break
    return {"runs": runs, "planned": STEP7_RUNS}
