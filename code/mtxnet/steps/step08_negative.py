"""Step 8: negative tests. Reserve guard before each.
8a NOCRED -> DEVICE_B 2 XRP, no CredentialIDs (expect tecNO_PERMISSION).
8b DEVICE_A -> DEVICE_B 2 XRP, no CredentialIDs (expect tecNO_PERMISSION).
8c deposit_authorized(NOCRED -> DEVICE_B), read-only (expect false)."""
from ..config import EXPECTED_CODES, NEGATIVE_AMOUNT_DROPS

STEP = 8
TITLE = "negative tests 8a/8b (2 payments expected to be rejected) + 8c read-only"


def _neg(ctx, pid, sender, B):
    g = ctx.guard(B)
    out = ctx.client.submit(pid, "Payment", {"account": ctx.address(sender), "destination": B,
                            "amount": NEGATIVE_AMOUNT_DROPS}, ctx.wallet(sender),
                            expect=EXPECTED_CODES[pid])
    exp = EXPECTED_CODES[pid]
    if out.code != exp:
        ctx.log.write(pid, f"SURPRISE: expected {exp}", out.code, out.tx_hash)
    return {"id": pid, "code": out.code, "guard_ok": g["guard_ok"], "expected": exp}


def run(ctx):
    B = ctx.address("DEVICE_B")
    payments = [_neg(ctx, "8a", "NOCRED", B)]
    if payments[-1]["code"] == "tesSUCCESS":
        return {"payments": payments}
    payments.append(_neg(ctx, "8b", "DEVICE_A", B))
    if payments[-1]["code"] == "tesSUCCESS":
        return {"payments": payments}
    auth = ctx.client.request("deposit_authorized", source_account=ctx.address("NOCRED"),
                              destination_account=B).get("deposit_authorized")
    ctx.log.write("8c", f"deposit_authorized(NOCRED->B)={auth}")
    return {"payments": payments, "deposit_authorized": auth}
