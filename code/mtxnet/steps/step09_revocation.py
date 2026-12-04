"""Step 9: ISSUER CredentialDelete for DEVICE_A's credential, then DEVICE_A sends 2 XRP
with CredentialIDs=[CRED_ID] (9a, expect tecBAD_CREDENTIALS) and without (9b, expect
tecNO_PERMISSION). Reserve guard before each payment."""
from ..config import CRED_TYPE_HEX, EXPECTED_CODES, NEGATIVE_AMOUNT_DROPS

STEP = 9
TITLE = "revocation: CredentialDelete + 2 payments expected to be rejected"


def run(ctx):
    cred_id = ctx.read_state("cred_id.txt")
    A, B = ctx.address("DEVICE_A"), ctx.address("DEVICE_B")
    facts = {"required_tes": [], "payments": []}
    d = ctx.client.submit("9", "CredentialDelete", {"account": ctx.address("ISSUER"),
                          "subject": A, "credential_type": CRED_TYPE_HEX}, ctx.wallet("ISSUER"))
    facts["required_tes"].append({"what": "CredentialDelete", "code": d.code})
    if not d.ok:
        return facts
    for pid, extra in (("9a", {"credential_ids": [cred_id]}), ("9b", {})):
        g = ctx.guard(B)
        out = ctx.client.submit(pid, "Payment", dict({"account": A, "destination": B,
                                "amount": NEGATIVE_AMOUNT_DROPS}, **extra), ctx.wallet("DEVICE_A"),
                                expect=EXPECTED_CODES[pid])
        if out.code != EXPECTED_CODES[pid]:
            ctx.log.write(pid, f"SURPRISE: expected {EXPECTED_CODES[pid]}", out.code, out.tx_hash)
        facts["payments"].append({"id": pid, "code": out.code, "guard_ok": g["guard_ok"]})
        if out.ok:
            break
    return facts
