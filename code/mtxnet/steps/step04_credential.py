"""Step 4: ISSUER CredentialCreate (subject DEVICE_A, type DEVICE_V1 hex); DEVICE_A
CredentialAccept. Confirm lsfAccepted and record CRED_ID (ledger entry index).

Deviation from SCRIPTS: SCRIPTS reads the entry with ledger_entry, which is not on the
run policy's read-only RPC list. account_objects (listed) returns the same entry with its
index, because a Credential sits in the subject's owner directory."""
from ..config import CRED_TYPE_HEX, LSF_ACCEPTED

STEP = 4
TITLE = "CredentialCreate + CredentialAccept (2 transactions)"


def run(ctx):
    iss, dev = ctx.address("ISSUER"), ctx.address("DEVICE_A")
    facts = {"required_tes": [], "accepted": False}
    o1 = ctx.client.submit("4", "CredentialCreate", {"account": iss, "subject": dev,
                           "credential_type": CRED_TYPE_HEX}, ctx.wallet("ISSUER"))
    facts["required_tes"].append({"what": "CredentialCreate", "code": o1.code})
    if not o1.ok:
        return facts
    o2 = ctx.client.submit("4", "CredentialAccept", {"account": dev, "issuer": iss,
                           "credential_type": CRED_TYPE_HEX}, ctx.wallet("DEVICE_A"))
    facts["required_tes"].append({"what": "CredentialAccept", "code": o2.code})
    if not o2.ok:
        return facts
    objs = ctx.client.request("account_objects", account=dev, type="credential")["account_objects"]
    mine = [o for o in objs if o.get("Issuer") == iss and o.get("Subject") == dev
            and str(o.get("CredentialType", "")).upper() == CRED_TYPE_HEX.upper()]
    if len(mine) != 1:
        facts["required_tes"].append({"what": "credential lookup", "code": f"found={len(mine)}"})
        return facts
    cred_id, flags = mine[0]["index"], int(mine[0].get("Flags", 0))
    facts.update(cred_id=cred_id, flags=flags, accepted=bool(flags & LSF_ACCEPTED))
    ctx.write_state("cred_id.txt", cred_id)
    ctx.log.write("4", f"CRED_ID={cred_id} flags={flags} accepted={facts['accepted']}")
    return facts
