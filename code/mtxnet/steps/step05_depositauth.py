"""Step 5: DEVICE_B AccountSet SetFlag 9 (asfDepositAuth); confirm Flags & 0x01000000;
DepositPreauth AuthorizeCredentials=[{ISSUER, DEVICE_V1}]; confirm no trust lines,
no offers, balance above base + owner reserve.
Reused accounts (long run): if the flag or the preauth entry already exists from an
earlier run, that transaction is skipped and logged instead of resent, because a
second DepositPreauth for the same credential is expected to fail (tecDUPLICATE,
unverified) and would trip the strict result-code kill."""
from ..config import ASF_DEPOSIT_AUTH, CRED_TYPE_HEX, LSF_DEPOSIT_AUTH

STEP = 5
TITLE = "DepositAuth + credential preauth on DEVICE_B"


def _has_preauth(ctx, B, issuer):
    objs = ctx.client.request("account_objects", account=B, type="deposit_preauth")["account_objects"]
    for o in objs:
        for c in o.get("AuthorizeCredentials", []) or []:
            c = c.get("Credential", c)
            if c.get("Issuer") == issuer and str(c.get("CredentialType", "")).upper() == CRED_TYPE_HEX.upper():
                return True
    return False


def run(ctx):
    B, Bw = ctx.address("DEVICE_B"), ctx.wallet("DEVICE_B")
    facts = {"required_tes": [], "lines": [], "offers": [], "depositauth_flag": False, "skipped": []}
    if int(ctx.account_data(B)["Flags"]) & LSF_DEPOSIT_AUTH:
        facts["skipped"].append("AccountSet")
        ctx.log.write("5", "lsfDepositAuth already set; AccountSet skipped")
    else:
        o1 = ctx.client.submit("5", "AccountSet", {"account": B, "set_flag": ASF_DEPOSIT_AUTH}, Bw)
        facts["required_tes"].append({"what": "AccountSet asfDepositAuth", "code": o1.code})
        if not o1.ok:
            return facts
    facts["depositauth_flag"] = bool(int(ctx.account_data(B)["Flags"]) & LSF_DEPOSIT_AUTH)
    if not facts["depositauth_flag"]:
        return facts
    iss = ctx.address("ISSUER")
    if _has_preauth(ctx, B, iss):
        facts["skipped"].append("DepositPreauth")
        ctx.log.write("5", "credential preauth already present; DepositPreauth skipped")
    else:
        o2 = ctx.client.submit("5", "DepositPreauth", {"account": B, "authorize_credentials": [
            {"issuer": iss, "credential_type": CRED_TYPE_HEX}]}, Bw)
        facts["required_tes"].append({"what": "DepositPreauth", "code": o2.code})
        if not o2.ok:
            return facts
    facts["lines"] = ctx.client.request("account_lines", account=B)["lines"]
    facts["offers"] = ctx.client.request("account_offers", account=B)["offers"]
    g = ctx.guard(B)
    facts.update(balance=g["balance"], reserve=g["reserve"])
    ctx.log.write("5", f"depositauth=on lines={len(facts['lines'])} offers={len(facts['offers'])} "
                       f"bal={g['balance']} reserve={g['reserve']}")
    return facts
