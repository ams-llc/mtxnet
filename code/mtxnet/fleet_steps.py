"""Fleet runner steps: DESIGN-fleet-and-node.md rewrite 3, Part A steps 1-11 (XRPL testnet only).
Part A of rewrite 3 is byte-identical to rewrite 1 (section SHA-256 a0aa70e0...f6f2 in rw1, rw2, rw3).

Accounts FLEET_A (payer fleet, issuer of DEVICE_V1), FLEET_B (payee fleet: RequireDest,
DepositAuth), DEV_A1 (account device of FLEET_A), NOCRED (negatives). Tagged devices A-7
(SourceTag 7 on FLEET_A) and B-101 (DestinationTag 101 on FLEET_B).

Each step returns facts; fleet_kill_check() applies the Part A kill lines. The client applies
the strict expected-code kill and the fee cap. State files carry a fleet- prefix so the first
runner's files (cred_id.txt, DEVICE_*.descriptor.json) are never read or overwritten.

XRPL references (fetched): accountset (asfRequireDest 1 / asfDepositAuth 9), accountroot
(lsfRequireDestTag 0x00020000, lsfDepositAuth 0x01000000), depositpreauth (exactly one of
Authorize / Unauthorize / AuthorizeCredentials / UnauthorizeCredentials), source-and-
destination-tags (UInt32), credentialcreate (Expiration, seconds since the Ripple Epoch),
basic-data-types (Ripple Epoch = Unix 946684800), depositauth (preauthorized senders)."""
import hashlib
import json
import time

from .config import (CRED_EXPIRY_SECONDS, CRED_TYPE_HEX, FLEET_ACCOUNT_NAMES, FLEET_EXPECTED_CODES,
                     FLEET_REQUIRED_AMENDMENTS, FLEET_STEP7_RUNS, FLEET_STEP8_RUNS, LSF_ACCEPTED,
                     LSF_DEPOSIT_AUTH, LSF_REQUIRE_DEST_TAG, NEGATIVE_AMOUNT_DROPS, RIPPLE_EPOCH_OFFSET,
                     STEP7_AMOUNT_DROPS, TAG_A7, TAG_DEV_A1_PAYEE)
from .errors import Kill, StepFailed, Stop

CRED_ID_FILE = "fleet_cred_id.txt"


def _tes(facts, what, out):
    facts.setdefault("required_tes", []).append({"what": what, "code": out.code})
    return out.ok


# ---------------------------------------------------------------- 1
def step1(ctx):
    present = ctx.keys.present()
    missing = [n for n in FLEET_ACCOUNT_NAMES if n not in present]
    generated = []
    if missing:
        if not ctx.policy.keygen_allowed:
            raise Stop("fleet seeds missing for " + ", ".join(missing) + " and the entry does not allow key generation")
        for n in missing:
            address, seed = ctx.client.new_funded_wallet()
            ctx.keys.save_one(n, seed)
            del seed
            ctx.addr[n] = address
            generated.append(n)
            ctx.log.write("1", f"{n} generated and funded, address {address}")
    ctx.load_wallets()
    thr = ctx.policy.topup_below_reserve_plus_drops
    for n in FLEET_ACCOUNT_NAMES:
        if n in generated or thr is None:
            continue
        a = ctx.address(n)
        bal, need = ctx.balance_drops(a, missing_ok=True), ctx.reserve_drops(a, missing_ok=True) + thr
        if bal < need:
            ctx.client.top_up(ctx.wallet(n), n)
            ctx.log.write("1", f"{n} topped up from faucet (was {bal} < {need} drops)")
    # Registry snapshots and the account-device descriptor (no personal data), written once.
    docs = {
        "fleet-registry-FLEET_A.json": {"fleet": "FLEET_A", "address": ctx.address("FLEET_A"), "devices": [
            {"device": "A-7", "mode": "tagged", "source_tag": TAG_A7},
            {"device": "DEV_A1", "mode": "account", "address": ctx.address("DEV_A1"),
             "credential_type": "DEVICE_V1"}]},
        "fleet-registry-FLEET_B.json": {"fleet": "FLEET_B", "address": ctx.address("FLEET_B"), "devices": [
            {"device": "B-101", "mode": "tagged", "destination_tag": TAG_DEV_A1_PAYEE}]},
        "fleet-DEV_A1.descriptor.json": {"device": "DEV_A1", "fleet": "FLEET_A", "credential_type": "DEVICE_V1",
                                         "note": "MTXNET testnet fleet device, no personal data"},
    }
    for name, doc in docs.items():
        if not ctx.state_path(name).is_file():
            ctx.write_state(name, json.dumps(doc, sort_keys=True))
            ctx.log.write("1", f"created {name} (no personal data)")
    bal = {n: ctx.balance_drops(ctx.address(n)) for n in FLEET_ACCOUNT_NAMES}
    ctx.start_balances = bal
    ctx.log.write("1", "addresses " + ", ".join(f"{n}={ctx.address(n)}" for n in FLEET_ACCOUNT_NAMES))
    ctx.log.write("1", "balances (drops) " + ", ".join(f"{k}={v}" for k, v in bal.items()))
    return {"generated": generated}


# ---------------------------------------------------------------- 2
def step2(ctx):
    feats = ctx.client.request("feature")["features"]
    state = {n: any(v.get("name") == n and bool(v.get("enabled")) for v in feats.values())
             for n in FLEET_REQUIRED_AMENDMENTS}
    base, inc = ctx.reserve_params()
    fee = ctx.client.request("fee") if "fee" in ctx.client.allowed_rpc else {}
    drops = fee.get("drops", {}) if isinstance(fee, dict) else {}
    ctx.log.write("2", f"feature {state}; reserve base {base} inc {inc} drops; fee base "
                       f"{drops.get('base_fee')} open {drops.get('open_ledger_fee')} drops")
    return {"amendments": state}


# ---------------------------------------------------------------- 3
def _flags(ctx, name):
    return int(ctx.account_data(ctx.address(name)).get("Flags", 0))


def step3(ctx):
    facts = {"required_tes": []}
    if _flags(ctx, "FLEET_B") & LSF_REQUIRE_DEST_TAG:
        ctx.log.write("3", "FLEET_B lsfRequireDestTag already set; AccountSet skipped")
    else:
        out = ctx.client.submit("3", "AccountSet", {"account": ctx.address("FLEET_B"), "set_flag": 1},
                                ctx.wallet("FLEET_B"))
        if not _tes(facts, "AccountSet asfRequireDest", out):
            return facts
    facts["require_dest"] = bool(_flags(ctx, "FLEET_B") & LSF_REQUIRE_DEST_TAG)
    ctx.log.write("3", f"FLEET_B Flags & 0x00020000 nonzero: {facts['require_dest']}")
    return facts


# ---------------------------------------------------------------- 4
DID_DOCS = {"FLEET_A": "fleet-registry-FLEET_A.json", "FLEET_B": "fleet-registry-FLEET_B.json",
            "DEV_A1": "fleet-DEV_A1.descriptor.json"}


def step4(ctx):
    facts = {"required_tes": [], "did_objects": {}}
    for n, doc in DID_DOCS.items():
        uri = ("sha256:" + hashlib.sha256(ctx.state_path(doc).read_bytes()).hexdigest()).encode().hex()
        out = ctx.client.submit("4", "DIDSet", {"account": ctx.address(n), "uri": uri}, ctx.wallet(n))
        if not _tes(facts, f"DIDSet {n}", out):
            return facts
        objs = ctx.client.request("account_objects", account=ctx.address(n), type="did")["account_objects"]
        facts["did_objects"][n] = len(objs)
        ctx.log.write("4", f"{n} DID objects={len(objs)}")
        if len(objs) != 1:
            facts["required_tes"].append({"what": f"{n} DID object count", "code": f"count={len(objs)}"})
    return facts


# ---------------------------------------------------------------- 5
def _my_cred(ctx):
    iss, dev = ctx.address("FLEET_A"), ctx.address("DEV_A1")
    objs = ctx.client.request("account_objects", account=dev, type="credential")["account_objects"]
    return [o for o in objs if o.get("Issuer") == iss and o.get("Subject") == dev
            and str(o.get("CredentialType", "")).upper() == CRED_TYPE_HEX.upper()]


def step5(ctx):
    iss, dev = ctx.address("FLEET_A"), ctx.address("DEV_A1")
    facts = {"required_tes": [], "accepted": False}
    mine = _my_cred(ctx)
    if not mine:
        exp = int(time.time()) - RIPPLE_EPOCH_OFFSET + CRED_EXPIRY_SECONDS
        out = ctx.client.submit("5", "CredentialCreate", {"account": iss, "subject": dev, "credential_type":
                                CRED_TYPE_HEX, "expiration": exp}, ctx.wallet("FLEET_A"))
        if not _tes(facts, "CredentialCreate", out):
            return facts
        mine = _my_cred(ctx)
    else:
        ctx.log.write("5", "credential FLEET_A -> DEV_A1 DEVICE_V1 already exists; CredentialCreate skipped")
    if not (mine and int(mine[0].get("Flags", 0)) & LSF_ACCEPTED):
        out = ctx.client.submit("5", "CredentialAccept", {"account": dev, "issuer": iss,
                                "credential_type": CRED_TYPE_HEX}, ctx.wallet("DEV_A1"))
        if not _tes(facts, "CredentialAccept", out):
            return facts
        mine = _my_cred(ctx)
    if len(mine) != 1:
        facts["required_tes"].append({"what": "credential lookup", "code": f"found={len(mine)}"})
        return facts
    cred_id, flags = mine[0]["index"], int(mine[0].get("Flags", 0))
    facts.update(cred_id=cred_id, accepted=bool(flags & LSF_ACCEPTED))
    ctx.write_state(CRED_ID_FILE, cred_id)
    ctx.log.write("5", f"CRED_ID={cred_id} flags={flags} accepted={facts['accepted']}")
    return facts


# ---------------------------------------------------------------- 6
def step6(ctx):
    B, A = ctx.address("FLEET_B"), ctx.address("FLEET_A")
    facts = {"required_tes": []}
    if _flags(ctx, "FLEET_B") & LSF_DEPOSIT_AUTH:
        ctx.log.write("6", "FLEET_B lsfDepositAuth already set; AccountSet skipped")
    else:
        out = ctx.client.submit("6", "AccountSet", {"account": B, "set_flag": 9}, ctx.wallet("FLEET_B"))
        if not _tes(facts, "AccountSet asfDepositAuth", out):
            return facts
    objs = ctx.client.request("account_objects", account=B, type="deposit_preauth")["account_objects"]
    has_cred = any(c.get("Credential", {}).get("Issuer") == A and
                   str(c.get("Credential", {}).get("CredentialType", "")).upper() == CRED_TYPE_HEX.upper()
                   for o in objs for c in o.get("AuthorizeCredentials", []))
    has_addr = any(o.get("Authorize") == A for o in objs)
    if has_cred:
        ctx.log.write("6", "DepositPreauth AuthorizeCredentials [FLEET_A, DEVICE_V1] already present; skipped")
    else:
        out = ctx.client.submit("6", "DepositPreauth", {"account": B, "authorize_credentials": [
            {"issuer": A, "credential_type": CRED_TYPE_HEX}]}, ctx.wallet("FLEET_B"))
        if not _tes(facts, "DepositPreauth AuthorizeCredentials", out):
            return facts
    if has_addr:
        ctx.log.write("6", "DepositPreauth Authorize FLEET_A already present; skipped")
    else:
        out = ctx.client.submit("6", "DepositPreauth", {"account": B, "authorize": A}, ctx.wallet("FLEET_B"))
        if not _tes(facts, "DepositPreauth Authorize FLEET_A", out):
            return facts
    facts["depositauth_flag"] = bool(_flags(ctx, "FLEET_B") & LSF_DEPOSIT_AUTH)
    facts["lines"] = ctx.client.request("account_lines", account=B).get("lines", [])
    facts["offers"] = ctx.client.request("account_offers", account=B).get("offers", [])
    facts["guard"] = ctx.guard(B)
    ctx.log.write("6", f"FLEET_B lsfDepositAuth={facts['depositauth_flag']} lines={len(facts['lines'])} "
                       f"offers={len(facts['offers'])} balance {facts['guard']['balance']} > reserve "
                       f"{facts['guard']['reserve']}")
    return facts


# ---------------------------------------------------------------- 7, 8
def _pay(ctx, step, sender, fields, expect="tesSUCCESS"):
    f = {"account": ctx.address(sender), "destination": ctx.address("FLEET_B")}
    f.update(fields)
    return ctx.client.submit(step, "Payment", f, ctx.wallet(sender), expect=expect)


def step7(ctx):
    cred = ctx.read_state(CRED_ID_FILE)
    runs = []
    for i in range(FLEET_STEP7_RUNS):
        out = _pay(ctx, "7", "DEV_A1", {"amount": STEP7_AMOUNT_DROPS, "destination_tag": TAG_DEV_A1_PAYEE,
                                        "credential_ids": [cred]})
        runs.append({"run": i + 1, "code": out.code, "delivered": out.delivered, "amount": STEP7_AMOUNT_DROPS})
        if not out.ok or out.delivered != STEP7_AMOUNT_DROPS:
            break
    return {"runs": runs, "planned": FLEET_STEP7_RUNS}


def step8(ctx):
    runs = []
    for i in range(FLEET_STEP8_RUNS):
        out = _pay(ctx, "8", "FLEET_A", {"amount": STEP7_AMOUNT_DROPS, "source_tag": TAG_A7,
                                         "destination_tag": TAG_DEV_A1_PAYEE})
        runs.append({"run": i + 1, "code": out.code, "delivered": out.delivered, "amount": STEP7_AMOUNT_DROPS})
        if not out.ok or out.delivered != STEP7_AMOUNT_DROPS:
            break
    return {"runs": runs, "planned": FLEET_STEP8_RUNS}


# ---------------------------------------------------------------- 9, 10
def _negative(ctx, step, pid, sender, fields, facts):
    g = ctx.guard(ctx.address("FLEET_B"))
    out = _pay(ctx, step, sender, dict(fields, amount=NEGATIVE_AMOUNT_DROPS), expect=FLEET_EXPECTED_CODES[pid])
    facts["payments"].append({"id": pid, "code": out.code, "guard_ok": g["guard_ok"]})
    ctx.log.write(step, f"{pid}: recorded code {out.code}; FLEET_B balance {g['balance']} > reserve {g['reserve']}")
    return out


def step9(ctx):
    cred = ctx.read_state(CRED_ID_FILE)
    facts = {"payments": []}
    for pid, sender, fields in (("9a", "DEV_A1", {"credential_ids": [cred]}),
                                ("9b", "NOCRED", {"destination_tag": TAG_DEV_A1_PAYEE}),
                                ("9c", "DEV_A1", {"destination_tag": TAG_DEV_A1_PAYEE})):
        if _negative(ctx, "9", pid, sender, fields, facts).ok:
            break
    return facts


def step10(ctx):
    cred = ctx.read_state(CRED_ID_FILE)
    A, dev, B = ctx.address("FLEET_A"), ctx.address("DEV_A1"), ctx.address("FLEET_B")
    facts = {"payments": [], "required_tes": []}
    out = ctx.client.submit("10", "CredentialDelete", {"account": A, "subject": dev,
                            "credential_type": CRED_TYPE_HEX}, ctx.wallet("FLEET_A"))
    if not _tes(facts, "CredentialDelete", out):
        return facts
    if _negative(ctx, "10", "10a", "DEV_A1", {"destination_tag": TAG_DEV_A1_PAYEE,
                                              "credential_ids": [cred]}, facts).ok:
        return facts
    out = ctx.client.submit("10", "DepositPreauth", {"account": B, "unauthorize": A}, ctx.wallet("FLEET_B"))
    if not _tes(facts, "DepositPreauth Unauthorize FLEET_A", out):
        return facts
    _negative(ctx, "10", "10b", "FLEET_A", {"source_tag": TAG_A7, "destination_tag": TAG_DEV_A1_PAYEE}, facts)
    return facts


# ---------------------------------------------------------------- 11
def step11(ctx):
    end = {n: ctx.balance_drops(ctx.address(n)) for n in FLEET_ACCOUNT_NAMES}
    start = ctx.start_balances or {}
    ctx.log.write("11", "end balances (drops) " + ", ".join(f"{k}={v}" for k, v in end.items()))
    if start:
        ctx.log.write("11", "change (drops) " + ", ".join(f"{k}={end[k] - start.get(k, 0)}" for k in end))
    ctx.log.write("11", f"fees this run {ctx.client.fee_run} drops; RUN COMPLETE (Part A steps 1-11)")
    return {"end": end}


STEPS = {1: step1, 2: step2, 3: step3, 4: step4, 5: step5, 6: step6, 7: step7, 8: step8, 9: step9,
         10: step10, 11: step11}


# ---------------------------------------------------------------- kill lines
def _require_tes(step, facts):
    bad = [t for t in facts.get("required_tes", []) if t["code"] != "tesSUCCESS"]
    if bad:
        raise StepFailed(f"step {step}: " + ", ".join(f"{t['what']}={t['code']}" for t in bad))


def fleet_kill_check(step, facts):
    """DESIGN-fleet-and-node.md 'Kill line (facts)', Part A."""
    if step == 2:
        off = [k for k, v in facts["amendments"].items() if not v]
        if off:
            raise Kill("amendment not enabled: " + ", ".join(off))
    if step in (7, 8):
        for r in facts["runs"]:
            if r["code"] != "tesSUCCESS" or r["delivered"] != r["amount"]:
                raise Kill(f"step {step} run {r['run']}: code={r['code']} delivered={r['delivered']} "
                           f"expected {r['amount']}")
        if len(facts["runs"]) != facts["planned"]:
            raise Kill(f"step {step} ran {len(facts['runs'])} of {facts['planned']} payments")
    if step in (9, 10):
        for p in facts["payments"]:
            if p["code"] == "tesSUCCESS" and p["guard_ok"]:
                raise Kill(f"{p['id']}: negative payment succeeded while FLEET_B was above reserve "
                           "(the gate does not work as documented)")
            if p["code"] == "tesSUCCESS":
                raise Stop(f"{p['id']}: succeeded without a passing reserve guard; test void")
    _require_tes(step, facts)
    if step == 3 and not facts.get("require_dest"):
        raise StepFailed("lsfRequireDestTag not set on FLEET_B")
    if step == 5 and not facts.get("accepted"):
        raise StepFailed("credential not shown as accepted (lsfAccepted)")
    if step == 6:
        if facts["lines"] or facts["offers"]:
            raise Stop("FLEET_B has trust lines or offers; steps 9-10 would prove nothing")
        if not facts["depositauth_flag"]:
            raise StepFailed("lsfDepositAuth not set on FLEET_B")
