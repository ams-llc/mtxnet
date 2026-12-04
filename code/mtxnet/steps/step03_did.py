"""Step 3: DIDSet on DEVICE_A and DEVICE_B; URI = hex of 'sha256:<hash of descriptor>'.
Confirm one DID object each with account_objects."""
import hashlib
import json

STEP = 3
TITLE = "DIDSet on DEVICE_A and DEVICE_B (2 transactions)"
DEVICES = ("DEVICE_A", "DEVICE_B")


def descriptor_bytes(ctx, name):
    p = ctx.state_path(f"{name}.descriptor.json")
    if not p.is_file():   # SCRIPTS does not say who creates it; create a no-personal-data one
        ctx.write_state(p.name, json.dumps({"device": name, "credential_type": "DEVICE_V1",
                                            "note": "MTXNET testnet descriptor, no personal data"}))
        ctx.log.write("3", f"created {p.name} (no personal data)")
    return p.read_bytes()


def run(ctx):
    facts = {"required_tes": [], "did_objects": {}}
    for n in DEVICES:
        uri = ("sha256:" + hashlib.sha256(descriptor_bytes(ctx, n)).hexdigest()).encode().hex()
        out = ctx.client.submit("3", "DIDSet", {"account": ctx.address(n), "uri": uri}, ctx.wallet(n))
        facts["required_tes"].append({"what": f"DIDSet {n}", "code": out.code})
        if not out.ok:
            return facts
        objs = ctx.client.request("account_objects", account=ctx.address(n), type="did")["account_objects"]
        facts["did_objects"][n] = len(objs)
        ctx.log.write("3", f"{n} DID objects={len(objs)}")
        if len(objs) != 1:
            facts["required_tes"].append({"what": f"{n} DID object count", "code": f"count={len(objs)}"})
    return facts
