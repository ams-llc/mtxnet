"""Step 1: keys and faucet.
- Seeds already present are loaded, never regenerated or overwritten (SCRIPTS rw3 L86-93).
- Missing accounts get a new ed25519 key + faucet funding, saved immediately one by one,
  only if the FUND allows key generation.
- Long-run funds: an account gets a faucet top-up only when below reserve + N XRP
  (FUND-draft-long-run.md L7). Two refusals in a row is a kill (L9), enforced by the client.
- Writes the descriptor files step 3 hashes, if missing (SCRIPTS rw3 L95-98).
Logs addresses only."""
import json

from ..config import ACCOUNT_NAMES
from ..errors import Stop

STEP = 1
TITLE = "keys and faucet"
DESCRIPTOR = {"class": "MTXNET testnet test device", "credential_type": "DEVICE_V1"}


def run(ctx):
    present = ctx.keys.present()
    missing = [n for n in ACCOUNT_NAMES if n not in present]
    generated = []
    if missing:
        if not ctx.policy or not ctx.policy.keygen_allowed:
            raise Stop("seeds missing for " + ", ".join(missing) + " and FUND does not allow key generation")
        for n in missing:
            address, seed = ctx.client.new_funded_wallet()
            ctx.keys.save_one(n, seed)
            del seed
            ctx.addr[n] = address
            generated.append(n)
            ctx.log.write("1", f"{n} generated and funded, address {address}")
    ctx.load_wallets()
    topped = []
    thr = ctx.policy.topup_below_reserve_plus_drops if ctx.policy else None
    for n in ACCOUNT_NAMES:
        a = ctx.address(n)
        bal = ctx.balance_drops(a, missing_ok=True)
        if n in generated or thr is None:
            continue
        need = ctx.reserve_drops(a, missing_ok=True) + thr
        if bal < need:
            ctx.client.top_up(ctx.wallet(n), n)
            topped.append(n)
            ctx.log.write("1", f"{n} topped up from faucet (was {bal} < {need} drops)")
    for n in ("DEVICE_A", "DEVICE_B"):
        p = ctx.state_path(f"{n}.descriptor.json")
        if not p.is_file():
            ctx.write_state(p.name, json.dumps(dict(device=n, **DESCRIPTOR)))
            ctx.log.write("1", f"created {p.name} (no personal data)")
    balances = {n: ctx.balance_drops(ctx.address(n)) for n in ACCOUNT_NAMES}
    ctx.start_balances = balances
    ctx.log.write("1", "balances (drops) " + ", ".join(f"{k}={v}" for k, v in balances.items()))
    return {"generated": generated, "topped_up": topped, "balances": balances}
