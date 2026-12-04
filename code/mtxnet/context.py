"""Shared run state handed to each step."""
import json
from decimal import Decimal
from pathlib import Path

from .config import ACCOUNT_NAMES, BASE_RESERVE_DROPS, OWNER_RESERVE_DROPS
from .errors import AccountNotFound, Stop


class Context:
    def __init__(self, root, keys, runlog, out, policy=None, names=ACCOUNT_NAMES):
        self.names = tuple(names)
        self.root = Path(root)
        self.keys = keys
        self.log = runlog
        self.say = out
        self.policy = policy
        self.client = None
        self._wallets = {}
        self.addr = {}
        self.start_balances = None

    def known_addresses(self):
        return tuple(self.addr.get(n) for n in self.names if self.addr.get(n))

    def load_wallets(self):
        if len(self._wallets) == len(self.names):
            return
        seeds = self.keys.load()
        for n in self.names:
            w = self.client.wallet_from_seed(seeds[n])
            self.addr[n] = w.address
            self._wallets[n] = w

    def wallet(self, name):
        self.load_wallets()
        return self._wallets[name]

    def address(self, name):
        self.load_wallets()
        return self.addr[name]

    def account_data(self, addr):
        return self.client.request("account_info", account=addr)["account_data"]

    def balance_drops(self, addr, missing_ok=False):
        try:
            return int(self.account_data(addr)["Balance"])
        except AccountNotFound:
            if missing_ok:
                return 0
            raise Stop(f"account {addr} not found on the ledger (testnet reset?)")

    def reserve_params(self):
        """base, per-object reserve in drops: from server_info when the FUND lists it
        (SCRIPTS rw3 guard), otherwise the design's figures (1 + 0.2 XRP)."""
        if "server_info" in self.client.allowed_rpc:
            vl = self.client.request("server_info")["info"]["validated_ledger"]
            return (int(Decimal(str(vl["reserve_base_xrp"])) * 1_000_000),
                    int(Decimal(str(vl["reserve_inc_xrp"])) * 1_000_000))
        return BASE_RESERVE_DROPS, OWNER_RESERVE_DROPS

    def reserve_drops(self, addr, missing_ok=False):
        base, inc = self.reserve_params()
        try:
            owners = int(self.account_data(addr).get("OwnerCount", 0))
        except AccountNotFound:
            if not missing_ok:
                raise Stop(f"account {addr} not found on the ledger")
            owners = 0
        return base + owners * inc

    def guard(self, dest):
        """Before each negative payment DEVICE_B must be above base + owner reserve."""
        bal, res = self.balance_drops(dest), self.reserve_drops(dest)
        if bal <= res:
            raise Stop(f"destination balance {bal} <= reserve {res} drops; the below-reserve "
                       "exception would void the test")
        return {"balance": bal, "reserve": res, "guard_ok": True}

    def state_path(self, name):
        return self.root / name

    def write_state(self, name, data):
        self.root.mkdir(parents=True, exist_ok=True)
        p = self.state_path(name)
        p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def read_state(self, name, as_json=False):
        p = self.state_path(name)
        if not p.is_file():
            raise Stop(f"missing {p}; run the earlier step first")
        t = p.read_text(encoding="utf-8").strip()
        return json.loads(t) if as_json else t
