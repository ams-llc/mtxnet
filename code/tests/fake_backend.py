"""Offline fake XRPL backend. Models just enough ledger behaviour (DepositAuth,
credential preauth, below-reserve exception) for the runner's gates and kill checks.
No network, no xrpl-py."""
import hashlib
import secrets as _rnd

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
FAUCET = 100_000_000
FEE = 10
BASE, INC = 1_000_000, 200_000


def fake_seed():
    return "sEd" + "".join(_rnd.choice(B58) for _ in range(26))


class FakeWallet:
    def __init__(self, address, seed):
        self.address, self._seed = address, seed

    def __repr__(self):
        return f"<FakeWallet {self.address}>"


class FakeBackend:
    def __init__(self, endpoint, *, gate_broken=False, delivered_override=None,
                 amendments_off=(), force_codes=None, b_balance=None, faucet_failures=0,
                 fee=FEE, ledger=None):
        self.endpoint = endpoint
        self.gate_broken = gate_broken
        self.delivered_override = delivered_override
        self.amendments_off = set(amendments_off)
        self.force_codes = dict(force_codes or {})   # tx_type -> code
        self.b_balance = b_balance
        self.faucet_failures = faucet_failures   # next N faucet calls refuse
        self.fee = fee
        self.faucet_calls = []
        # a shared dict lets several sessions (backends) see one ledger
        self.ledger = ledger if ledger is not None else {}
        self.accounts = self.ledger.setdefault("accounts", {})
        self.seed_to_addr = {}
        self.dids = self.ledger.setdefault("dids", {})
        self.creds = self.ledger.setdefault("creds", {})
        self.preauth = self.ledger.setdefault("preauth", set())
        self.submitted, self.requests, self.request_log = [], [], []
        self.n = 0

    # --- wallets
    @staticmethod
    def addr_of(seed):
        return "r" + hashlib.sha256(seed.encode()).hexdigest()[:30]

    def _faucet_gate(self, what):
        self.faucet_calls.append(what)
        if self.faucet_failures:
            self.faucet_failures -= 1
            from mtxnet.errors import FaucetRefused
            raise FaucetRefused("fake faucet: 503")

    def new_funded_wallet(self):
        self._faucet_gate("new")
        seed = fake_seed()
        addr = self.addr_of(seed)
        self.seed_to_addr[seed] = addr
        self.accounts[addr] = {"balance": FAUCET, "flags": 0, "owners": 0}
        return addr, seed

    def top_up(self, wallet):
        self._faucet_gate("top_up " + wallet.address)
        a = self.accounts.setdefault(wallet.address, {"balance": 0, "flags": 0, "owners": 0})
        a["balance"] += FAUCET

    def wallet_from_seed(self, seed):
        return FakeWallet(self.addr_of(seed), seed)

    # --- tx
    @staticmethod
    def cred_id(subject, issuer, ctype):
        return hashlib.sha512(f"{subject}{issuer}{ctype.upper()}".encode()).hexdigest()[:64].upper()

    def submit(self, tx_type, f, wallet, fee_gate=None):
        from mtxnet.client import TxOutcome
        assert wallet.address == f["account"], "signed by the wrong wallet"
        if fee_gate:
            fee_gate(str(self.fee))
        self.n += 1
        h = hashlib.sha256(f"{self.n}{tx_type}".encode()).hexdigest().upper()
        self.submitted.append((tx_type, f))
        code = self.force_codes.get(tx_type) or self._apply(tx_type, f)
        acct = self.accounts[f["account"]]
        if code.startswith(("tes", "tec")):
            acct["balance"] -= self.fee
        delivered = None
        if tx_type == "Payment" and code == "tesSUCCESS":
            amt = int(f["amount"])
            acct["balance"] -= amt
            self.accounts[f["destination"]]["balance"] += amt
            delivered = self.delivered_override or f["amount"]
        return TxOutcome(h, code, str(self.fee), delivered)

    def _apply(self, t, f):
        a = f["account"]
        if t == "DIDSet":
            if a not in self.dids:
                self.accounts[a]["owners"] += 1
            self.dids[a] = f["uri"]
            return "tesSUCCESS"
        if t == "CredentialCreate":
            cid = self.cred_id(f["subject"], a, f["credential_type"])
            if cid in self.creds:
                return "tecDUPLICATE"
            self.creds[cid] = {"Subject": f["subject"], "Issuer": a, "Flags": 0,
                               "CredentialType": f["credential_type"].upper(), "index": cid}
            return "tesSUCCESS"
        if t == "CredentialAccept":
            cid = self.cred_id(a, f["issuer"], f["credential_type"])
            if cid not in self.creds:
                return "tecNO_ENTRY"
            self.creds[cid]["Flags"] |= 0x00010000
            self.accounts[a]["owners"] += 1
            return "tesSUCCESS"
        if t == "CredentialDelete":
            cid = self.cred_id(f["subject"], a, f["credential_type"])
            if self.creds.pop(cid, None) is None:
                return "tecNO_ENTRY"
            self.accounts[f["subject"]]["owners"] -= 1
            return "tesSUCCESS"
        if t == "AccountSet":
            if f["set_flag"] == 9:
                self.accounts[a]["flags"] |= 0x01000000
                if self.b_balance is not None:
                    self.accounts[a]["balance"] = self.b_balance
            return "tesSUCCESS"
        if t == "DepositPreauth":
            for c in f["authorize_credentials"]:
                key = (a, c["issuer"], c["credential_type"].upper())
                if key in self.preauth:
                    return "tecDUPLICATE"
                self.preauth.add(key)
            self.accounts[a]["owners"] += 1
            return "tesSUCCESS"
        if t == "Payment":
            d = self.accounts[f["destination"]]
            if self.gate_broken or not d["flags"] & 0x01000000:
                return "tesSUCCESS"
            ids = f.get("credential_ids")
            if ids:
                for cid in ids:
                    c = self.creds.get(cid)
                    if c is None or not c["Flags"] & 0x00010000 or c["Subject"] != a:
                        return "tecBAD_CREDENTIALS"
                    if (f["destination"], c["Issuer"], c["CredentialType"]) not in self.preauth:
                        return "tecNO_PERMISSION"
                return "tesSUCCESS"
            if d["balance"] <= BASE and int(f["amount"]) <= BASE:
                return "tesSUCCESS"    # below-reserve exception
            return "tecNO_PERMISSION"
        return "temDISABLED"

    # --- read-only
    def request(self, method, p):
        self.requests.append(method)
        self.request_log.append((method, dict(p)))
        if method == "feature":
            names = ["DID", "Credentials", "DepositAuth", "DepositPreauth", "fixCleanup3_4_0"]
            return {"features": {f"H{i}": {"name": n, "enabled": n not in self.amendments_off
                                           and n != "fixCleanup3_4_0"} for i, n in enumerate(names)}}
        if method == "server_info":
            return {"info": {"validated_ledger": {"reserve_base_xrp": 1, "reserve_inc_xrp": 0.2}}}
        if method == "account_info":
            if p["account"] not in self.accounts:
                from mtxnet.errors import AccountNotFound
                raise AccountNotFound(p["account"])
            x = self.accounts[p["account"]]
            return {"account_data": {"Balance": str(x["balance"]), "Flags": x["flags"],
                                     "OwnerCount": x["owners"]}}
        if method == "account_objects":
            a, t = p["account"], p.get("type")
            if t == "did":
                return {"account_objects": [{"LedgerEntryType": "DID"}] if a in self.dids else []}
            if t == "credential":
                return {"account_objects": [dict(c) for c in self.creds.values()
                                            if a in (c["Subject"], c["Issuer"])]}
            if t == "deposit_preauth":
                return {"account_objects": [
                    {"LedgerEntryType": "DepositPreauth", "AuthorizeCredentials": [
                        {"Credential": {"Issuer": i, "CredentialType": ct}}]}
                    for (o, i, ct) in self.preauth if o == a]}
            return {"account_objects": []}
        if method == "account_lines":
            return {"lines": []}
        if method == "account_offers":
            return {"offers": []}
        if method == "deposit_authorized":
            d = self.accounts[p["destination_account"]]
            return {"deposit_authorized": self.gate_broken or not d["flags"] & 0x01000000}
        raise AssertionError(f"fake has no {method}")
