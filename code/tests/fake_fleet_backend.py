"""Offline fake ledger for the fleet runner (DESIGN-fleet-and-node.md Part A). Extends the
base fake with RequireDest (asfRequireDest 1 -> lsfRequireDestTag 0x00020000), DepositPreauth
by address (Authorize / Unauthorize), Source/DestinationTag on Payment, and the `fee` read.
The code for a Payment to a RequireDest account without a tag is not documented (design,
'Could not verify'); the fake returns tecDST_TAG_NEEDED only so the runner has a code to record."""
from tests.fake_backend import BASE, FakeBackend

LSF_REQUIRE_DEST = 0x00020000
LSF_DEPOSIT_AUTH = 0x01000000


class FakeFleetBackend(FakeBackend):
    def __init__(self, endpoint, **kw):
        super().__init__(endpoint, **kw)
        self.preauth_addr = self.ledger.setdefault("preauth_addr", set())

    def _apply(self, t, f):
        a = f["account"]
        if t == "AccountSet":
            if f["set_flag"] == 1:
                self.accounts[a]["flags"] |= LSF_REQUIRE_DEST
                return "tesSUCCESS"
            return super()._apply(t, f)
        if t == "DepositPreauth":
            if f.get("authorize"):
                key = (a, f["authorize"])
                if key in self.preauth_addr:
                    return "tecDUPLICATE"
                self.preauth_addr.add(key)
                self.accounts[a]["owners"] += 1
                return "tesSUCCESS"
            if f.get("unauthorize"):
                key = (a, f["unauthorize"])
                if key not in self.preauth_addr:
                    return "tecNO_ENTRY"
                self.preauth_addr.discard(key)
                self.accounts[a]["owners"] -= 1
                return "tesSUCCESS"
            return super()._apply(t, f)
        if t == "Payment":
            d = self.accounts[f["destination"]]
            if d["flags"] & LSF_REQUIRE_DEST and f.get("destination_tag") is None:
                return "tecDST_TAG_NEEDED"
            if self.gate_broken or not d["flags"] & LSF_DEPOSIT_AUTH:
                return "tesSUCCESS"
            if f.get("credential_ids"):
                return super()._apply(t, f)
            if (f["destination"], a) in self.preauth_addr:
                return "tesSUCCESS"
            if d["balance"] <= BASE and int(f["amount"]) <= BASE:
                return "tesSUCCESS"
            return "tecNO_PERMISSION"
        return super()._apply(t, f)

    def request(self, method, p):
        if method == "fee":
            self.requests.append(method)
            self.request_log.append((method, dict(p)))
            return {"drops": {"base_fee": "10", "open_ledger_fee": "10"}}
        if method == "account_objects" and p.get("type") == "deposit_preauth":
            self.requests.append(method)
            self.request_log.append((method, dict(p)))
            a = p["account"]
            objs = [{"LedgerEntryType": "DepositPreauth", "AuthorizeCredentials": [
                {"Credential": {"Issuer": i, "CredentialType": ct}}]} for (o, i, ct) in self.preauth if o == a]
            objs += [{"LedgerEntryType": "DepositPreauth", "Authorize": who}
                     for (o, who) in self.preauth_addr if o == a]
            return {"account_objects": objs}
        return super().request(method, p)
