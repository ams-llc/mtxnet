"""Reconcile (DESIGN-live-recovery-reset.md rw3, C3b.3 / C3b.6 and C3a.6 / C3a.8): compare the fleet records
(address map and expected ledger objects, no seeds) with what the ledger shows, read only.

records = {"accounts": {NAME: address}, "objects": [record, ...]}; a record is one of
  {"kind": "account", "account": NAME}                                (implicit for every mapped name)
  {"kind": "flag", "account": NAME, "flag": "RequireDest" | "DepositAuth"}
  {"kind": "regular_key", "account": NAME, "regular_key": address}
  {"kind": "did", "account": NAME, "uri": HEX}
  {"kind": "credential", "issuer": NAME, "subject": NAME, "type": HEX}  (accepted)
  {"kind": "signer_list", "account": NAME, "quorum": int, "signers": [address, ...]}
  {"kind": "preauth", "account": NAME, "issuer": NAME, "type": HEX}     (AuthorizeCredentials)
  {"kind": "channel", "source": NAME, "destination": NAME, "public_key": HEX, "amount": drops}
The reader answers account(address) -> account_data or None (not found), objects(address) -> account_objects
entries, channels(address) -> account_channels entries. "consistent" needs every record present and no ledger
object of a recorded account without a record (an extra one is reported, never ignored)."""
import re
from dataclasses import dataclass, field

from xrpl.core.addresscodec import XRPLAddressCodecException, decode_account_public_key

LSF = {"RequireDest": 0x00020000, "DepositAuth": 0x01000000}
LSF_ACCEPTED = 0x00010000


@dataclass
class Report:
    missing: list = field(default_factory=list)
    extra: list = field(default_factory=list)

    @property
    def consistent(self):
        return not self.missing and not self.extra

    def text(self):
        if self.consistent:
            return "consistent"
        out = f"not consistent: {len(self.missing)} missing"
        return out + (f", {len(self.extra)} unrecorded" if self.extra else "")


def _up(x):
    return str(x or "").upper()


def channel_pub_hex(c):
    """Hex public key of one account_channels entry, upper case. rippled returns public_key in base58 ("aB...")
    and the hex form in public_key_hex (xrpl.org account_channels); a hex public_key is taken as is. "" when
    the entry has no key or the base58 does not decode."""
    h = c.get("public_key_hex")
    if h:
        return _up(h)
    pk = str(c.get("public_key") or "")
    if re.fullmatch(r"[0-9A-Fa-f]{66}", pk):
        return pk.upper()
    if not pk:
        return ""
    try:
        return decode_account_public_key(pk).hex().upper()
    except (XRPLAddressCodecException, ValueError):
        return ""

def _match(rec, obj, addr):
    t = obj.get("LedgerEntryType")
    k = rec["kind"]
    if k == "did":
        return t == "DID" and obj.get("Account", addr(rec["account"])) == addr(rec["account"]) and \
            _up(obj.get("URI")) == _up(rec["uri"])
    if k == "credential":
        return (t == "Credential" and obj.get("Issuer") == addr(rec["issuer"])
                and obj.get("Subject") == addr(rec["subject"]) and _up(obj.get("CredentialType")) == _up(rec["type"])
                and bool(int(obj.get("Flags", 0)) & LSF_ACCEPTED))
    if k == "signer_list":
        got = sorted(e["SignerEntry"]["Account"] for e in obj.get("SignerEntries", []))
        return t == "SignerList" and int(obj.get("SignerQuorum", -1)) == rec["quorum"] and got == sorted(rec["signers"])
    if k == "preauth":
        creds = [c.get("Credential", c) for c in obj.get("AuthorizeCredentials", [])]
        return t == "DepositPreauth" and any(c.get("Issuer") == addr(rec["issuer"])
                                             and _up(c.get("CredentialType")) == _up(rec["type"]) for c in creds)
    if k == "channel":
        return (t == "PayChannel" and obj.get("Destination") == addr(rec["destination"])
                and _up(obj.get("PublicKey")) == _up(rec["public_key"]) and str(obj.get("Amount")) == str(rec["amount"]))
    return False


def _owner(rec):
    return rec.get("account") or rec.get("source") or rec.get("issuer")


def reconcile(records, reader):
    accts = dict(records.get("accounts") or {})
    objs = list(records.get("objects") or [])
    rep = Report()

    def addr(name):
        return accts[name]

    data, ledger_objs = {}, {}
    for name, a in sorted(accts.items()):
        d = reader.account(a)
        data[name] = d
        if d is None:
            rep.missing.append(f"account {name}")
            continue
        ledger_objs[name] = list(reader.objects(a))
    used = set()
    for i, rec in enumerate(objs):
        k = rec["kind"]
        owner = _owner(rec)
        if k in ("account",):
            continue
        d = data.get(owner)
        if d is None:
            rep.missing.append(f"{k} of {owner}")
            continue
        if k == "flag":
            ok = bool(int(d.get("Flags", 0)) & LSF[rec["flag"]])
        elif k == "regular_key":
            ok = d.get("RegularKey") == rec["regular_key"]
        else:
            ok = False
            for name in {owner, rec.get("subject")} - {None}:
                for j, o in enumerate(ledger_objs.get(name, [])):
                    if _match(rec, o, addr):
                        used.add((name, j))
                        ok = True
            if k == "channel" and not ok:              # account_channels is the listed read for channels
                for c in reader.channels(addr(owner)):
                    if (c.get("destination_account") == addr(rec["destination"])
                            and channel_pub_hex(c) == _up(rec["public_key"])
                            and str(c.get("amount")) == str(rec["amount"])):
                        ok = True
        if not ok:
            rep.missing.append(f"{k} of {owner}")
    for name, lst in sorted(ledger_objs.items()):
        for j, o in enumerate(lst):
            if (name, j) not in used and not any(_match(r, o, addr) for r in objs if r["kind"] not in ("flag",)):
                rep.extra.append(f"{o.get('LedgerEntryType', '?')} on {name}")
    return rep


def remap(records, new_accounts):
    """The same records under a new address map (C3b: C1 names -> C3 names). new_accounts: {old NAME: new NAME
    -> address}. Returns records whose names are the new names."""
    names = {old: new for old, (new, _) in new_accounts.items()}
    out = {"accounts": {new: a for _, (new, a) in new_accounts.items()}, "objects": []}
    for rec in records.get("objects", []):
        r = dict(rec)
        for key in ("account", "source", "destination", "issuer", "subject"):
            if key in r:
                r[key] = names[r[key]]
        out["objects"].append(r)
    return out
