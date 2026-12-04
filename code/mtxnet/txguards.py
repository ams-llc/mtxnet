"""Endpoint, transaction-type and RPC checks for the guarded client. All checks run before anything is sent."""
import re
from dataclasses import dataclass
from .config import (ALLOWED_ENDPOINTS, ALLOWED_RPC, ASF_DEPOSIT_AUTH, LIVE_SETTLE_DELAY, MAX_PAYMENT_DROPS,
                     NODE_ONLY_ASF, NODE_ONLY_RPC, NODE_ONLY_TX, TESTNET_CHANNEL_TX)
from .errors import Refusal


@dataclass(frozen=True)
class TxRules:
    """Per-run shape rules, parsed from the run authorization. The default is the 20-Oct-26 run:
    AccountSet asfDepositAuth only, credential preauth only, no tags."""
    accountset_flags: frozenset = frozenset({ASF_DEPOSIT_AUTH})
    preauth_modes: frozenset = frozenset({"authorize_credentials", "unauthorize_credentials"})
    tags_allowed: bool = False
    # The run authorization's "Payment cap N test XRP per Payment (N drops)"; never above
    # MAX_PAYMENT_DROPS, which check_tx applies as well.
    max_payment_drops: int = MAX_PAYMENT_DROPS


DEFAULT_RULES = TxRules()
TF_CLOSE_FLAG = 0x00020000      # PaymentChannelClaim tfClose (same value as nodegate.TF_CLOSE)


@dataclass(frozen=True)
class ChannelRules:
    """G11 (live rw3, channel runs only): the channel caps from the fund and the fleet_manager key view.
    key_view() -> (active claim public key, frozenset of public keys bound to an open or retired channel)."""
    create_cap_drops: int
    fund_cap_drops: int
    key_view: object
_PREAUTH_KEYS = ("authorize", "unauthorize", "authorize_credentials", "unauthorize_credentials")
_UINT32 = 2 ** 32      # https://xrpl.org/docs/concepts/transactions/source-and-destination-tags

_HASH256 = re.compile(r"[0-9A-Fa-f]{64}")


def normalize_url(url):
    u = (url or "").strip()
    return u if u.endswith("/") else u + "/"


def check_endpoint(url):
    if normalize_url(url) not in ALLOWED_ENDPOINTS:
        raise Refusal(f"endpoint refused (testnet only, no server switching): {url!r}")
    return normalize_url(url)


_ALLOWED_FIELDS = {
    "DIDSet": {"account", "uri"},
    "CredentialCreate": {"account", "subject", "credential_type", "expiration"},
    "CredentialAccept": {"account", "issuer", "credential_type"},
    "CredentialDelete": {"account", "subject", "issuer", "credential_type"},
    "AccountSet": {"account", "set_flag"},
    "DepositPreauth": {"account", "authorize", "unauthorize", "authorize_credentials", "unauthorize_credentials"},
    "Payment": {"account", "destination", "amount", "credential_ids", "source_tag", "destination_tag"},
    # G11 (live rw3): only reachable with channel_ok (channel runs)
    "PaymentChannelCreate": {"account", "destination", "amount", "settle_delay", "public_key", "destination_tag"},
    "PaymentChannelFund": {"account", "channel", "amount"},
    "PaymentChannelClaim": {"account", "channel", "balance", "amount", "signature", "public_key", "flags"},
}


def _channel_rules(tx_type, fields, known, channel):
    """G11: the channel rules. Called after the field and sender checks."""
    if not isinstance(channel, ChannelRules):
        raise Refusal(f"{tx_type}: no channel caps and fleet_manager key view given; refused (fail closed)")

    def drops(k):
        v = fields.get(k)
        if not (isinstance(v, str) and v.isdigit() and int(v) > 0):
            raise Refusal(f"{tx_type} {k} must be XRP drops, got {v!r}")
        return int(v)
    if tx_type == "PaymentChannelCreate":
        if drops("amount") > channel.create_cap_drops:
            raise Refusal(f"PaymentChannelCreate amount {fields['amount']} above the channel create cap "
                          f"{channel.create_cap_drops} drops")
        if fields.get("destination") not in known or fields["destination"] == fields["account"]:
            raise Refusal("PaymentChannelCreate destination must be another known account")
        if fields.get("settle_delay") != LIVE_SETTLE_DELAY:
            raise Refusal(f"PaymentChannelCreate settle_delay must be {LIVE_SETTLE_DELAY}")
        if fields.get("destination_tag") != 0 or isinstance(fields.get("destination_tag"), bool):
            raise Refusal("PaymentChannelCreate destination_tag must be 0")
        active, bound = channel.key_view()
        pk = str(fields.get("public_key", "")).upper()
        if not active or pk != str(active).upper():
            raise Refusal("PaymentChannelCreate public_key is not fleet_manager's active claim key")
        if pk in {str(b).upper() for b in bound}:
            raise Refusal("PaymentChannelCreate public_key is already bound to another channel")
    elif tx_type == "PaymentChannelFund":
        if drops("amount") > channel.fund_cap_drops:
            raise Refusal(f"PaymentChannelFund amount {fields['amount']} above the channel fund cap "
                          f"{channel.fund_cap_drops} drops")
        if not _HASH256.fullmatch(str(fields.get("channel", ""))):
            raise Refusal("PaymentChannelFund channel must be a 64-hex ID")
    else:
        flags = fields.get("flags", 0)
        if not isinstance(flags, int) or isinstance(flags, bool) or flags not in (0, TF_CLOSE_FLAG):
            raise Refusal(f"PaymentChannelClaim flags {flags!r}: only 0 or tfClose (no tfRenew)")
        if not _HASH256.fullmatch(str(fields.get("channel", ""))):
            raise Refusal("PaymentChannelClaim channel must be a 64-hex ID")
        if "balance" in fields or "amount" in fields:
            if drops("balance") > drops("amount"):
                raise Refusal("PaymentChannelClaim balance above amount")


def _uint32(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < _UINT32


def check_tx(tx_type, fields, allowed_types, known_addresses, rules=None, channel_ok=False, channel=None):
    """channel_ok (G11, live rw3, channel runs only): the three channel types pass the node-only check and
    get the channel rules (channel: ChannelRules). SignerListSet stays refused."""
    rules = rules or DEFAULT_RULES
    node_only = (NODE_ONLY_TX - TESTNET_CHANNEL_TX) if channel_ok else NODE_ONLY_TX
    if tx_type in node_only:
        raise Refusal(f"{tx_type} is node gate only (DESIGN-fleet-and-node.md Part B); "
                      "the testnet gate never sends it")
    if tx_type not in allowed_types:
        raise Refusal(f"transaction type {tx_type!r} is not in the FUND allowed list")
    extra = set(fields) - _ALLOWED_FIELDS.get(tx_type, set())
    if extra:
        raise Refusal(f"{tx_type}: fields not allowed by FUND/design: {sorted(extra)}")
    known = set(known_addresses)
    if fields.get("account") not in known:
        raise Refusal(f"{tx_type}: sender is not one of the four test accounts")
    if tx_type in TESTNET_CHANNEL_TX:
        _channel_rules(tx_type, fields, known, channel)
    if tx_type == "AccountSet":
        flag = fields.get("set_flag")
        if flag in NODE_ONLY_ASF:
            raise Refusal(f"AccountSet asfDisableMaster ({flag}) is node gate only")
        if flag not in rules.accountset_flags:
            raise Refusal("AccountSet allowed only with set_flag in "
                          f"{sorted(rules.accountset_flags)} (asfDepositAuth 9, asfRequireDest 1 as the fund names)")
    if tx_type == "CredentialCreate" and "expiration" in fields and not (
            _uint32(fields["expiration"]) and fields["expiration"] > 0):
        raise Refusal("CredentialCreate expiration must be a UInt32 of seconds since the Ripple Epoch")
    if tx_type == "DepositPreauth":
        present = [k for k in _PREAUTH_KEYS if fields.get(k)]
        if len(present) != 1:
            raise Refusal("DepositPreauth needs exactly one of Authorize / Unauthorize / "
                          "AuthorizeCredentials / UnauthorizeCredentials")
        mode = present[0]
        if mode not in rules.preauth_modes:
            raise Refusal(f"DepositPreauth {mode} is not allowed by the fund")
        if mode in ("authorize", "unauthorize") and fields[mode] not in known:
            raise Refusal(f"DepositPreauth {mode}: address is not one of the test accounts")
    if tx_type == "Payment":
        for k in ("source_tag", "destination_tag"):
            if k in fields:
                if not rules.tags_allowed:
                    raise Refusal(f"Payment {k}: tags are not allowed by the fund")
                if not _uint32(fields[k]):
                    raise Refusal(f"Payment {k} must be a 32-bit unsigned integer, got {fields[k]!r}")
    if tx_type == "Payment":
        amt = fields.get("amount")
        if not (isinstance(amt, str) and amt.isdigit()):
            raise Refusal("Payment allowed in XRP drops only (no token amounts)")
        cap = min(rules.max_payment_drops, MAX_PAYMENT_DROPS)
        if int(amt) <= 0 or int(amt) > cap:
            raise Refusal(f"Payment amount {amt} drops outside 1..{cap}")
        if fields.get("destination") not in known:
            raise Refusal("Payment destination is not one of the four test accounts")
        ids = fields.get("credential_ids")
        if ids is not None:
            # xrpl-py 5.2.0 checks only empty/count/duplicates, not the ID format
            if not (isinstance(ids, list) and 1 <= len(ids) <= 8 and len(set(ids)) == len(ids)
                    and all(isinstance(i, str) and _HASH256.fullmatch(i) for i in ids)):
                raise Refusal("Payment credential_ids must be 1-8 distinct 64-hex ledger entry IDs")


def check_rpc(method, allowed=ALLOWED_RPC):
    if method in NODE_ONLY_RPC:
        raise Refusal(f"RPC {method!r} is node gate only; the testnet gate never calls it")
    if method not in allowed:
        raise Refusal(f"RPC {method!r} is not in the FUND read-only list")
