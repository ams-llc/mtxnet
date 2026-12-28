"""Endpoint, transaction-type and RPC checks for the guarded client. All checks run before anything is sent."""
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from .config import (ALLOWED_ENDPOINTS, ALLOWED_RPC, ASF_DEPOSIT_AUTH, FLEET_CLAIM_BALANCE_CAP_DROPS,
                     FLEET_MAX_ACCOUNTS, FLEET_MAX_PAYMENT_DROPS, FLEET_STAGE1_URL,
                     FLEET_STAGE_ACCOUNT_COUNTS, FLEET_STAGE_ENDPOINTS, GENESIS_ADDRESS,
                     LIVE_SETTLE_DELAY, MAX_PAYMENT_DROPS, NODE_ONLY_ASF, NODE_ONLY_RPC,
                     NODE_ONLY_TX, TESTNET_CHANNEL_TX)
from .errors import Refusal


@dataclass(frozen=True)
class TxRules:
    """Per-run shape rules, parsed from the run policy. The default is the first testnet run:
    AccountSet asfDepositAuth only, credential preauth only, no tags."""
    accountset_flags: frozenset = frozenset({ASF_DEPOSIT_AUTH})
    preauth_modes: frozenset = frozenset({"authorize_credentials", "unauthorize_credentials"})
    tags_allowed: bool = False
    # The run policy's "Payment cap N test XRP per Payment (N drops)"; never above
    # MAX_PAYMENT_DROPS, which check_tx applies as well.
    max_payment_drops: int = MAX_PAYMENT_DROPS
    fleet_mode: bool = False


DEFAULT_RULES = TxRules()
TF_CLOSE_FLAG = 0x00020000      # PaymentChannelClaim tfClose (same value as nodegate.TF_CLOSE)


@dataclass(frozen=True)
class ChannelRules:
    """Channel runs only: the channel caps from the run policy and the fleet_manager key view.
    key_view() -> (active claim public key, frozenset of public keys bound to an open or retired channel)."""
    create_cap_drops: int
    fund_cap_drops: int
    key_view: object
    settle_delay: int = LIVE_SETTLE_DELAY
    claim_balance_cap_drops: int = None
_PREAUTH_KEYS = ("authorize", "unauthorize", "authorize_credentials", "unauthorize_credentials")
_UINT32 = 2 ** 32      # https://xrpl.org/docs/concepts/transactions/source-and-destination-tags

_HASH256 = re.compile(r"[0-9A-Fa-f]{64}")


def normalize_url(url):
    u = (url or "").strip()
    return u if u.endswith("/") else u + "/"


def check_endpoint(url, stage=None):
    u = normalize_url(url)
    if stage is None:
        if u not in ALLOWED_ENDPOINTS:
            raise Refusal(f"endpoint refused (testnet only, no server switching): {url!r}")
        return u
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ENDPOINTS:
        raise Refusal(f"endpoint refused: unknown fleet stage {stage!r}")
    if u not in FLEET_STAGE_ENDPOINTS[stage]:
        raise Refusal(f"endpoint refused for fleet stage {stage}: {url!r}")
    return u


_CLASSIC_ADDR = re.compile(r"^r[1-9A-HJ-NP-Za-km-z]{24,34}$")


def check_fleet_known_accounts(list_text, expected_sha256, stage):
    """Fleet known-accounts check (FD-9).
    Takes the list text (str or bytes: the GET body the container batch's client passes in, or a file's
    bytes) and the recorded SHA-256 of that list, verifies the hash, then validates the stage rule.
    No file or network access. Returns (frozenset(accounts), sha256_hex). Fail closed on a missing or
    malformed expected hash, a hash mismatch, non-UTF-8 text, invalid stage, malformed or blank line,
    duplicates, wrong line count, count above FLEET_MAX_ACCOUNTS, or missing genesis address in Stage 1."""
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"known-accounts refused: unknown fleet stage {stage!r}")
    if isinstance(list_text, str):
        raw = list_text.encode("utf-8")
    elif isinstance(list_text, (bytes, bytearray)):
        raw = bytes(list_text)
    else:
        raise Refusal(f"known-accounts refused: list text must be str or bytes, got {type(list_text).__name__}")
    if not isinstance(expected_sha256, str) or not _HASH256.fullmatch(expected_sha256.strip()):
        raise Refusal("known-accounts refused: expected SHA-256 missing or not 64 hex characters")
    digest = hashlib.sha256(raw).hexdigest().upper()
    if digest != expected_sha256.strip().upper():
        raise Refusal(f"known-accounts refused: SHA-256 {digest} does not equal the recorded {expected_sha256.strip().upper()}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal("known-accounts list is not valid UTF-8") from None
    lines = text.splitlines()
    if any(not ln or ln != ln.strip() or not _CLASSIC_ADDR.fullmatch(ln) for ln in lines):
        raise Refusal("known-accounts list contains an invalid or blank address line")
    accounts = frozenset(lines)
    if len(accounts) != len(lines):
        raise Refusal("known-accounts list contains duplicate addresses")
    expected = FLEET_STAGE_ACCOUNT_COUNTS[stage]
    if len(accounts) > FLEET_MAX_ACCOUNTS or len(accounts) != expected:
        raise Refusal(f"known-accounts line count {len(accounts)} != expected {expected} for stage {stage} "
                      f"(max {FLEET_MAX_ACCOUNTS})")
    if stage == 1 and GENESIS_ADDRESS not in accounts:
        raise Refusal(f"stage 1 known-accounts list must include genesis address {GENESIS_ADDRESS}")
    return accounts, digest


def load_fleet_known_accounts(path, stage, expected_sha256=None):
    """Load and validate a stage-bound known-accounts.txt file. Returns (frozenset(accounts), sha256_hex).
    Fail closed on missing file, invalid stage, malformed line, duplicates, wrong line count,
    count above FLEET_MAX_ACCOUNTS, or missing genesis address in Stage 1."""
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"known-accounts refused: unknown fleet stage {stage!r}")
    p = Path(path)
    if not p.is_file():
        raise Refusal(f"known-accounts file missing for stage {stage}: {p}")
    raw = p.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Refusal(f"known-accounts file is not valid UTF-8: {p}") from None
    lines = text.splitlines()
    if any(not ln or ln != ln.strip() or not _CLASSIC_ADDR.fullmatch(ln) for ln in lines):
        raise Refusal(f"known-accounts file contains an invalid or blank address line: {p}")
    accounts = frozenset(lines)
    if len(accounts) != len(lines):
        raise Refusal(f"known-accounts file contains duplicate addresses: {p}")
    expected = FLEET_STAGE_ACCOUNT_COUNTS[stage]
    if len(accounts) > FLEET_MAX_ACCOUNTS or len(accounts) != expected:
        raise Refusal(f"known-accounts line count {len(accounts)} != expected {expected} for stage {stage} "
                      f"(max {FLEET_MAX_ACCOUNTS})")
    if stage == 1 and GENESIS_ADDRESS not in accounts:
        raise Refusal(f"stage 1 known-accounts list must include genesis address {GENESIS_ADDRESS}")
    digest = hashlib.sha256(raw).hexdigest().upper()
    if expected_sha256 is not None:
        return check_fleet_known_accounts(raw, expected_sha256, stage)
    return accounts, digest


_ALLOWED_FIELDS = {
    "DIDSet": {"account", "uri"},
    "CredentialCreate": {"account", "subject", "credential_type", "expiration"},
    "CredentialAccept": {"account", "issuer", "credential_type"},
    "CredentialDelete": {"account", "subject", "issuer", "credential_type"},
    "AccountSet": {"account", "set_flag"},
    "DepositPreauth": {"account", "authorize", "unauthorize", "authorize_credentials", "unauthorize_credentials"},
    "Payment": {"account", "destination", "amount", "credential_ids", "source_tag", "destination_tag"},
    # only reachable with channel_ok (channel runs)
    "PaymentChannelCreate": {"account", "destination", "amount", "settle_delay", "public_key", "destination_tag"},
    "PaymentChannelFund": {"account", "channel", "amount"},
    "PaymentChannelClaim": {"account", "channel", "balance", "amount", "signature", "public_key", "flags"},
}


def _channel_rules(tx_type, fields, known, channel, fleet_mode=False):
    """The channel rules. Called after the field and sender checks."""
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
        if fields.get("settle_delay") != channel.settle_delay:
            raise Refusal(f"PaymentChannelCreate settle_delay must be {channel.settle_delay}")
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
            bal = drops("balance")
            amt = drops("amount")
            if bal > amt:
                raise Refusal("PaymentChannelClaim balance above amount")
            cap = channel.claim_balance_cap_drops
            if fleet_mode:
                cap = FLEET_CLAIM_BALANCE_CAP_DROPS if cap is None else min(cap, FLEET_CLAIM_BALANCE_CAP_DROPS)
            if cap is not None and bal > cap:
                raise Refusal(f"PaymentChannelClaim balance {bal} above claim balance cap {cap} drops")


def _uint32(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < _UINT32


def check_tx(tx_type, fields, allowed_types, known_addresses, rules=None, channel_ok=False, channel=None):
    """channel_ok (channel runs only): the three channel types pass the node-only check and
    get the channel rules (channel: ChannelRules). SignerListSet stays refused."""
    rules = rules or DEFAULT_RULES
    node_only = (NODE_ONLY_TX - TESTNET_CHANNEL_TX) if channel_ok else NODE_ONLY_TX
    if tx_type in node_only:
        raise Refusal(f"{tx_type} is node gate only; "
                      "the testnet gate never sends it")
    if tx_type not in allowed_types:
        raise Refusal(f"transaction type {tx_type!r} is not in the allowed list")
    extra = set(fields) - _ALLOWED_FIELDS.get(tx_type, set())
    if extra:
        raise Refusal(f"{tx_type}: fields not allowed by the run policy: {sorted(extra)}")
    known = set(known_addresses)
    if fields.get("account") not in known:
        raise Refusal(f"{tx_type}: sender is not one of the four test accounts")
    if tx_type in TESTNET_CHANNEL_TX:
        _channel_rules(tx_type, fields, known, channel, fleet_mode=rules.fleet_mode)
    if tx_type == "AccountSet":
        flag = fields.get("set_flag")
        if flag in NODE_ONLY_ASF:
            raise Refusal(f"AccountSet asfDisableMaster ({flag}) is node gate only")
        if flag not in rules.accountset_flags:
            raise Refusal("AccountSet allowed only with set_flag in "
                          f"{sorted(rules.accountset_flags)} (asfDepositAuth 9, asfRequireDest 1 as the policy names)")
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
            raise Refusal(f"DepositPreauth {mode} is not allowed by the run policy")
        if mode in ("authorize", "unauthorize") and fields[mode] not in known:
            raise Refusal(f"DepositPreauth {mode}: address is not one of the test accounts")
    if tx_type == "Payment":
        for k in ("source_tag", "destination_tag"):
            if k in fields:
                if not rules.tags_allowed:
                    raise Refusal(f"Payment {k}: tags are not allowed by the run policy")
                if not _uint32(fields[k]):
                    raise Refusal(f"Payment {k} must be a 32-bit unsigned integer, got {fields[k]!r}")
    if tx_type == "Payment":
        amt = fields.get("amount")
        if not (isinstance(amt, str) and amt.isdigit()):
            raise Refusal("Payment allowed in XRP drops only (no token amounts)")
        ceiling = FLEET_MAX_PAYMENT_DROPS if rules.fleet_mode else MAX_PAYMENT_DROPS
        cap = min(rules.max_payment_drops, ceiling)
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


def check_rpc(method, allowed=ALLOWED_RPC, stage=None, endpoint=None):
    if method == "ledger_accept" and stage == 1 and not isinstance(stage, bool):
        if endpoint is not None and normalize_url(endpoint) == FLEET_STAGE1_URL:
            return
        raise Refusal(f"RPC {method!r} is allowed in Stage 1 only on {FLEET_STAGE1_URL}")
    if method in NODE_ONLY_RPC:
        raise Refusal(f"RPC {method!r} is node gate only; the testnet gate never calls it")
    if method not in allowed:
        raise Refusal(f"RPC {method!r} is not in the allowed read-only list")
