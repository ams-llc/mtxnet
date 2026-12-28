"""Fleet Stage 1 ledger path.

S1.0 ledger_accept ticker (Q1), S1.1 funding/DID/credentials/DepositAuth (Q2 amounts, Q3, Q6),
S1.2 channels (Q4), and S1.3/S1.4 transaction builders (Q5). The builders are driven by fleet_s13 over
the aggregator relay.

Genesis: mtx-s1-a-orch alone carries the published
standalone genesis key as a constant and signs the 9 genesis Payments. Stage 1 only; never logged.
The key is derived from the documented standalone passphrase (D142), so no seed literal sits in code.
Every other role keeps the default GenesisHeld provider, which refuses.

Container code runs without the host-side checks. Reads only the container's own key
folder through phase_b_load_keys; never opens node signers, .env or any other key file.
"""
import hashlib
import json
import threading
import time
import urllib.error

from xrpl.constants import CryptoAlgorithm
from xrpl.core import addresscodec, keypairs
from xrpl.core.binarycodec import encode as encode_tx
from xrpl.core.binarycodec import encode_for_signing_claim
from xrpl.models.transactions import (
    AccountSet,
    AccountSetAsfFlag,
    CredentialAccept,
    CredentialCreate,
    CredentialDelete,
    DepositPreauth,
    DIDSet,
    Payment,
    PaymentChannelClaim,
    PaymentChannelCreate,
    PaymentChannelFund,
)
from xrpl.models.transactions.deposit_preauth import Credential
from xrpl.transaction import sign as xrpl_sign
from xrpl.utils import hex_to_str, str_to_hex
from xrpl.wallet import Wallet

from . import config as _cfg
from .errors import Refusal
from .fleet_runtime_runner import FLEET_FEE_CEILING_DROPS, LoadedKey, _direct_opener
from .txguards import TF_CLOSE_FLAG, ChannelRules, TxRules, check_rpc, check_tx, normalize_url

STAGE = 1

# F206: read-only RPCs, submit (locally signed tx_blob only); ledger_accept goes through check_rpc's Stage 1 path.
S1_RPC = frozenset({
    "server_info", "fee", "feature", "ledger", "account_info", "account_objects",
    "account_channels", "ledger_entry", "channel_verify", "tx", "submit",
})
# F206 allowed transaction types.
S1_TX_TYPES = frozenset({
    "Payment", "DIDSet", "CredentialCreate", "CredentialAccept", "CredentialDelete", "AccountSet",
    "DepositPreauth", "PaymentChannelCreate", "PaymentChannelFund", "PaymentChannelClaim",
})

LEDGER_ACCEPT_INTERVAL_S = 4.0          # Q1
FEE_DROPS = 12                          # under F203 fee ceiling 1,000 drops/tx
S1_SIGNED_TX_CAP = 500                  # cap: 500 signed tx per stage
S1_STAGE_FEE_CAP_DROPS = 500_000        # stage fee cap: 500,000 drops
LLS_WINDOW = 20
VALIDATE_TIMEOUT_S = 60.0
POLL_S = 1.0
RPC_TIMEOUT_S = 5.0

# Q2 amounts, drops. Total 255,000,000.
FUND_ORCH = 40_000_000
FUND_AGENT = 30_000_000
FUND_DOCK = 25_000_000
FUND_EDGE = 25_000_000
FUND_ISSUER = 25_000_000

# Q3 credentials: issuer account name -> credential type (ASCII). No Expiration.
ISSUER_CRED = (("ISS_MFG", "MFG_V1"), ("ISS_OP_A", "OP_A_V1"), ("ISS_CERT", "CERT_V1"))
GATE_ISSUER, GATE_CRED = "ISS_CERT", "CERT_V1"

# Q4 channels.
CHANNEL_AMOUNT_DROPS = 500_000
CHANNEL_SETTLE_DELAY = 3_600

# Q5 thresholds.
SETTLE_UNCLAIMED_DROPS = 200_000
SETTLE_EVERY_SIM_HR = 5
REFUND_HEADROOM_DROPS = 250_000
REFUND_AMOUNT_DROPS = 500_000

DID_URI_PREFIX = "mtxnet:fleet:s1:"
LSF_DEPOSIT_AUTH = _cfg.LSF_DEPOSIT_AUTH
LSF_ACCEPTED = _cfg.LSF_ACCEPTED

GENESIS_HELD_MSG = ("GENESIS_HELD: only mtx-s1-a-orch in Stage 1 holds the genesis key "
                    "(Stage 1 rule)")
# Published standalone-mode genesis passphrase (xrpl.org; public constant, D142). Not a generated key.
GENESIS_PASSPHRASE = "masterpassphrase"
GENESIS_ORCH_CONTAINER = "mtx-s1-a-orch"


# ---------------------------------------------------------------- roles

def role_of_name(name: str) -> str:
    """Classify a Stage 1 ledger account name (AAA26C22 R24)."""
    if not isinstance(name, str) or not name:
        raise Refusal(f"invalid account name {name!r}")
    if name in dict(ISSUER_CRED):
        return "issuer"
    if name.endswith("-orch"):
        return "orch"
    if name.endswith("-agent"):
        return "agent"
    if "-dock-" in name:
        return "dock"
    if "-edge-" in name:
        return "edge"
    raise Refusal(f"account name {name!r} has no Stage 1 ledger role")


def funding_drops(name: str) -> int:
    return {"orch": FUND_ORCH, "agent": FUND_AGENT, "dock": FUND_DOCK, "edge": FUND_EDGE,
            "issuer": FUND_ISSUER}[role_of_name(name)]


def did_uri_hex(name: str) -> str:
    return str_to_hex(DID_URI_PREFIX + name).upper()


def name_from_did_uri(uri_hex: str):
    try:
        s = hex_to_str(uri_hex)
    except Exception:
        return None
    return s[len(DID_URI_PREFIX):] if s.startswith(DID_URI_PREFIX) else None


def cred_hex(ascii_type: str) -> str:
    return str_to_hex(ascii_type).upper()


# ---------------------------------------------------------------- RPC

def _http_post(url: str, body: dict, timeout: float) -> dict:
    import urllib.request
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with _direct_opener().open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise Refusal(f"xrpld RPC transport error: {type(exc).__name__}") from exc


class XrpldRpc:
    """F206 RPC client fixed to the Stage 1 node URL."""

    def __init__(self, url: str = _cfg.FLEET_STAGE1_URL, transport=None, timeout: float = RPC_TIMEOUT_S):
        u = normalize_url(url) if isinstance(url, str) else ""
        if u != _cfg.FLEET_STAGE1_URL:
            raise Refusal(f"Stage 1 ledger RPC refused: {url!r} is not {_cfg.FLEET_STAGE1_URL}")
        self.url = u
        self.timeout = timeout
        self._transport = transport or _http_post

    def call(self, method: str, params: dict = None) -> dict:
        if method == "ledger_accept":
            check_rpc(method, stage=STAGE, endpoint=self.url)
        else:
            check_rpc(method, allowed=S1_RPC, stage=STAGE, endpoint=self.url)
        params = dict(params or {})
        if method == "submit":
            blob = params.get("tx_blob")
            if set(params) != {"tx_blob"} or not isinstance(blob, str) or not blob:
                raise Refusal("submit refused: only a locally signed tx_blob is allowed (F206)")
        data = self._transport(self.url, {"method": method, "params": [params]}, self.timeout)
        res = data.get("result") if isinstance(data, dict) else None
        if not isinstance(res, dict):
            raise Refusal(f"xrpld {method}: malformed response")
        return res

    # read helpers -------------------------------------------------
    def account_root(self, addr: str):
        r = self.call("account_info", {"account": addr, "ledger_index": "validated"})
        if r.get("error") == "actNotFound":
            return None
        if r.get("error"):
            raise Refusal(f"account_info error {r.get('error')!r}")
        return r.get("account_data")

    def objects(self, addr: str, obj_type: str) -> list:
        out, marker = [], None
        while True:
            p = {"account": addr, "type": obj_type, "ledger_index": "validated"}
            if marker is not None:
                p["marker"] = marker
            r = self.call("account_objects", p)
            if r.get("error") == "actNotFound":
                return []
            if r.get("error"):
                raise Refusal(f"account_objects error {r.get('error')!r}")
            out.extend(r.get("account_objects") or [])
            marker = r.get("marker")
            if marker is None:
                return out

    def channels(self, addr: str) -> list:
        r = self.call("account_channels", {"account": addr, "ledger_index": "validated"})
        if r.get("error") == "actNotFound":
            return []
        if r.get("error"):
            raise Refusal(f"account_channels error {r.get('error')!r}")
        return r.get("channels") or []


# ---------------------------------------------------------------- S1.0 ticker (Q1)

class LedgerAcceptTicker:
    """mtx-s1-aggregator only: ledger_accept every 4 s through S1.3-R; failed calls are retried on the
    next tick, are not transactions and do not count toward K-F3. First success after an outage is the
    K-F7 recovery point."""

    def __init__(self, rpc: XrpldRpc, interval_s: float = LEDGER_ACCEPT_INTERVAL_S, on_event=None, clock=None):
        self.rpc = rpc
        self.interval_s = float(interval_s)
        self.on_event = on_event or (lambda event_type, payload: None)
        self.clock = clock or time.monotonic
        self.ok_count = 0
        self.fail_count = 0
        self.outage_started = None
        self.last_ledger = None
        self.recoveries = []

    def tick(self) -> bool:
        now = self.clock()
        try:
            r = self.rpc.call("ledger_accept")
            if r.get("error") or r.get("status") not in (None, "success"):
                raise Refusal(f"ledger_accept error {r.get('error')!r}")
        except Refusal as exc:
            self.fail_count += 1
            if self.outage_started is None:
                self.outage_started = now
                self.on_event("ledger_accept_failed", {"reason": str(exc)[:200]})
            return False
        self.ok_count += 1
        self.last_ledger = r.get("ledger_current_index")
        if self.outage_started is not None:
            down = round(now - self.outage_started, 3)
            self.recoveries.append(down)
            self.on_event("ledger_accept_recovered", {"outage_s": down, "ledger_current_index": self.last_ledger})
            self.outage_started = None
        return True

    def run(self, stop_event: threading.Event):
        while not stop_event.is_set():
            self.tick()
            stop_event.wait(self.interval_s)

    def start(self, stop_event: threading.Event) -> threading.Thread:
        th = threading.Thread(target=self.run, args=(stop_event,), name="ledger-accept", daemon=True)
        th.start()
        return th


# ---------------------------------------------------------------- signing

class GenesisHeld:
    """Default genesis key provider for every role but Stage 1 orch: refuses."""

    def __call__(self) -> LoadedKey:
        raise Refusal(GENESIS_HELD_MSG)


def standalone_genesis_key(stage: int, container: str) -> LoadedKey:
    """Stage 1 mtx-s1-a-orch only. The returned key's repr is
    redacted; callers pass its seed to telemetry as a secret so the D279 scanner treats it as a hit."""
    if stage != STAGE or container != GENESIS_ORCH_CONTAINER:
        raise Refusal(GENESIS_HELD_MSG)
    entropy = hashlib.sha512(GENESIS_PASSPHRASE.encode("ascii")).digest()[:16]
    seed = addresscodec.encode_seed(entropy, CryptoAlgorithm.SECP256K1)
    pub, priv = keypairs.derive_keypair(seed, algorithm=CryptoAlgorithm.SECP256K1)
    addr = keypairs.derive_classic_address(pub)
    if addr != _cfg.GENESIS_ADDRESS:
        raise Refusal("derived standalone genesis address does not match config.GENESIS_ADDRESS")
    return LoadedKey(account="genesis", classic_address=addr, public_key=pub, private_key=priv, seed=seed)


class StageCapKill(Refusal):
    """K-F4: Stage 1 signed-tx cap or stage fee cap exceeded. Signing stops."""


class TxFailed(Refusal):
    pass


def _wallet(key: LoadedKey) -> Wallet:
    w = Wallet.from_seed(key.seed)
    if w.classic_address != key.classic_address or w.public_key.upper() != key.public_key.upper():
        raise Refusal(f"key for {key.account} does not match its address")
    return w


def channel_rules_for(key: LoadedKey) -> ChannelRules:
    """Q4: each channel's PublicKey is the source account's own key; no separate channel keys."""
    pub = key.public_key.upper()
    return ChannelRules(create_cap_drops=_cfg.FLEET_CHANNEL_CAP_DROPS, fund_cap_drops=_cfg.FLEET_CHANNEL_CAP_DROPS,
                        key_view=lambda: (pub, frozenset()), settle_delay=_cfg.FLEET_SETTLE_DELAY,
                        claim_balance_cap_drops=_cfg.FLEET_CLAIM_BALANCE_CAP_DROPS)


class LedgerSigner:
    """Guard, sign locally, submit the blob, wait for a validated result (Q6: depend only on closed ledgers)."""

    def __init__(self, rpc: XrpldRpc, known_addresses, on_tx=None, sleep=time.sleep, clock=time.monotonic,
                 timeout_s: float = VALIDATE_TIMEOUT_S, poll_s: float = POLL_S):
        self.rpc = rpc
        self.known = frozenset(known_addresses)
        self.on_tx = on_tx or (lambda key, rec: None)
        self.sleep = sleep
        self.clock = clock
        self.timeout_s = timeout_s
        self.poll_s = poll_s
        self.count = 0
        self.fees_drops = 0
        self.killed = False

    def stage_tx_count(self) -> int:
        """Q12(2): Stage 1 signed-tx total from the ledger.

        For each known account, including genesis, account_info Sequence minus the starting
        Sequence 1. A missing account has signed nothing. Any other account_info failure
        refuses before signing.
        """
        total = 0
        for addr in sorted(self.known):
            info = self.rpc.call("account_info", {"account": addr, "ledger_index": "validated"})
            if info.get("error") == "actNotFound":
                continue
            if info.get("error"):
                raise Refusal("account_info error for stage count")
            data = info.get("account_data")
            if not isinstance(data, dict) or "Sequence" not in data:
                raise Refusal("account_info returned no Sequence for stage count")
            seq = int(data["Sequence"])
            if seq < 1:
                raise Refusal("account_info Sequence below starting Sequence 1")
            total += seq - 1
        return total

    def submit(self, key: LoadedKey, tx_type: str, guard_fields: dict, model_cls, model_kwargs: dict,
               expected: str = "tesSUCCESS", channel: ChannelRules = None) -> dict:
        # Caps: 500 signed tx, stage fee 500,000 drops. Exceeding either is stop condition K-F4.
        # Refuse before signing: the 501st signed tx, or a fee that would go over 500,000 drops.
        if self.killed:
            raise StageCapKill("K-F4: stage cap already exceeded; no further signing")
        count = self.stage_tx_count()
        self.count = count
        self.fees_drops = count * FEE_DROPS
        if count >= S1_SIGNED_TX_CAP:
            self.killed = True
            raise StageCapKill("K-F4: Stage 1 signed tx cap 500 reached; tx 501 refused before signing")
        if (count + 1) * FLEET_FEE_CEILING_DROPS > S1_STAGE_FEE_CAP_DROPS:
            self.killed = True
            raise StageCapKill("K-F4: Stage 1 stage fee cap 500,000 drops would be exceeded; refused before signing")
        if tx_type not in S1_TX_TYPES:
            raise Refusal(f"{tx_type} is not an F206 transaction type")
        check_tx(tx_type, guard_fields, S1_TX_TYPES, self.known,
                 rules=TxRules(max_payment_drops=_cfg.FLEET_MAX_PAYMENT_DROPS, fleet_mode=True),
                 channel_ok=True, channel=channel)
        if FEE_DROPS > FLEET_FEE_CEILING_DROPS:
            raise Refusal("fee over F203 ceiling")
        w = _wallet(key)
        info = self.rpc.call("account_info", {"account": key.classic_address, "ledger_index": "current"})
        if info.get("error"):
            raise Refusal(f"account_info (current) error {info.get('error')!r} for {key.account}")
        seq = int(info["account_data"]["Sequence"])
        cur = int(info.get("ledger_current_index") or 0)
        if cur <= 0:
            raise Refusal("account_info returned no ledger_current_index")
        lls = cur + LLS_WINDOW
        tx = model_cls(account=key.classic_address, fee=str(FEE_DROPS), sequence=seq,
                       last_ledger_sequence=lls, **model_kwargs)
        signed = xrpl_sign(tx, w)
        blob = encode_tx(signed.to_xrpl())
        tx_hash = signed.get_hash()
        sub = self.rpc.call("submit", {"tx_blob": blob})
        self.count += 1
        self.fees_drops += FEE_DROPS
        prelim = sub.get("engine_result")
        rec = {"tx_type": tx_type, "tx_hash": tx_hash, "prelim": prelim, "expected": expected,
               "sequence": seq, "last_ledger_sequence": lls}
        if prelim not in (None, "tesSUCCESS", "terQUEUED") and not (
                isinstance(prelim, str) and (prelim.startswith("tec") or prelim == expected)):
            rec.update(result=prelim, ok=False, validated=False)
            self.on_tx(key, rec)
            raise TxFailed(f"{tx_type} {tx_hash} rejected at submit: {prelim}")
        deadline = self.clock() + self.timeout_s
        while True:
            r = self.rpc.call("tx", {"transaction": tx_hash})
            if r.get("validated") is True:
                result = (r.get("meta") or {}).get("TransactionResult")
                rec.update(result=result, ok=(result == expected), validated=True, ledger_index=r.get("ledger_index"))
                self.on_tx(key, rec)
                if result != expected:
                    raise TxFailed(f"{tx_type} {tx_hash} validated with {result}, expected {expected}")
                return rec
            if self.clock() >= deadline:
                rec.update(result=None, ok=False, validated=False)
                self.on_tx(key, rec)
                raise TxFailed(f"{tx_type} {tx_hash} not validated within {self.timeout_s:.0f} s")
            self.sleep(self.poll_s)


# ---------------------------------------------------------------- S1.1 / S1.2 plans (Q2-Q4, Q6)

class StagePlan:
    """Idempotent, ledger-driven: each step() reads validated state and submits at most one transaction.
    Returns a short status string. A failed transaction raises TxFailed; the caller halts the plan."""

    def __init__(self, role: str, keys: dict, rpc: XrpldRpc, signer: LedgerSigner, known_addresses,
                 all_names: dict = None, genesis_provider=None):
        if role not in ("orch", "agent", "dock", "edge"):
            raise Refusal(f"no Stage 1 ledger plan for role {role!r}")
        self.role = role
        self.keys = dict(keys)
        self.rpc = rpc
        self.signer = signer
        self.known = frozenset(known_addresses)
        self.all_names = dict(all_names or {})
        self.genesis_provider = genesis_provider or GenesisHeld()
        self.own = next(k for n, k in self.keys.items() if role_of_name(n) == role)
        if role == "orch":
            missing = [n for n, _ in ISSUER_CRED if n not in self.keys]
            if missing:
                raise Refusal(f"orch plan missing issuer keys {missing}")
            if len(self.all_names) != _cfg.FLEET_STAGE_ACCOUNT_COUNTS[STAGE] - 1:
                raise Refusal(f"orch plan needs {_cfg.FLEET_STAGE_ACCOUNT_COUNTS[STAGE] - 1} ledger accounts, "
                              f"got {len(self.all_names)}")
            for n, a in self.all_names.items():
                role_of_name(n)
                if a not in self.known:
                    raise Refusal(f"{n} {a} is not in known-accounts")

    # ----- reads
    def directory(self) -> dict:
        """name -> address from on-ledger DIDs of known accounts (Q6 read-only discovery)."""
        out = {}
        for addr in sorted(self.known):
            if addr == _cfg.GENESIS_ADDRESS:
                continue
            for o in self.rpc.objects(addr, "did"):
                n = name_from_did_uri(o.get("URI") or "")
                if n:
                    out[n] = addr
        return out

    def _has_did(self, addr) -> bool:
        return bool(self.rpc.objects(addr, "did"))

    def _subject_creds(self, addr) -> list:
        return [c for c in self.rpc.objects(addr, "credential") if c.get("Subject") == addr]

    # ----- one-tx actions
    def _did(self, key):
        return self.signer.submit(key, "DIDSet", {"account": key.classic_address, "uri": did_uri_hex(key.account)},
                                  DIDSet, {"uri": did_uri_hex(key.account)})

    def _accept_pending(self, key):
        for c in self._subject_creds(key.classic_address):
            if not (int(c.get("Flags", 0)) & LSF_ACCEPTED):
                f = {"account": key.classic_address, "issuer": c["Issuer"], "credential_type": c["CredentialType"]}
                self.signer.submit(key, "CredentialAccept", f, CredentialAccept,
                                   {"issuer": c["Issuer"], "credential_type": c["CredentialType"]})
                return "credential_accept"
        return None

    def _accepted_count(self, key) -> int:
        return sum(1 for c in self._subject_creds(key.classic_address) if int(c.get("Flags", 0)) & LSF_ACCEPTED)

    def _gate(self, key):
        """AccountSet SetFlag 9, then DepositPreauth AuthorizeCredentials [ISS_CERT/CERT_V1] (Q3)."""
        root = self.rpc.account_root(key.classic_address) or {}
        if not (int(root.get("Flags", 0)) & LSF_DEPOSIT_AUTH):
            self.signer.submit(key, "AccountSet", {"account": key.classic_address, "set_flag": _cfg.ASF_DEPOSIT_AUTH},
                               AccountSet, {"set_flag": AccountSetAsfFlag.ASF_DEPOSIT_AUTH})
            return "account_set_deposit_auth"
        if not self.rpc.objects(key.classic_address, "deposit_preauth"):
            cert_issuer = self._cert_issuer(key)
            if cert_issuer is None:
                return "wait:cert_credential"
            gate_type = cred_hex(GATE_CRED)
            ac = [{"issuer": cert_issuer, "credential_type": gate_type}]
            self.signer.submit(key, "DepositPreauth", {"account": key.classic_address, "authorize_credentials": ac},
                               DepositPreauth,
                               {"authorize_credentials": [Credential(issuer=cert_issuer, credential_type=gate_type)]})
            return "deposit_preauth"
        return None

    def _cert_issuer(self, key):
        if self.role == "orch":
            return self.keys[GATE_ISSUER].classic_address
        for c in self._subject_creds(key.classic_address):
            if c.get("CredentialType", "").upper() == cred_hex(GATE_CRED):
                return c["Issuer"]
        return None

    def _channel(self, key, dest_addr):
        f = {"account": key.classic_address, "destination": dest_addr, "amount": str(CHANNEL_AMOUNT_DROPS),
             "settle_delay": CHANNEL_SETTLE_DELAY, "public_key": key.public_key.upper(), "destination_tag": 0}
        return self.signer.submit(key, "PaymentChannelCreate", f, PaymentChannelCreate,
                                  {"destination": dest_addr, "amount": str(CHANNEL_AMOUNT_DROPS),
                                   "settle_delay": CHANNEL_SETTLE_DELAY, "public_key": key.public_key.upper(),
                                   "destination_tag": 0},
                                  channel=channel_rules_for(key))

    def _open_channels_to(self, key, dests) -> bool:
        have = {c.get("destination_account") for c in self.rpc.channels(key.classic_address)}
        for d in dests:
            if d not in have:
                self._channel(key, d)
                return True
        return False

    # ----- the step
    def step(self) -> str:
        if self.role == "orch":
            return self._step_orch()
        return self._step_member()

    def _step_orch(self) -> str:
        # S1.1 funding: genesis -> each of the 9 accounts (Q2), signed by orch with the genesis constant.
        for name in sorted(self.all_names):
            addr = self.all_names[name]
            if self.rpc.account_root(addr) is None:
                g = self.genesis_provider()
                if g.classic_address != _cfg.GENESIS_ADDRESS:
                    raise Refusal("genesis provider returned a key that is not the genesis account")
                amt = str(funding_drops(name))
                self.signer.submit(g, "Payment", {"account": g.classic_address, "destination": addr, "amount": amt},
                                   Payment, {"destination": addr, "amount": amt})
                return f"fund:{name}"
        # DIDs: orch then issuers.
        own_keys = [self.own] + [self.keys[n] for n, _ in ISSUER_CRED]
        for k in own_keys:
            if not self._has_did(k.classic_address):
                self._did(k)
                return f"did:{k.account}"
        # CredentialCreate: 6 per issuer, once subject DIDs are closed.
        dir_ = self.directory()
        subjects = sorted(n for n in self.all_names if role_of_name(n) != "issuer")
        if any(n not in dir_ for n in subjects):
            return "wait:subject_dids"
        for iss_name, ctype in ISSUER_CRED:
            ik = self.keys[iss_name]
            have = {(c.get("Subject"), c.get("CredentialType", "").upper())
                    for c in self.rpc.objects(ik.classic_address, "credential")}
            for s in subjects:
                if (dir_[s], cred_hex(ctype)) not in have:
                    f = {"account": ik.classic_address, "subject": dir_[s], "credential_type": cred_hex(ctype)}
                    self.signer.submit(ik, "CredentialCreate", f, CredentialCreate,
                                       {"subject": dir_[s], "credential_type": cred_hex(ctype)})
                    return f"credential_create:{iss_name}:{s}"
        a = self._accept_pending(self.own)
        if a:
            return a
        if self._accepted_count(self.own) < len(ISSUER_CRED):
            return "wait:own_credentials"
        g = self._gate(self.own)
        if g:
            return g
        # S1.2: orch -> each agent.
        agents = [dir_[n] for n in subjects if role_of_name(n) == "agent"]
        if self._open_channels_to(self.own, agents):
            return "channel_create:orch->agent"
        return self._s12_status(dir_)

    def _step_member(self) -> str:
        k = self.own
        if self.rpc.account_root(k.classic_address) is None:
            return "wait:funding"
        if not self._has_did(k.classic_address):
            self._did(k)
            return "did"
        a = self._accept_pending(k)
        if a:
            return a
        if self._accepted_count(k) < len(ISSUER_CRED):
            return "wait:credentials"
        if self.role in ("dock", "edge"):
            g = self._gate(k)
            if g:
                return g
            return "s1.1:done"
        dir_ = self.directory()
        dests = [a for n, a in sorted(dir_.items()) if role_of_name(n) in ("dock", "edge")]
        if len(dests) < 2:
            return "wait:dock_edge_dids"
        for d in dests:
            root = self.rpc.account_root(d) or {}
            if not (int(root.get("Flags", 0)) & LSF_DEPOSIT_AUTH) or not self.rpc.objects(d, "deposit_preauth"):
                return "wait:dock_edge_gate"
        if self._open_channels_to(k, dests):
            return "channel_create:agent->service"
        return "s1.2:own_channels_done"

    def _s12_status(self, dir_) -> str:
        sources = [self.own.classic_address] + [a for n, a in dir_.items() if role_of_name(n) == "agent"]
        n = sum(len(self.rpc.channels(s)) for s in sources)
        if n >= 9:
            return "s1.3:ready"
        return f"wait:channels:{n}/9"


# ---------------------------------------------------------------- S1.3 / S1.4 builders (Q5), driven by fleet_s13.

def sign_channel_claim(key: LoadedKey, channel_id: str, amount_drops: int) -> str:
    """Source signs an off-ledger claim with its own account key (Q4/Q5)."""
    if not isinstance(amount_drops, int) or amount_drops <= 0 or amount_drops > _cfg.FLEET_CLAIM_BALANCE_CAP_DROPS:
        raise Refusal("claim amount out of range")
    msg = encode_for_signing_claim({"channel": channel_id, "amount": str(amount_drops)})
    return keypairs.sign(bytes.fromhex(msg), key.private_key).upper()


def verify_channel_claim(rpc: XrpldRpc, channel_id: str, amount_drops: int, public_key: str, signature: str) -> bool:
    """Destination verifies with channel_verify (Q5)."""
    r = rpc.call("channel_verify", {"channel_id": channel_id, "amount": str(amount_drops),
                                    "public_key": public_key, "signature": signature})
    return r.get("signature_verified") is True


def settlement_due(unclaimed_drops: int, sim_hrs_since_last: float) -> bool:
    return unclaimed_drops >= SETTLE_UNCLAIMED_DROPS or sim_hrs_since_last >= SETTLE_EVERY_SIM_HR


def refund_due(channel_amount_drops: int, claimed_drops: int) -> bool:
    return channel_amount_drops - claimed_drops < REFUND_HEADROOM_DROPS


def settle_claim(signer: LedgerSigner, dest_key: LoadedKey, channel_id: str, balance_drops: int,
                 signature: str, source_public_key: str, close: bool = False) -> dict:
    """Destination submits PaymentChannelClaim; close=True adds tfClose (S1.4)."""
    flags = TF_CLOSE_FLAG if close else 0
    amt = str(balance_drops)
    f = {"account": dest_key.classic_address, "channel": channel_id, "balance": amt, "amount": amt,
         "signature": signature, "public_key": source_public_key, "flags": flags}
    return signer.submit(dest_key, "PaymentChannelClaim", f, PaymentChannelClaim,
                         {"channel": channel_id, "balance": amt, "amount": amt, "signature": signature,
                          "public_key": source_public_key, "flags": flags},
                         channel=channel_rules_for(dest_key))


def fund_channel(signer: LedgerSigner, src_key: LoadedKey, channel_id: str,
                 amount_drops: int = REFUND_AMOUNT_DROPS) -> dict:
    amt = str(amount_drops)
    return signer.submit(src_key, "PaymentChannelFund",
                         {"account": src_key.classic_address, "channel": channel_id, "amount": amt},
                         PaymentChannelFund, {"channel": channel_id, "amount": amt},
                         channel=channel_rules_for(src_key))


def revoke_credential(signer: LedgerSigner, iss_cert_key: LoadedKey, subject: str) -> dict:
    """ISS_CERT signs CredentialDelete once (Q5)."""
    ct = cred_hex(GATE_CRED)
    f = {"account": iss_cert_key.classic_address, "subject": subject, "issuer": iss_cert_key.classic_address,
         "credential_type": ct}
    return signer.submit(iss_cert_key, "CredentialDelete", f, CredentialDelete,
                         {"subject": subject, "issuer": iss_cert_key.classic_address, "credential_type": ct})


def negative_payment(signer: LedgerSigner, agent_key: LoadedKey, orch_addr: str, credential_id: str,
                     amount_drops: int) -> dict:
    """Intended-negative Payment with the deleted CERT credential; expects tecBAD_CREDENTIALS (Q5)."""
    amt = str(amount_drops)
    f = {"account": agent_key.classic_address, "destination": orch_addr, "amount": amt,
         "credential_ids": [credential_id]}
    return signer.submit(agent_key, "Payment", f, Payment,
                         {"destination": orch_addr, "amount": amt, "credential_ids": [credential_id]},
                         expected="tecBAD_CREDENTIALS")