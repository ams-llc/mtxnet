"""Stage 1 S1.3 off-ledger loop over the relay (Q5, Q8, Q9).

Sources sign cumulative claims (orch -> agent, agent -> dock/edge); the destination checks the channel on the
ledger, verifies with channel_verify, keeps the best claim and settles every 5 sim hrs or 200,000 drops
unclaimed. A source funds 500,000 when headroom falls below 250,000 and sends a topup notice verified against
the ledger tx. Relayed bodies are never trusted: channels and credentials come from the ledger, and robot
completion proofs are verified against <robot>.pub read-only from the address mount (rejecting relayed keys).

S1.4: with a stage clock (clock=, read from the relay's
"stage_clock"), the role follows the aggregator's phases: running, closing (no new payouts, pays, settlements
or top-ups) and close (each destination closes its channels with tfClose, Q1). Close runs in two steps
(added after run 10): each agent closes its incoming orch channel and posts s14_close_done first; dock and
edge close only once the stage clock carries "agents_closed". A channel already gone while the stage clock runs
is refused and counted, never a loop halt, so the role still reaches its own close. Chaos (Q2): the agent detects
link loss and its own revoked CERT_V1, stands down and sends the intended-negative Payment once; orch signs the
CredentialDelete once when the clock says so. Without a clock the S1.3 behaviour is unchanged.

Added after run 11. F-A: a destination in close first handles
the messages it carried and drains its inbox (CLOSE_DRAIN_S, CLOSE_DRAIN_POLLS), then closes; a claim read after
its close is counted and emitted as s14_claim_after_close, never silently dropped. F-B: at closing entry each
source re-sends its last signed claim per channel once, byte-identical, with no signing call, as claim_resent
(never claim_issued). A source the stage clock names as revoked re-sends only a claim issued no later than the
delete time plus STAND_DOWN_SLA_S; a stood-down agent with no delete time re-sends nothing.

Added after run 12: the agent's CERT_V1 check is time-based, not per step. With a stage clock in
running or closing, the agent reads its CERT_V1 again whenever the last read is CRED_MAX_AGE_S old: per inbox
message, before each forward, re-forward or claim, and at step end. Every forward to orch and every claim it signs
needs a read that saw CERT_V1 accepted no more than CRED_MAX_AGE_S ago. A gone CERT_V1 stands the agent down at
once. A failed read holds the action: a proof is carried to the next step, a claim is not signed. Stand-down time
no longer depends on step length.
"""
import datetime
import re
import time
import uuid
from pathlib import Path

from xrpl.models.transactions import PaymentChannelClaim

from . import config as _cfg
from .errors import Refusal
from .fleet_ledger_runner import (
    GATE_CRED,
    GATE_ISSUER,
    ISSUER_CRED,
    LSF_ACCEPTED,
    TxFailed,
    channel_rules_for,
    cred_hex,
    fund_channel,
    negative_payment,
    refund_due,
    revoke_credential,
    role_of_name,
    settle_claim,
    settlement_due,
    sign_channel_claim,
    verify_channel_claim,
)
from .fleet_relay import RELAY_TRANSPORT_PREFIX, paired_agent, paired_robot, parse_container
from .fleet_runtime_runner import verify_completion_proof
from .txguards import TF_CLOSE_FLAG

PAYOUT_DROPS = {"amr": 6_000, "drone": 4_500, "arm": 3_000}       # D93, per verified completion proof
ENERGY_DROPS_PER_KWH = 1_500                                       # D94, local Operator
EDGE_DROPS_PER_CALL = 500                                          # D95, local Operator
EDGE_CALLS_PER_TASK = {"amr": 1, "arm": 1, "drone": 0}             # D82, D84, D83
EDGE_CALL_BOUND = 120                                              # Q9(2) / RULING L155 (8 orders/hr * 15 hrs)
PROOF_RESEND_WINDOW = 8      # agent steps an unpaid forwarded proof stays eligible for resend
PROOF_RESEND_PER_CYCLE = 4   # at most this many proof resends per agent step
CLAIM_CAP_DROPS = _cfg.FLEET_CLAIM_BALANCE_CAP_DROPS               # 20,000,000 drops (D101, F203)
CLAIM_FIELDS = frozenset({"channel_id", "amount", "signature", "public_key"})
TOPUP_FIELDS = frozenset({"channel_id", "tx_hash"})
_PUB_RE = re.compile(r"^ED[0-9A-F]{64}$")
_HEX64_RE = re.compile(r"^[0-9A-F]{64}$")
LINK_SILENCE_S = 2.5          # agent: no message from its robot this long is link loss (D158: detect <= 5 s)
LINK_REFRESH_S = 1.0          # agent: re-read the inbox mid-step once the clock reading is this old (89B51589 s1)
CRED_MAX_AGE_S = 2.5           # run 13: agent CERT_V1 read age limit (s, self.now()); forwards and claims need a younger read
CRED_RETRY_S = 0.5             # run 13: least gap between CERT_V1 read attempts after a failed read
NEGATIVE_PAYMENT_DROPS = 1_000  # intended-negative Payment (5E823420 Q2; F0D21673 L106); expected tecBAD_CREDENTIALS
CLOSED_PHASES = frozenset({"closing", "close", "reported"})
# Close drain and claim re-send (added after run 11).
CLOSE_DRAIN_S = 20.0          # F-A: a destination in close reads its inbox this long at most before tfClose
CLOSE_DRAIN_POLLS = 200       # F-A: and at most this many polls (bounded inside AGENT_CLOSE_WAIT_S 60 s)
STAND_DOWN_SLA_S = 15.0       # design 4BF3E2CC L161; equals fleet_s14 SLA_S["stand_down_s"] (L683-L685)
CHANNEL_GONE_PREFIX = "S1.3 refused: expected 1 channel"   # _own_channel_to found 0 or >1 channels


def _parse_utc(s):
    """ISO-8601 UTC text (telemetry ts_real_utc) to an aware datetime, or None."""
    if not isinstance(s, str) or not s:
        return None
    try:
        d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo is not None else None


def close_channel(signer, dest_key, channel_id: str) -> dict:
    """S1.4: destination tfClose with no Balance, for a channel with nothing left to claim (D101: closes at once).
    The ledger refuses a Balance at or below the channel balance, so a settled channel closes this way."""
    f = {"account": dest_key.classic_address, "channel": channel_id, "flags": TF_CLOSE_FLAG}
    return signer.submit(dest_key, "PaymentChannelClaim", f, PaymentChannelClaim,
                         {"channel": channel_id, "flags": TF_CLOSE_FLAG}, channel=channel_rules_for(dest_key))


class PubKeyFile:
    """Read-only provider for <robot>.pub written in Phase A."""

    def __init__(self, root, per_robot_subdir: bool = True):
        self.root = Path(root)
        self.per_robot_subdir = bool(per_robot_subdir)
        self._cache = {}

    def __call__(self, robot: str) -> str:
        try:
            if parse_container(robot)[2] != "robot":
                raise Refusal(f"completion proof refused: {robot!r} is not a robot")
        except Refusal as exc:
            if str(exc).startswith("completion proof refused"):
                raise
            raise Refusal(f"completion proof refused: invalid robot name {robot!r}") from None
        if robot in self._cache:
            return self._cache[robot]
        p = (self.root / robot / f"{robot}.pub") if self.per_robot_subdir else (self.root / f"{robot}.pub")
        if not p.is_file():
            raise Refusal(f"completion proof refused: missing pubkey file for {robot}")
        try:
            raw = p.read_text(encoding="utf-8").strip()
        except OSError:
            raise Refusal(f"completion proof refused: unreadable pubkey file for {robot}") from None
        if not _PUB_RE.fullmatch(raw):
            raise Refusal(f"completion proof refused: malformed pubkey file for {robot}")
        self._cache[robot] = raw
        return raw


def check_proof(proof, robot: str, key_provider, stage: int) -> dict:
    """Verify a relayed completion proof against the robot's .pub key from key_provider, rejecting relayed keys."""
    payload = verify_completion_proof(proof, key_provider(robot))
    if payload.get("container") != robot or payload.get("stage") != stage:
        raise Refusal("completion proof refused: container or stage mismatch")
    mclass = payload.get("machine_class")
    if mclass not in PAYOUT_DROPS or parse_container(robot)[3].split("-")[0] != mclass:
        raise Refusal("completion proof refused: machine_class mismatch")
    task_id = payload.get("task_id")
    if not isinstance(task_id, str) or not task_id.strip():
        raise Refusal("completion proof refused: missing task_id")
    return payload


def _own_channel_to(rpc, src_addr: str, dest_addr: str) -> dict:
    chans = [c for c in rpc.channels(src_addr) if c.get("destination_account") == dest_addr]
    if len(chans) != 1:
        raise Refusal(f"S1.3 refused: expected 1 channel {src_addr} -> {dest_addr}, found {len(chans)}")
    return chans[0]


class ClaimIssuer:
    """Channel source: cumulative claims and top-ups. Never claims past the channel amount on the ledger."""

    def __init__(self, rpc, signer, key):
        self.rpc, self.signer, self.key = rpc, signer, key
        self.cum = {}

    def _cum(self, ch) -> int:
        return self.cum.get(ch["channel_id"], int(ch.get("balance") or 0))

    def issue(self, dest_addr: str, add_drops: int) -> dict:
        if not isinstance(add_drops, int) or isinstance(add_drops, bool) or add_drops <= 0:
            raise Refusal("S1.3 refused: claim increment must be a positive int")
        ch = _own_channel_to(self.rpc, self.key.classic_address, dest_addr)
        cum = self._cum(ch) + add_drops
        if cum > int(ch["amount"]):
            raise Refusal("S1.3 refused: claim exceeds channel amount; fund first")
        if cum > CLAIM_CAP_DROPS:
            raise Refusal("S1.3 refused: claim exceeds 20,000,000 drop cap")
        sig = sign_channel_claim(self.key, ch["channel_id"], cum)
        self.cum[ch["channel_id"]] = cum
        return {
            "channel_id": ch["channel_id"],
            "amount": str(cum),
            "signature": sig,
            "public_key": self.key.public_key.upper(),
        }

    def maybe_fund(self) -> list:
        out = []
        for ch in self.rpc.channels(self.key.classic_address):
            amount = int(ch["amount"])
            if not refund_due(amount, self._cum(ch)):
                continue
            rec = fund_channel(self.signer, self.key, ch["channel_id"])
            out.append({"channel_id": ch["channel_id"], "destination_account": ch["destination_account"], "rec": rec})
        return out


class ClaimReceiver:
    """Channel destination: verify claims & topups on ledger, keep best claim, settle on Q5 cadence, close at S1.4."""

    def __init__(self, rpc, signer, key):
        self.rpc, self.signer, self.key = rpc, signer, key
        self.best = {}
        self.settled = {}
        self.settle_log = []          # S1.4 batch: settlements not yet reported to telemetry
        self.last_hr = {}
        self.channel_amounts = {}

    def accept(self, msg: dict, src_addr: str) -> str:
        if msg.get("type") != "claim" or msg.get("to") is None:
            return "refused:type"
        b = msg.get("body")
        if not isinstance(b, dict) or set(b) != CLAIM_FIELDS:
            return "refused:shape"
        amt_raw = b["amount"]
        if not isinstance(amt_raw, str) or not amt_raw.isdigit():
            return "refused:amount"
        amt = int(amt_raw)
        if amt <= 0:
            return "refused:amount"
        if amt > CLAIM_CAP_DROPS:
            return "refused:over_cap"
        try:
            ch = next((c for c in self.rpc.channels(src_addr) if c.get("channel_id") == b["channel_id"]), None)
        except Refusal:
            return "refused:lookup"
        if ch is None:
            return "refused:no_channel"
        if ch.get("destination_account") != self.key.classic_address:
            return "refused:not_destination"
        if ch.get("expiration") is not None:
            return "refused:closed"
        if str(ch.get("public_key_hex") or "").upper() != str(b["public_key"]).upper():
            return "refused:key_mismatch"
        if amt > int(ch["amount"]):
            return "refused:over_amount"
        cur = self.best.get(b["channel_id"])
        if amt <= max(cur["amount"] if cur else 0, int(ch.get("balance") or 0)):
            return "stale"
        if not verify_channel_claim(self.rpc, b["channel_id"], amt, b["public_key"], b["signature"]):
            return "refused:signature"
        self.best[b["channel_id"]] = {
            "amount": amt,
            "signature": b["signature"],
            "public_key": str(b["public_key"]).upper(),
        }
        self.settled.setdefault(b["channel_id"], int(ch.get("balance") or 0))
        self.channel_amounts[b["channel_id"]] = int(ch["amount"])
        return "accepted"

    def accept_topup(self, msg: dict, src_addr: str) -> str:
        if msg.get("type") != "topup" or msg.get("to") is None:
            return "refused:type"
        b = msg.get("body")
        if not isinstance(b, dict) or set(b) != TOPUP_FIELDS:
            return "refused:shape"
        cid, tx_hash = b["channel_id"], b["tx_hash"]
        if not isinstance(cid, str) or not cid or not isinstance(tx_hash, str) or not tx_hash:
            return "refused:shape"
        try:
            r = self.rpc.call("tx", {"transaction": tx_hash})
        except Refusal:
            return "refused:tx_lookup"
        if r.get("error") or r.get("validated") is not True:
            return "refused:tx_unvalidated"
        if (r.get("meta") or {}).get("TransactionResult") != "tesSUCCESS":
            return "refused:tx_failed"
        tx = r.get("tx_json") if isinstance(r.get("tx_json"), dict) else r
        if tx.get("TransactionType") != "PaymentChannelFund":
            return "refused:tx_type"
        if tx.get("Channel") != cid:
            return "refused:tx_channel"
        if tx.get("Account") != src_addr:
            return "refused:tx_account"
        try:
            ch = next((c for c in self.rpc.channels(src_addr) if c.get("channel_id") == cid), None)
        except Refusal:
            return "refused:lookup"
        if ch is None or ch.get("destination_account") != self.key.classic_address or ch.get("expiration") is not None:
            return "refused:no_channel"
        self.channel_amounts[cid] = int(ch["amount"])
        return "accepted"

    def settle_due(self, sim_hr: float) -> list:
        out = []
        for cid, c in sorted(self.best.items()):
            last = self.last_hr.setdefault(cid, sim_hr)
            unclaimed = c["amount"] - self.settled.get(cid, 0)
            if unclaimed > 0 and settlement_due(unclaimed, sim_hr - last):
                rec = settle_claim(self.signer, self.key, cid, c["amount"], c["signature"], c["public_key"])
                out.append(rec)
                self.settle_log.append({"channel_id": cid, "balance": c["amount"], "tx_hash": rec.get("tx_hash")})
                self.settled[cid] = c["amount"]
                self.last_hr[cid] = sim_hr
        return out

    def close_all(self, src_addrs) -> list:
        """S1.4 (5E823420 Q1): close every open channel from these sources to this destination, read from the
        validated ledger. A best claim above the ledger balance is claimed with tfClose; otherwise a plain tfClose.
        Idempotent: a closed channel is no longer listed, so a retry after a transport fault skips it."""
        out = []
        for src in sorted(set(src_addrs)):
            for ch in self.rpc.channels(src):
                if ch.get("destination_account") != self.key.classic_address:
                    continue
                cid = ch["channel_id"]
                bal = int(ch.get("balance") or 0)
                c = self.best.get(cid)
                if c is not None and c["amount"] > bal:
                    rec = settle_claim(self.signer, self.key, cid, c["amount"], c["signature"], c["public_key"],
                                       close=True)
                    final, with_claim = c["amount"], True
                else:
                    rec = close_channel(self.signer, self.key, cid)
                    final, with_claim = bal, False
                out.append({"channel_id": cid, "source_addr": src, "balance": final, "ledger_balance_before": bal,
                            "with_claim": with_claim, "tx_hash": rec.get("tx_hash")})
        return out


class S13Role:
    """One S1.3 step per loop cycle for orch, agent, dock or edge. Relay faults never halt: lost messages are
    the chaos model (D147); the next cycle carries on."""

    def __init__(self, role: str, container: str, plan, relay, key_provider=None, stage: int = 1, on_event=None,
                 clock=None, now=None, utc_now=None):
        if role not in ("orch", "agent", "dock", "edge"):
            raise Refusal(f"S1.3 refused: role {role!r}")
        if role in ("orch", "agent") and key_provider is None:
            raise Refusal(f"S1.3 refused: {role} requires a robot pubkey provider")
        self.role = role
        self.container = container
        self.plan = plan
        self.relay = relay
        self.stage = stage
        self.key_provider = key_provider
        self.on_event = on_event
        self.issuer = ClaimIssuer(plan.rpc, plan.signer, plan.own) if role in ("orch", "agent") else None
        self.receiver = ClaimReceiver(plan.rpc, plan.signer, plan.own) if role != "orch" else None
        self.counts = {}
        self._dir = None
        self._paid_tasks = set()
        self._forwarded = []          # agent: task_ids forwarded to orch, in order, not yet paid
        self._proofs = {}             # agent: task_id -> proof body, for resend to orch while unpaid
        self._orch_claims = 0         # agent: payout claims accepted from orch
        self._fresh = set()           # agent: task_ids forwarded during the current step
        self._unpaid_age = {}         # agent: resend steps counted per unpaid forwarded task
        self._edge_calls = 0
        self._edge_started = set()
        # S1.4 batch (5E823420). clock() -> the aggregator's stage clock dict, or None. Without it: S1.3 as before.
        self.clock = clock
        self.now = now or time.monotonic
        self.phase = None
        self.closed = None            # S1.4 close records, once this role has closed
        # silence = stage clock now - relay accept t_s of the newest message
        # from the paired robot. Time spent working through a queued backlog is not contact.
        self._robot_accept_t = None   # agent: relay accept t_s of the newest robot message seen
        self._anchor = None           # agent: (stage-clock t_s, self.now()) at the last inbox read
        self._carry = []              # agent: messages read mid-step, handled first next step, in order
        self._link_down = False
        self._cert_id = None          # agent: ledger index of its own CERT_V1 credential, read from the ledger
        self._cert_ok_at = None       # agent: self.now() before the last read that saw CERT_V1 accepted
        self._cert_try_at = None      # agent: self.now() of the last CERT_V1 read attempt
        self._stood_down = False
        self._revoked = False         # orch: CredentialDelete handled (once)
        # Run 12 F-B: channel_id -> last claim issued on it (body as sent, its claim_issued event_id, UTC time).
        self.utc_now = utc_now or (lambda: datetime.datetime.now(datetime.timezone.utc))
        self._last_claim = {}
        self._resend_done = False

    def _emit(self, event_type: str, payload: dict):
        if self.on_event is not None:
            self.on_event(event_type, payload)

    def _live_phase(self):
        """Phase from the newest stage clock reading (the agent re-reads the inbox mid-step, so this can be newer
        than the phase read at step start). Without a clock: self.phase (None), S1.3 unchanged."""
        if self.clock is None:
            return self.phase
        st = self.clock()
        p = st.get("phase") if isinstance(st, dict) else None
        if isinstance(p, str):
            self.phase = p
        return self.phase

    def _issue_or_gone(self, dest_name: str, add: int, kind: str, robot=None, task_id=None):
        """S1.4 (run 11): with a stage clock, a destination channel that is no longer on the ledger is refused and
        counted (claim_channel_gone), and the step goes on, so this role still reaches _close. Without a clock
        (S1.3 only) the Refusal is raised as before. Run 13: an agent signs only on a fresh CERT_V1 read."""
        if self.role == "agent" and not self._cert_fresh():
            self._n("claim_cert_unverified")
            self._emit_reject("claim", self.container,
                              f"{'agent_stood_down' if self._stood_down else 'cert_unverified'}:{kind}:{dest_name}")
            return None
        try:
            return self._issue(dest_name, add, kind, robot=robot, task_id=task_id)
        except Refusal as exc:
            if self.clock is None or not str(exc).startswith(CHANNEL_GONE_PREFIX):
                raise
            self._n("claim_channel_gone")
            self._emit_reject("claim", self.container, f"channel_gone:{kind}:{dest_name}:phase={self._live_phase()}")
            return None

    def _issue(self, dest_name: str, add: int, kind: str, robot=None, task_id=None) -> dict:
        """Sign a cumulative claim and report it (FD-6 money). No signature or key material in telemetry.
        Run 12 F-B: the claim_issued event_id is minted here ("_event_id", taken out of the payload by the sink and
        used as the event's event_id), and the body as sent is kept for one re-send at closing entry."""
        body = self.issuer.issue(self._addr(dest_name), add)
        eid = str(uuid.uuid4())
        self._emit("claim_issued", {"channel_id": body["channel_id"], "to": dest_name, "amount": int(body["amount"]),
                                    "add": int(add), "kind": kind, "robot": robot, "task_id": task_id,
                                    "_event_id": eid})
        # Read after the emit: never earlier than the event's ts_real_utc, so the window test below is conservative.
        self._last_claim[body["channel_id"]] = {"to": dest_name, "body": dict(body), "event_id": eid,
                                                "t_utc": self.utc_now()}
        return body

    def _orch_name(self) -> str:
        return f"mtx-s{self.stage}-{parse_container(self.container)[1]}-orch"

    def _n(self, k: str):
        self.counts[k] = self.counts.get(k, 0) + 1

    def _emit_reject(self, msg_type, frm, reason: str):
        """Q8 section 5: telemetry event with type, from, to and reason only; no signature or key material."""
        if self.on_event is not None:
            self.on_event("s13_refused", {
                "type": msg_type,
                "from": frm,
                "to": self.container,
                "reason": str(reason)[:200],
            })

    def _first_of_role(self, role: str):
        """First directory name with this role, or None when the ledger directory holds none (run 07)."""
        return next((n for n in sorted(self.plan.directory()) if role_of_name(n) == role), None)

    def _addr(self, name: str) -> str:
        if self._dir is None or name not in self._dir:
            self._dir = self.plan.directory()
        if name not in self._dir:
            raise Refusal(f"S1.3 refused: {name} has no DID on the ledger")
        return self._dir[name]

    def _name_for_addr(self, addr: str):
        if self._dir is None:
            self._dir = self.plan.directory()
        for n, a in self._dir.items():
            if a == addr:
                return n
        self._dir = self.plan.directory()
        for n, a in self._dir.items():
            if a == addr:
                return n
        return None

    def _send(self, to: str, msg_type: str, body: dict):
        try:
            self.relay.send(to, msg_type, body)
            self._n("sent")
        except Refusal as exc:
            if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                raise
            self._n("send_transport_error")

    def _has_active_credentials(self, agent_addr: str) -> bool:
        """Orch check (D270, D161): agent holds all 3 accepted credentials (MFG_V1, OP_A_V1, CERT_V1)."""
        objs = self.plan.rpc.objects(agent_addr, "credential")
        for iss_name, ctype in ISSUER_CRED:
            iss_addr = self.plan.keys[iss_name].classic_address
            want_hex = cred_hex(ctype)
            ok = any(
                o.get("Issuer") == iss_addr
                and o.get("Subject") == agent_addr
                and str(o.get("CredentialType") or "").upper() == want_hex
                and bool(int(o.get("Flags") or 0) & LSF_ACCEPTED)
                for o in objs
            )
            if not ok:
                return False
        return True

    def _handle_agent_proof(self, frm: str, body) -> None:
        try:
            expected_robot = paired_robot(self.container)
        except Refusal:
            self._n("proof_refused")
            self._emit_reject("proof", frm, "invalid_agent_name")
            return
        if frm != expected_robot:
            self._n("proof_refused")
            self._emit_reject("proof", frm, "wrong_sender")
            return
        try:
            payload = check_proof(body, frm, self.key_provider, self.stage)
        except Refusal as exc:
            if str(exc).startswith("completion proof refused"):
                self._n("proof_refused")
                self._emit_reject("proof", frm, "proof_invalid")
                return
            raise
        task_id = payload["task_id"].strip()
        if task_id in self._paid_tasks:
            self._n("proof_replayed")
            self._emit_reject("proof", frm, "replay_task_id")
            return
        if not self._cert_fresh():
            self._n("proof_stood_down" if self._stood_down else "proof_cert_unverified")
            self._emit_reject("proof", frm, "agent_stood_down" if self._stood_down else "cert_unverified")
            return
        if self._live_phase() in CLOSED_PHASES:
            self._n("proof_stage_closing")
            self._emit_reject("proof", frm, "stage_closing")
            return
        orch = f"mtx-s{self.stage}-{parse_container(self.container)[1]}-orch"
        # Forward proof body unchanged, byte-for-byte, no wrapping (Q8 section 4).
        if task_id in self._proofs:
            # Q10(2): a proof already forwarded but not yet paid is forwarded again, byte-for-byte.
            self._send(orch, "proof", body)
            self._n("proof_resent")
            return
        self._proofs[task_id] = body
        self._fresh.add(task_id)
        self._forwarded.append(task_id)
        self._send(orch, "proof", body)
        # Q11(1): one edge call per first accepted completion proof, keyed by (robot, task_id).
        # AMR 1, Pick Arm 1, Drone 0, paid by a 500-drop claim. No start or edge_call relay type.
        # Q11(2): 120 is the Stage 1 arithmetic bound, not a per-agent stop. Count only.
        edge_key = (frm, task_id)
        if edge_key not in self._edge_started:
            mclass = frm.split("-")[3]
            edge_calls = EDGE_CALLS_PER_TASK.get(mclass, 0)
            edge = self._first_of_role("edge") if edge_calls > 0 else None
            if edge_calls > 0 and edge is None:
                # Run 07: no edge DID in the directory. Refuse this payment; the key stays unstarted.
                self._n("edge_missing")
                self._emit_reject("proof", frm, "no_edge_in_directory")
            else:
                self._edge_started.add(edge_key)
                if edge_calls > 0:
                    body = self._issue_or_gone(edge, edge_calls * EDGE_DROPS_PER_CALL, "edge", robot=frm,
                                               task_id=task_id)
                    if body is not None:
                        self._send(edge, "claim", body)
                        self._edge_calls += edge_calls
                        self._n("edge_paid")
        kwh = float(payload.get("energy_kwh") or 0)
        drops = int(round(kwh * ENERGY_DROPS_PER_KWH))
        if drops > 0:
            dock = self._first_of_role("dock")
            if dock is None:
                # Run 07: no dock DID in the directory. Refuse this payment, do not raise.
                self._n("dock_missing")
                self._emit_reject("proof", frm, "no_dock_in_directory")
            else:
                body = self._issue_or_gone(dock, drops, "energy", robot=frm, task_id=task_id)
                if body is not None:
                    self._send(dock, "claim", body)
                    self._n("dock_paid")
        self._n("proof_paid")

    def _handle_orch_proof(self, frm: str, body) -> None:
        try:
            _s, s_op, s_role, _u = parse_container(frm)
            _o, o_op, _or, _ou = parse_container(self.container)
        except Refusal:
            self._n("proof_refused")
            self._emit_reject("proof", frm, "invalid_sender")
            return
        if s_role != "agent" or s_op != o_op:
            self._n("proof_refused")
            self._emit_reject("proof", frm, "wrong_sender")
            return
        robot = paired_robot(frm)
        try:
            payload = check_proof(body, robot, self.key_provider, self.stage)
        except Refusal as exc:
            if str(exc).startswith("completion proof refused"):
                self._n("proof_refused")
                self._emit_reject("proof", frm, "proof_invalid")
                return
            raise
        task_key = (robot, payload["task_id"].strip())
        if task_key in self._paid_tasks:
            self._n("proof_replayed")
            self._emit_reject("proof", frm, "replay_task_id")
            return
        if self._live_phase() in CLOSED_PHASES:
            self._n("proof_stage_closing")
            self._emit_reject("proof", frm, "stage_closing")
            return
        agent_addr = self._addr(frm)
        if not self._has_active_credentials(agent_addr):
            self._n("proof_revoked")
            self._emit_reject("proof", frm, "missing_or_revoked_credential")
            return
        body = self._issue_or_gone(frm, PAYOUT_DROPS[payload["machine_class"]], "payout", robot=robot,
                                   task_id=task_key[1])
        if body is None:
            return
        self._paid_tasks.add(task_key)
        self._send(frm, "claim", body)
        self._n("proof_paid")

    def _confirm_oldest_forwarded(self) -> None:
        """A payout claim from orch pays one forwarded proof, oldest first (orch pays in arrival order)."""
        self._orch_claims += 1
        while self._forwarded:
            task_id = self._forwarded.pop(0)
            if task_id not in self._paid_tasks:
                self._paid_tasks.add(task_id)
                self._proofs.pop(task_id, None)
                self._n("proof_confirmed_paid")
                return

    def _resend_unpaid_to_orch(self) -> None:
        """Q10(2): while a forwarded proof is unpaid, the agent sends it to orch again, byte-for-byte."""
        if not self._forwarded or self._stood_down or self.phase in CLOSED_PHASES:
            return
        if not self._cert_fresh():
            self._n("proof_resend_cert_held")      # run 13: no fresh CERT_V1 read, no re-forward this step
            return
        orch = f"mtx-s{self.stage}-{parse_container(self.container)[1]}-orch"
        sent = 0
        for task_id in list(self._forwarded):
            if task_id in self._paid_tasks or task_id in self._fresh:
                continue
            age = self._unpaid_age.get(task_id, 0) + 1
            self._unpaid_age[task_id] = age
            if age > PROOF_RESEND_WINDOW:
                self._forwarded.remove(task_id)
                self._proofs.pop(task_id, None)
                self._n("proof_resend_expired")
                continue
            # Cap limits sends per step, not ageing: a proof past the cap still expires.
            if sent >= PROOF_RESEND_PER_CYCLE:
                continue
            self._send(orch, "proof", self._proofs[task_id])
            sent += 1
            self._n("proof_resent")

    # ------------------------------------------------------------ S1.4 batch: chaos and close
    def _set_anchor(self, st):
        t = st.get("t_s") if isinstance(st, dict) else None
        if isinstance(t, (int, float)) and not isinstance(t, bool):
            self._anchor = (float(t), self.now())

    def _stage_now(self):
        if self._anchor is None:
            return None
        return self._anchor[0] + (self.now() - self._anchor[1])

    def _note_robot(self, msgs):
        """Newest relay accept stamp from the paired robot. C1: a dropped message has none. C2: a re-read item
        keeps the stamp it got at accept. A newer stamp after a detected loss is the restore."""
        try:
            robot = paired_robot(self.container)
        except Refusal:
            return
        stamps = [m.get("accept_t_s") for m in msgs if isinstance(m, dict) and m.get("from") == robot]
        stamps = [t for t in stamps if isinstance(t, (int, float)) and not isinstance(t, bool)]
        if not stamps:
            return
        newest = max(stamps)
        if self._robot_accept_t is not None and newest <= self._robot_accept_t:
            return
        if self._link_down:
            self._link_down = False
            self._emit("link_restored", {"robot": robot, "silence_s": round(newest - self._robot_accept_t, 3)})
        self._robot_accept_t = newest

    def _refresh_link(self):
        """Mid-step: once the clock reading is LINK_REFRESH_S old, read the inbox again for fresh accept stamps
        and clock. Messages read here are carried to the next step, in order."""
        if self._anchor is None or self.now() - self._anchor[1] < LINK_REFRESH_S:
            return
        try:
            extra = self.relay.poll()
        except Refusal as exc:
            if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                raise
            self._n("poll_transport_error")
            return
        self._n("link_refresh_poll")
        self._carry.extend(extra)
        self._set_anchor(self.clock())
        self._note_robot(extra)

    def _check_link(self):
        """D158: the agent detects a silent robot (link loss) within LINK_SILENCE_S plus one message."""
        if self.phase != "running" or self._robot_accept_t is None or self._link_down or self._stood_down:
            return
        now = self._stage_now()
        if now is None:
            return
        silence = now - self._robot_accept_t
        if silence >= LINK_SILENCE_S:
            self._link_down = True
            self._emit("link_loss_detected", {"robot": paired_robot(self.container), "silence_s": round(silence, 3),
                                              "last_accept_t_s": self._robot_accept_t})

    def _check_own_cert(self):
        """D161: the agent reads its own CERT_V1 from the validated ledger. Once seen and then gone, it stands
        down (no more forwards or pays) and sends the intended-negative Payment once (5E823420 Q2).
        Run 13: time-based. A read is made only when the last read that saw CERT_V1 is CRED_MAX_AGE_S old (or there
        is none), and no sooner than CRED_RETRY_S after the last attempt; the time is taken before the read."""
        if self._stood_down or self.phase not in ("running", "closing"):
            return
        t0 = self.now()
        if self._cert_ok_at is not None and t0 - self._cert_ok_at < CRED_MAX_AGE_S:
            return
        if self._cert_try_at is not None and t0 - self._cert_try_at < CRED_RETRY_S:
            return
        self._cert_try_at = t0
        me = self.plan.own.classic_address
        want = cred_hex(GATE_CRED)
        try:
            objs = self.plan.rpc.objects(me, "credential")
        except Refusal:
            self._n("cred_check_error")
            return
        hit = [o for o in objs if o.get("Subject") == me and str(o.get("CredentialType") or "").upper() == want
               and bool(int(o.get("Flags") or 0) & LSF_ACCEPTED)]
        if hit:
            if hit[0].get("index"):
                self._cert_id = hit[0]["index"]
            self._cert_ok_at = t0
            return
        if self._cert_id is None:
            return
        self._stood_down = True
        self._forwarded.clear()
        self._proofs.clear()
        robot = paired_robot(self.container)
        self._emit("agent_stand_down", {"robot": robot, "credential_id": self._cert_id})
        try:
            rec = negative_payment(self.plan.signer, self.plan.own, self._addr(self._orch_name()), self._cert_id,
                                   NEGATIVE_PAYMENT_DROPS)
            self._emit("negative_payment", {"tx_hash": rec.get("tx_hash"), "result": rec.get("result"),
                                            "expected": "tecBAD_CREDENTIALS", "ok": bool(rec.get("ok"))})
        except (TxFailed, Refusal) as exc:
            # Not retried: a retry after a lost response could sign a second Payment.
            self._emit("negative_payment", {"ok": False, "expected": "tecBAD_CREDENTIALS", "reason": str(exc)[:200]})

    def _cert_fresh(self) -> bool:
        """Run 13 gate for every agent forward and claim. With a stage clock in running or closing: re-read CERT_V1
        if the last good read is CRED_MAX_AGE_S old, then pass only if not stood down and a read that saw CERT_V1
        accepted is younger than CRED_MAX_AGE_S. Otherwise (no clock, S1.3; other phases) only the stand-down flag
        counts, as before."""
        if self.role != "agent" or self.clock is None or self.phase not in ("running", "closing"):
            return not self._stood_down
        self._check_own_cert()
        return (not self._stood_down and self._cert_ok_at is not None
                and self.now() - self._cert_ok_at < CRED_MAX_AGE_S)

    def _revoke(self, spec):
        """FD-7 fault 4: orch signs CredentialDelete for the agent the clock names, once (Q5: ISS_CERT signs)."""
        if self._revoked:
            return
        subject = spec.get("subject") if isinstance(spec, dict) else None
        try:
            _s, s_op, s_role, _u = parse_container(subject)
            ok_name = s_role == "agent" and s_op == parse_container(self.container)[1]
        except Refusal:
            ok_name = False
        if not ok_name:
            self._revoked = True
            self._emit("revocation_refused", {"subject": str(subject)[:64], "reason": "not_an_agent_of_this_operator"})
            return
        iss = self.plan.keys[GATE_ISSUER]
        addr = self._addr(subject)
        want = cred_hex(GATE_CRED)
        objs = self.plan.rpc.objects(addr, "credential")   # transport fault: retried next step
        present = any(o.get("Issuer") == iss.classic_address and o.get("Subject") == addr
                      and str(o.get("CredentialType") or "").upper() == want for o in objs)
        if not present:
            self._revoked = True
            self._emit("revocation_submitted", {"fault_id": spec.get("fault_id"), "subject": subject,
                                                "tx_hash": None, "result": "absent_before_delete"})
            return
        rec = revoke_credential(self.plan.signer, iss, addr)
        self._revoked = True
        self._emit("revocation_submitted", {"fault_id": spec.get("fault_id"), "subject": subject,
                                            "tx_hash": rec.get("tx_hash"), "result": rec.get("result")})

    def _close(self):
        """S1.4 (Q1): each destination closes its own channels: agent from orch, dock and edge from agents."""
        if self.receiver is None:
            self.closed = []
            return
        src_role = "orch" if self.role == "agent" else "agent"
        srcs = [self._addr(n) for n in sorted(self.plan.directory()) if role_of_name(n) == src_role]
        recs = self.receiver.close_all(srcs)
        for r in recs:
            self._emit("channel_closed", dict(r, source=self._name_for_addr(r["source_addr"])))
        self.closed = recs
        self._emit("s14_close_done", {"role": self.role, "channels": len(recs)})

    def _resend_last_claims(self, st):
        """F-B: at closing entry, once, each source re-sends
        the last claim it issued on each channel: the body as sent (same channel, amount, signature, key), with no
        signing call, reported as claim_resent with the event_id of the claim_issued it repeats. A source the stage
        clock names as revoked ("revoked_at_utc", the orch's revocation_submitted time) re-sends only a claim issued
        no later than that time plus STAND_DOWN_SLA_S; a stood-down agent without that time re-sends nothing."""
        self._resend_done = True
        rev = st.get("revoked_at_utc") if isinstance(st, dict) else None
        windowed = rev is not None or self._stood_down
        t_del = _parse_utc(rev)
        lim = None if t_del is None else t_del + datetime.timedelta(seconds=STAND_DOWN_SLA_S)
        for cid in sorted(self._last_claim):
            c = self._last_claim[cid]
            ev = {"channel_id": cid, "to": c["to"], "amount": int(c["body"]["amount"]), "repeats_event_id": c["event_id"]}
            reason = None
            if windowed and lim is None:
                reason = "no_delete_time"
            elif windowed and c["t_utc"] > lim:
                reason = "after_stand_down_sla"
            if reason is not None:
                self._n("claim_resend_skipped")
                self._emit("claim_resend_skipped", dict(ev, reason=reason))
                continue
            self._send(c["to"], "claim", c["body"])
            self._n("claim_resent")
            self._emit("claim_resent", ev)

    def _drain_before_close(self):
        """F-A (CAUSE-run11 cause 1): before tfClose, handle the messages carried from the last step, then poll and
        handle until a poll comes back empty, bounded by CLOSE_DRAIN_S and CLOSE_DRAIN_POLLS. Proofs are still
        refused here (stage_closing). A transport fault ends the drain; what arrives later is counted after close."""
        if self.receiver is None:
            return
        pending, self._carry = self._carry, []
        for m in pending:
            self._handle_msg(m)
        polls = drained = 0
        stop = "empty"
        deadline = self.now() + CLOSE_DRAIN_S
        while True:
            if polls >= CLOSE_DRAIN_POLLS or self.now() >= deadline:
                stop = "bound"
                break
            try:
                extra = self.relay.poll()
            except Refusal as exc:
                if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                    raise
                self._n("poll_transport_error")
                stop = "transport"
                break
            polls += 1
            if not extra:
                break
            for m in extra:
                self._handle_msg(m)
                drained += 1
        self._n("close_drain")
        self._emit("s14_close_drain", {"role": self.role, "carried": len(pending), "drained": drained,
                                       "polls": polls, "stop": stop})

    def _after_close(self, msgs):
        """F-A: after this role closed, a claim is counted and emitted (s14_claim_after_close), never accepted and
        never silently dropped. Other messages are ignored, as before."""
        self._n("after_close_ignored")
        if self.receiver is None:
            return
        for m in msgs:
            if not isinstance(m, dict) or m.get("type") != "claim":
                continue
            b = m.get("body") if isinstance(m.get("body"), dict) else {}
            cid = b.get("channel_id")
            amt = b.get("amount")
            self._n("claim_after_close")
            self._emit("s14_claim_after_close", {
                "channel_id": cid if isinstance(cid, str) and _HEX64_RE.fullmatch(cid) else None,
                "from": str(m.get("from"))[:64],
                "amount": int(amt) if isinstance(amt, str) and amt.isdigit() and len(amt) <= 20 else None,
            })

    def _report_settlements(self):
        if self.receiver is None:
            return
        for s in self.receiver.settle_log:
            self._emit("channel_settled", dict(s))
        self.receiver.settle_log = []

    def _handle_msg(self, m) -> None:
        """One inbox message: claim, topup or proof (the S1.3 handlers, unchanged)."""
        mtype, frm, body = m.get("type"), m.get("from"), m.get("body")
        if mtype == "claim" and self.receiver is not None:
            try:
                src_addr = self._addr(frm)
            except Refusal:
                self._n("claim_refused")
                self._emit_reject("claim", frm, "unknown_sender")
                return
            res = self.receiver.accept(m, src_addr)
            if res == "accepted":
                b = m.get("body") or {}
                self._emit("claim_accepted", {"channel_id": b.get("channel_id"), "from": frm,
                                              "amount": int(b.get("amount"))})
            if res == "accepted" and self.role == "agent" and frm == f"mtx-s{self.stage}-{parse_container(self.container)[1]}-orch":
                self._confirm_oldest_forwarded()
            self._n("claim_" + res.split(":")[0])
            if res.startswith("refused"):
                self._emit_reject("claim", frm, res)
        elif mtype == "topup" and self.receiver is not None:
            try:
                src_addr = self._addr(frm)
            except Refusal:
                self._n("topup_refused")
                self._emit_reject("topup", frm, "unknown_sender")
                return
            res = self.receiver.accept_topup(m, src_addr)
            self._n("topup_" + res.split(":")[0])
            if res.startswith("refused"):
                self._emit_reject("topup", frm, res)
        elif mtype == "proof" and self.role == "agent":
            if not self._cert_fresh() and not self._stood_down:
                # Run 13: CERT_V1 read failed or not yet seen; hold the proof (handled first next step).
                self._n("proof_cert_held")
                self._carry.append(m)
                return
            self._handle_agent_proof(frm, body)
        elif mtype == "proof" and self.role == "orch":
            self._handle_orch_proof(frm, body)
        else:
            self._n("ignored")
            self._emit_reject(mtype, frm, "unexpected_message")

    def step(self, sim_hr: float) -> str:
        try:
            msgs = self.relay.poll()
        except Refusal as exc:
            if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                raise
            self._n("poll_transport_error")
            msgs = []
        msgs = self._carry + msgs
        self._carry = []
        live = self.role == "agent" and self.clock is not None
        if self.clock is not None:
            st = self.clock()
            self.phase = st.get("phase") if isinstance(st, dict) else None
        else:
            st = None
        if self.closed is not None:
            self._after_close(msgs)
            return "s1.4:closed"
        if live:
            self._set_anchor(st)
            self._note_robot(msgs)
        for m in msgs:
            if live:
                self._refresh_link()
                self._check_link()
                self._check_own_cert()        # run 13: time-based, so a long batch cannot delay stand-down
            self._handle_msg(m)
        if self.role == "agent":
            self._resend_unpaid_to_orch()
            self._fresh.clear()
            if self.clock is not None:
                if self.role == "agent":
                    self._refresh_link()
                self._check_link()
                self._check_own_cert()
        if self.role == "orch" and isinstance(st, dict) and st.get("revoke") and self.phase == "running":
            self._revoke(st["revoke"])

        if self.phase in CLOSED_PHASES and self.issuer is not None and not self._resend_done:
            self._resend_last_claims(st)      # F-B: once, at closing entry
        if self.phase == "close":
            if self.role in ("dock", "edge") and not (isinstance(st, dict) and st.get("agents_closed") is True):
                # Two-step close (run 11): agents close first; claims still in flight are accepted above.
                self._n("close_wait_agents")
                return "s1.4:wait_agents"
            self._drain_before_close()        # F-A: no close with unread claims
            self._close()
            return "s1.4:closed"
        if self.phase in CLOSED_PHASES:
            return "s1.4:closing"
        if self.receiver is not None:
            self.receiver.settle_due(sim_hr)
            self._report_settlements()
        if self.issuer is not None:
            for funded in self.issuer.maybe_fund():
                dest_name = self._name_for_addr(funded["destination_account"])
                self._emit("channel_funded", {"channel_id": funded["channel_id"], "to": dest_name,
                                              "tx_hash": funded["rec"].get("tx_hash")})
                if dest_name is not None:
                    self._send(dest_name, "topup", {"channel_id": funded["channel_id"],
                                                    "tx_hash": funded["rec"]["tx_hash"]})
                    self._n("topup_sent")
        return "s1.3:running"
