"""Stage 1 aggregator side of S1.3/S1.4: stage clock, FD-7 chaos controller, S1.4 monitor, drop-level
reconciliation and the FD-6 outputs (spec Q1, Q2): the stage report, the reconcile file and
the gate and stop-condition tables.

Stage clock: T0 is the first s1_plan_status "s1.3:running" event from mtx-s1-a-orch. The clock and chaos
state ride on the existing GET /inbox response as "stage_clock"; no new endpoint, route, relay type or mount.
Phases: wait (before T0), running [0, 900) s (D193), closing [900, 930) s (no new tasks, payouts, pays,
settlements or top-ups), close (each destination submits its own tfClose, Q1), reported (files written).
Close is two-step (added after run 10): in close, stage_clock carries "agents_closed": true for every
container once each agent has posted s14_close_done (or AGENT_CLOSE_WAIT_S into close); dock and edge wait for it.
Tx meta: the monitor reads tx_result hashes and fetches their meta on every 1 s health check, not only every
10 s, so a hash validated just before S1.3-R is fetched before xrpld drops that history. A hash whose meta the
restart made unreadable (validated tx_result, ledger_index below the first complete ledger after a restart the
health checks saw) is listed in tx.lost_by_restart as evidence only (Gate 5 still fails); Gate 6 charges it 1,000 drops (the
per-tx fee ceiling), and no tx row, channel or economics value is made up for it.
Chaos (D156-D161, Q2): one link loss, one sensor fault, one dock outage and one revocation, placed from the
Stage 1 seed 2026121701 after the 180 s baseline and clear of the S1.3-R window around T0+420 s. Link loss and
dock outage drop relay messages at POST /msg (Q8 section 7); the sensor fault and the revocation
are set in the robot's and orch's stage_clock. The xrpld restart is the operator's S1.3-R; the aggregator
only observes it (1 s server_info health check).
The monitor evaluates K-F1..K-F7 every 10 s and at stage end (events only; the operator acts on a stop condition), and
once every destination has closed (or at T0+1110 s) writes reconcile.json, economics.csv, channels.csv,
faults.csv, metrics.db and stage-1-report.md, then closes telemetry ingest so the events.jsonl hash in the
report is final. It never reads keys, never signs and never writes the host run log (the operator appends
the report hash there).
"""
import csv
import datetime
import hashlib
import io
import json
import os
import random
import sqlite3
import sys
import threading
import time
import uuid
from pathlib import Path

from . import config as _cfg
from .errors import Refusal
from .fleet_aggregator_runner import EVENTS_FILENAME, KNOWN_ACCOUNTS_SHA_FILENAME, _atomic_write_bytes
from .fleet_ledger_runner import S1_SIGNED_TX_CAP, S1_STAGE_FEE_CAP_DROPS, S1_TX_TYPES
from .fleet_relay import paired_agent, parse_container, stage_containers
from .redact import contains_secret
from .txguards import check_fleet_known_accounts

STAGE = 1
SEED = 2026121701                    # D75 Stage 1 seed
LOOP_S = 900.0                       # D193: 15 real min (3 baseline + 12 chaos)
BASELINE_S = 180.0                   # D156: first 20% of the stage has no injection
CLOSE_GRACE_S = 30.0                 # closing: claims in flight are delivered before the close
REPORT_TIMEOUT_S = 180.0             # report written at close + 180 s even if a destination never closed
AGENT_CLOSE_WAIT_S = 60.0            # close: dock/edge close after every agent's s14_close_done, or after this
LOST_TX_FEE_BOUND = 1_000            # Gate 6: a tx lost to S1.3-R is charged the per-tx fee ceiling
RESTART_AT_S = 420.0                 # S1.3-R at T+7 min (operator)
RESTART_GUARD_S = (390.0, 500.0)     # no injected fault overlaps S1.3-R and its 45 s SLA
RESTART_WINDOW_S = (300.0, 660.0)    # window in which the restart is looked for
LAST_FAULT_END_S = 840.0             # every fault and its SLA ends before the loop end
MONITOR_INTERVAL_S = 10.0            # stop conditions every 10 s
PROBE_INTERVAL_S = 1.0
KF3_WINDOW = 100                     # K-F3 rolling window
ET = datetime.timezone(datetime.timedelta(hours=-5), "ET")   # the stage runs in EST

# kind -> (fault seconds, SLA margin seconds reserved after it) (D158-D161, S1 durations)
FAULT_SPAN_S = {"link_loss": (15.0, 30.0), "sensor_fault": (20.0, 30.0), "dock_outage": (15.0, 15.0),
                "revocation": (0.0, 30.0)}
SLA_S = {"robot_safe_stop_s": 5.0, "agent_detect_s": 5.0, "job_recovery_s": 30.0, "return_to_service_s": 30.0,
         "reroute_s": 15.0, "stand_down_s": 15.0, "reconnect_s": 45.0}
# K-F4 caps (drops)
CAP_FEE = 1_000
CAP_PAYMENT = 80_000_000
CAP_CREATE_FUND = _cfg.FLEET_CHANNEL_CAP_DROPS
CAP_CLAIM_BALANCE = _cfg.FLEET_CLAIM_BALANCE_CAP_DROPS
CAP_NON_TREASURY = 100_000_000

REPORT_NAME = "stage-1-report.md"
OUTPUT_NAMES = ("reconcile.json", "economics.csv", "channels.csv", "faults.csv", "metrics.db", REPORT_NAME)


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


def parse_ts(s):
    if not isinstance(s, str) or not s:
        return None
    try:
        d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)


def chaos_enabled_from_env(env) -> bool:
    """D156 CHAOS_ENABLED=true|false; enabled unless set to false (official stage runs)."""
    v = str(env.get("CHAOS_ENABLED", "true")).strip().lower()
    if v not in ("true", "false"):
        raise Refusal(f"aggregator refused: CHAOS_ENABLED must be true or false, got {v[:16]!r}")
    return v == "true"


def phase_at(t):
    if t is None:
        return "wait"
    if t < LOOP_S:
        return "running"
    if t < LOOP_S + CLOSE_GRACE_S:
        return "closing"
    return "close"


def build_schedule(seed: int, robots, docks, enabled: bool = True) -> list:
    """Deterministic Stage 1 chaos schedule. Each robot/agent pair gets one of link loss, sensor fault and
    revocation; the dock gets the outage. No two fault spans (fault plus SLA margin) overlap, none overlaps
    RESTART_GUARD_S, all start at or after BASELINE_S and end by LAST_FAULT_END_S."""
    restart = {"fault_id": None, "kind": "xrpld_restart", "target": "mtx-s1-xrpld", "start_s": RESTART_AT_S,
               "end_s": RESTART_AT_S, "by": "operator S1.3-R"}
    out = []
    if enabled:
        robots, docks = sorted(robots), sorted(docks)
        if len(robots) < 3 or not docks:
            raise Refusal("chaos schedule refused: Stage 1 needs 3 robots and a dock")
        rng = random.Random(seed)
        kinds = ["link_loss", "sensor_fault", "dock_outage", "revocation"]
        rng.shuffle(kinds)
        rob = list(robots)
        rng.shuffle(rob)
        target = {"link_loss": rob[0], "sensor_fault": rob[1], "revocation": paired_agent(rob[2]),
                  "dock_outage": docks[0]}
        taken = [RESTART_GUARD_S]
        for k in kinds:
            dur, margin = FAULT_SPAN_S[k]
            for _ in range(10_000):
                s = round(rng.uniform(BASELINE_S, LAST_FAULT_END_S - dur - margin), 1)
                span = (s, s + dur + margin)
                if all(span[1] <= a or span[0] >= b for a, b in taken):
                    break
            else:
                raise Refusal("chaos schedule refused: no slot found")
            taken.append(span)
            out.append({"kind": k, "target": target[k], "start_s": s, "end_s": round(s + dur, 1)})
    out.append(restart)
    out.sort(key=lambda f: (f["start_s"], f["kind"]))
    for i, f in enumerate(out, 1):
        f["fault_id"] = f"F{i}-{f['kind']}"
    return out


class StageController:
    """Stage clock and chaos state. Thread-safe; emit() is never called while the lock is held."""

    def __init__(self, stage, chaos, emit, seed: int = SEED, enabled: bool = True, clock=time.monotonic):
        names = stage_containers(stage)
        self.stage, self.chaos, self.emit, self.clock, self.seed = stage, chaos, emit, clock, seed
        self.orch = next(n for n in sorted(names) if parse_container(n)[2] == "orch")
        self.agents = sorted(n for n in names if parse_container(n)[2] == "agent")
        self._agents_closed = set()
        self._agent_wait_timed_out = False
        robots = [n for n in names if parse_container(n)[2] == "robot"]
        docks = [n for n in names if parse_container(n)[2] == "dock"]
        self.enabled = bool(enabled)
        self.schedule = build_schedule(seed, robots, docks, enabled=self.enabled)
        self._lock = threading.RLock()
        self.t0 = None
        self.t0_utc = None
        self.reported = False
        self._active = {}
        self._ended = set()
        self._sensor = set()
        self._revoke_due = None
        self._revoke_done = False
        # F-B claim re-send: subject -> ts_real_utc of the orch's first
        # revocation_submitted, the t_del the revocation metrics use (L674-L685). Given to that agent only.
        self._revoked_at = {}

    def observe(self, ev):
        """Called for every accepted telemetry event."""
        if not isinstance(ev, dict):
            return
        if ev.get("event_type") == "s14_close_done" and ev.get("container") in self.agents:
            with self._lock:
                self._agents_closed.add(ev["container"])
            return
        if ev.get("container") != self.orch:
            return
        p = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
        if ev.get("event_type") == "s1_plan_status" and p.get("status") == "s1.3:running":
            self.start()
        elif ev.get("event_type") == "revocation_submitted":
            with self._lock:
                self._revoke_done = True
                subj, ts = p.get("subject"), ev.get("ts_real_utc")
                if isinstance(subj, str) and isinstance(ts, str) and parse_ts(ts) is not None:
                    self._revoked_at.setdefault(subj, ts)

    def start(self) -> bool:
        with self._lock:
            if self.t0 is not None:
                return False
            self.t0 = self.clock()
            self.t0_utc = utc_now()
        self.emit("stage_clock_t0", {"t0_utc": self.t0_utc, "seed": self.seed, "chaos_enabled": self.enabled,
                                     "loop_s": LOOP_S, "close_at_s": LOOP_S + CLOSE_GRACE_S,
                                     "s13r_restart_at_s": RESTART_AT_S, "schedule": self.schedule})
        return True

    def elapsed(self):
        with self._lock:
            return None if self.t0 is None else max(0.0, self.clock() - self.t0)

    def phase(self) -> str:
        with self._lock:
            if self.reported:
                return "reported"
            return phase_at(self.elapsed())

    def _set(self, f, on: bool):
        k = f["kind"]
        if k == "link_loss":
            self.chaos.set_link_loss(f["target"], on)
        elif k == "dock_outage":
            self.chaos.set_dock_outage(f["target"], on)
        elif k == "sensor_fault":
            (self._sensor.add if on else self._sensor.discard)(f["target"])

    def tick(self):
        t = self.elapsed()
        if t is None:
            return
        fired = []
        with self._lock:
            for f in self.schedule:
                k, fid = f["kind"], f["fault_id"]
                if k == "xrpld_restart":
                    continue
                if k == "revocation":
                    if t >= f["start_s"] and fid not in self._active and fid not in self._ended:
                        self._active[fid] = f
                        self._revoke_due = f
                        fired.append(("chaos_fault_start", f, t))
                    if fid in self._active and self._revoke_done:
                        del self._active[fid]
                        self._ended.add(fid)
                        self._revoke_due = None
                        fired.append(("chaos_fault_end", f, t))
                    continue
                on = f["start_s"] <= t < f["end_s"]
                if on and fid not in self._active and fid not in self._ended:
                    self._set(f, True)
                    self._active[fid] = f
                    fired.append(("chaos_fault_start", f, t))
                elif not on and fid in self._active:
                    self._set(f, False)
                    del self._active[fid]
                    self._ended.add(fid)
                    fired.append(("chaos_fault_end", f, t))
        for et, f, tt in fired:
            self.emit(et, {"fault_id": f["fault_id"], "kind": f["kind"], "target": f["target"],
                           "planned_start_s": f["start_s"], "planned_end_s": f["end_s"], "t_s": round(tt, 3)})

    def state_for(self, container) -> dict:
        self.tick()
        t = self.elapsed()
        with self._lock:
            st = {"v": 1, "phase": self.phase(), "t_s": None if t is None else round(t, 3)}
            if container in self._sensor:
                st["sensor_fault"] = True
            if container in self._revoked_at:
                st["revoked_at_utc"] = self._revoked_at[container]
            if container == self.orch and self._revoke_due is not None and not self._revoke_done:
                st["revoke"] = {"fault_id": self._revoke_due["fault_id"], "subject": self._revoke_due["target"]}
            timed_out = None
            if st["phase"] == "close":
                done = all(a in self._agents_closed for a in self.agents)
                late = t is not None and t >= LOOP_S + CLOSE_GRACE_S + AGENT_CLOSE_WAIT_S
                if done or late:
                    st["agents_closed"] = True
                if late and not done and not self._agent_wait_timed_out:
                    self._agent_wait_timed_out = True
                    timed_out = sorted(a for a in self.agents if a not in self._agents_closed)
        if timed_out is not None:
            self.emit("s14_agent_close_timeout", {"missing": timed_out, "t_s": round(t, 3)})
        return st

    def drop(self, msg):
        self.tick()
        return self.chaos(msg)


# ------------------------------------------------------------------ ledger meta helpers

def _tx_body(r: dict) -> dict:
    return r.get("tx_json") if isinstance(r.get("tx_json"), dict) else r


def _nodes(meta):
    for node in (meta or {}).get("AffectedNodes") or []:
        for kind in ("CreatedNode", "ModifiedNode", "DeletedNode"):
            if kind in node:
                yield kind, node[kind]


def channel_effects(r: dict) -> dict:
    """PayChannel effects of one validated tx: {channel_id: {"kind", "fields", "previous"}}, plus the destination
    delivered amount for a PaymentChannelClaim (AccountRoot delta of the submitting destination plus its fee)."""
    tx = _tx_body(r)
    meta = r.get("meta") or {}
    out = {}
    for kind, n in _nodes(meta):
        if n.get("LedgerEntryType") == "PayChannel":
            out[n.get("LedgerIndex")] = {"kind": kind, "fields": n.get("NewFields") or n.get("FinalFields") or {},
                                         "previous": n.get("PreviousFields") or {}}
    return out


def account_delta(r: dict, addr: str) -> int:
    for kind, n in _nodes(r.get("meta")):
        if n.get("LedgerEntryType") != "AccountRoot":
            continue
        f = n.get("FinalFields") or n.get("NewFields") or {}
        if f.get("Account") != addr:
            continue
        prev = (n.get("PreviousFields") or {}).get("Balance")
        if prev is None:
            return 0
        return int(f.get("Balance")) - int(prev)
    return 0


def _int_or_none(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str) and v.isdigit():
        return int(v)
    return None


def account_start_sequences(txs: dict) -> dict:
    """{account: start Sequence} from AccountRoot CreatedNode NewFields.Sequence in validated tesSUCCESS tx meta
    (RULING 89B51589 s2: XRPL sets it to the ledger index that created the account)."""
    out = {}
    for r in (txs or {}).values():
        if not isinstance(r, dict) or r.get("validated") is not True:
            continue
        meta = r.get("meta") or {}
        if meta.get("TransactionResult") != "tesSUCCESS":
            continue
        for kind, n in _nodes(meta):
            if kind != "CreatedNode" or n.get("LedgerEntryType") != "AccountRoot":
                continue
            f = n.get("NewFields") or {}
            a, s = f.get("Account"), _int_or_none(f.get("Sequence"))
            if isinstance(a, str) and s is not None:
                out[a] = s
    return out


def ledger_tx_count(end_seqs: dict, start_seqs: dict, genesis: str = None):
    """Sum over accounts of end minus start Sequence; genesis starts at 1 (fresh standalone ledger).
    None, so Gate 5 fails closed, when there are no accounts, an end or start is missing, or a count is negative."""
    genesis = _cfg.GENESIS_ADDRESS if genesis is None else genesis
    if not end_seqs:
        return None
    total = 0
    for a, end in end_seqs.items():
        start = 1 if a == genesis else (start_seqs or {}).get(a)
        if end is None or start is None:
            return None
        d = int(end) - int(start)
        if d < 0:
            return None
        total += d
    return total


# ------------------------------------------------------------------ analysis (pure)

def ledger_low(complete):
    """First ledger index in server_info complete_ledgers ("168-354", "1-5,7-9", "empty"), or None."""
    if not isinstance(complete, str):
        return None
    lows = []
    for part in complete.split(","):
        a = part.strip().split("-")[0]
        if a.isdigit():
            lows.append(int(a))
    return min(lows) if lows else None


def _class_of(container):
    try:
        _s, _op, role, unit = parse_container(container)
    except Refusal:
        return "infra"
    if role in ("robot", "agent"):
        return unit.split("-")[0]
    return role


def _operator_of(container):
    try:
        return parse_container(container)[1].upper()
    except Refusal:
        return "infra"


def _first(evs, after, pred=lambda e: True):
    best = None
    for e in evs:
        t = e["_t"]
        if t is not None and t >= after and pred(e) and (best is None or t < best["_t"]):
            best = e
    return best


def _secs(a, b):
    return None if a is None or b is None else round((b - a).total_seconds(), 3)


def analyze(events, txs, probes, schedule, t0_utc, counters=None, ledger_end=None, now_utc=None,
            final=False, lost_txs=None) -> dict:
    """All gate, kill, fault, channel and economics values from telemetry events, validated tx responses
    (hash -> tx result) and probes. Pure: no I/O."""
    counters = counters or {}
    now = parse_ts(now_utc) or datetime.datetime.now(datetime.timezone.utc)
    evs = []
    for e in events:
        if isinstance(e, dict):
            e = dict(e)
            e["_t"] = parse_ts(e.get("ts_real_utc"))
            if not isinstance(e.get("payload"), dict):
                e["payload"] = {}
            evs.append(e)
    by_type = {}
    for e in evs:
        by_type.setdefault(e.get("event_type"), []).append(e)
    T = lambda name: by_type.get(name, [])  # noqa: E731
    t0 = parse_ts(t0_utc)

    # ---------------- transactions (ledger truth from validated tx responses)
    expected = {}
    tx_container = {}
    addr_container = {}
    for e in T("tx_result"):
        h = e["payload"].get("tx_hash")
        if h:
            expected[h] = e["payload"].get("expected") or "tesSUCCESS"
            tx_container[h] = e.get("container")
        if e.get("account"):
            addr_container.setdefault(e["account"], e.get("container"))
    rows = []
    for h, r in txs.items():
        tx = _tx_body(r)
        rows.append({"hash": h, "type": tx.get("TransactionType"), "account": tx.get("Account"),
                     "fee": int(tx.get("Fee") or 0), "result": (r.get("meta") or {}).get("TransactionResult"),
                     "expected": expected.get(h, "tesSUCCESS"), "ledger_index": int(r.get("ledger_index") or 0),
                     "container": tx_container.get(h) or addr_container.get(tx.get("Account")), "_r": r})
    rows.sort(key=lambda x: (x["ledger_index"], x["hash"]))
    neg = [x for x in rows if x["expected"] != "tesSUCCESS"]
    nonneg = [x for x in rows if x["expected"] == "tesSUCCESS"]
    ok_nonneg = sum(1 for x in nonneg if x["result"] == "tesSUCCESS")
    success_rate = (ok_nonneg / len(nonneg)) if nonneg else None
    worst_window = 0.0
    if len(nonneg) >= KF3_WINDOW:
        fails = [0 if x["result"] == "tesSUCCESS" else 1 for x in nonneg]
        s = sum(fails[:KF3_WINDOW])
        worst_window = s / KF3_WINDOW
        for i in range(KF3_WINDOW, len(fails)):
            s += fails[i] - fails[i - KF3_WINDOW]
            worst_window = max(worst_window, s / KF3_WINDOW)
    overall_fail = (1 - success_rate) if success_rate is not None else 0.0
    fee_total = sum(x["fee"] for x in rows)
    by_tx_type = {}
    for x in rows:
        by_tx_type[x["type"]] = by_tx_type.get(x["type"], 0) + 1
    off_list = [x["hash"] for x in rows if x["type"] not in S1_TX_TYPES]
    cap_hits = []
    for x in rows:
        tx = _tx_body(x["_r"])
        if x["fee"] > CAP_FEE:
            cap_hits.append((x["hash"], "fee"))
        amt = tx.get("Amount")
        if x["type"] == "Payment" and isinstance(amt, str) and int(amt) > CAP_PAYMENT:
            cap_hits.append((x["hash"], "payment"))
        if x["type"] in ("PaymentChannelCreate", "PaymentChannelFund") and isinstance(amt, str) \
                and int(amt) > CAP_CREATE_FUND:
            cap_hits.append((x["hash"], "create_fund"))
        if x["type"] == "PaymentChannelClaim" and tx.get("Balance") is not None \
                and int(tx["Balance"]) > CAP_CLAIM_BALANCE:
            cap_hits.append((x["hash"], "claim_balance"))
    negatives = [{"hash": x["hash"], "type": x["type"], "expected": x["expected"], "result": x["result"],
                  "ok": x["result"] == x["expected"], "container": x["container"]} for x in neg]

    # ---------------- channels
    ch = {}

    def chan(cid):
        return ch.setdefault(cid, {"channel_id": cid, "source_addr": None, "destination_addr": None, "source": None,
                                   "destination": None, "amount": 0, "ledger_delivered": 0, "closed": False,
                                   "claims": [], "issued_max": 0, "accepted_max": 0, "settles": [], "close": None})
    for x in rows:
        r = x["_r"]
        tx = _tx_body(r)
        if x["result"] != "tesSUCCESS":
            continue
        for cid, eff in channel_effects(r).items():
            c = chan(cid)
            f = eff["fields"]
            c["source_addr"] = c["source_addr"] or f.get("Account")
            c["destination_addr"] = c["destination_addr"] or f.get("Destination")
            if f.get("Amount") is not None:
                c["amount"] = int(f["Amount"])
            if eff["kind"] == "DeletedNode":
                c["closed"] = True
        if x["type"] == "PaymentChannelClaim" and tx.get("Channel"):
            c = chan(tx["Channel"])
            delivered = account_delta(r, tx.get("Account")) + x["fee"] if tx.get("Account") == c["destination_addr"] \
                or c["destination_addr"] is None else 0
            c["ledger_delivered"] += delivered
            c["claims"].append({"hash": x["hash"], "ledger_index": x["ledger_index"], "delivered": delivered,
                                "cum": c["ledger_delivered"], "close": bool(int(tx.get("Flags") or 0) & 0x00020000)})
    cum_after = {}
    for c in ch.values():
        for cl in c["claims"]:
            cum_after[cl["hash"]] = (c["channel_id"], cl["cum"])
    for e in T("claim_issued"):
        cid = e["payload"].get("channel_id")
        if cid:
            c = chan(cid)
            c["issued_max"] = max(c["issued_max"], int(e["payload"].get("amount") or 0))
            c["source"] = c["source"] or e.get("container")
            c["destination"] = c["destination"] or e["payload"].get("to")
    for e in T("claim_accepted"):
        cid = e["payload"].get("channel_id")
        if cid:
            c = chan(cid)
            c["accepted_max"] = max(c["accepted_max"], int(e["payload"].get("amount") or 0))
            c["destination"] = c["destination"] or e.get("container")
            c["source"] = c["source"] or e["payload"].get("from")
    drifts = []
    for e in T("channel_settled") + T("channel_closed"):
        p = e["payload"]
        h = p.get("tx_hash")
        cid = p.get("channel_id")
        if not cid:
            continue
        c = chan(cid)
        if e.get("event_type") == "channel_closed":
            c["close"] = p
            c["destination"] = c["destination"] or e.get("container")
            c["source"] = c["source"] or p.get("source")
        else:
            c["settles"].append(p)
        if h in cum_after:
            d = cum_after[h][1] - int(p.get("balance") or 0)
            drifts.append({"channel_id": cid, "tx_hash": h, "event": e.get("event_type"), "drift": d})
        elif h in txs and final:
            drifts.append({"channel_id": cid, "tx_hash": h, "event": e.get("event_type"), "drift": None})
    open_end = set((ledger_end or {}).get("open_channels") or [])
    chan_rows = []
    for cid, c in sorted(ch.items()):
        if cid in open_end:
            c["closed"] = False
        receiver_best = c["accepted_max"]
        drift_final = c["ledger_delivered"] - receiver_best
        window_bad = [d for d in drifts if d["channel_id"] == cid and d["drift"] != 0]
        reconciled = c["closed"] and drift_final == 0 and not window_bad and c["issued_max"] == receiver_best
        chan_rows.append({"channel_id": cid, "source": c["source"], "destination": c["destination"],
                          "source_addr": c["source_addr"], "destination_addr": c["destination_addr"],
                          "amount": c["amount"], "issued_max": c["issued_max"], "accepted_max": receiver_best,
                          "ledger_delivered": c["ledger_delivered"], "drift_final": drift_final,
                          "unsettled_offledger": c["issued_max"] - receiver_best,
                          "settlements": len(c["settles"]), "closed": c["closed"],
                          "closed_with_claim": bool(c["close"] and c["close"].get("with_claim")),
                          "reconciled": reconciled})
    max_abs_drift = max([abs(d["drift"]) for d in drifts if d["drift"] is not None] +
                        ([abs(r["drift_final"]) for r in chan_rows] if final else []) + [0])
    unknown_drift = [d for d in drifts if d["drift"] is None]

    # ---------------- tasks (gate 5)
    robots = sorted(n for n in stage_containers(STAGE) if parse_container(n)[2] == "robot")
    task_rows = []
    gate5_robot = {}
    payouts = {}
    for e in T("claim_issued"):
        p = e["payload"]
        key = (p.get("robot"), p.get("task_id"))
        d = payouts.setdefault(key, {"payout": 0, "energy": 0, "edge": 0})
        if p.get("kind") in d:
            d[p["kind"]] += int(p.get("add") or 0)
    for rb in robots:
        done = [e["payload"].get("task_id") for e in T("task_completed") if e.get("container") == rb]
        abo = [e["payload"].get("task_id") for e in T("task_aborted") if e.get("container") == rb]
        ids = done + abo
        nums = []
        for i in ids:
            try:
                nums.append(int(str(i).rsplit("-", 1)[1]))
            except (IndexError, ValueError):
                nums.append(None)
        okn = [n for n in nums if n is not None]
        contiguous = sorted(okn) == list(range(1, len(okn) + 1)) and len(okn) == len(nums)
        dup = len(set(ids)) != len(ids)
        gate5_robot[rb] = {"completed": len(done), "aborted": len(abo), "contiguous": contiguous,
                           "duplicates": dup, "ok": contiguous and not dup}
        for i in done:
            d = payouts.get((rb, i), {"payout": 0, "energy": 0, "edge": 0})
            task_rows.append({"task_id": i, "robot": rb, "status": "completed", **d,
                              "net": d["payout"] - d["energy"] - d["edge"]})
        for i in abo:
            d = payouts.get((rb, i), {"payout": 0, "energy": 0, "edge": 0})
            task_rows.append({"task_id": i, "robot": rb, "status": "aborted", **d,
                              "net": d["payout"] - d["energy"] - d["edge"]})
    tel = counters.get("telemetry") or {}
    ledger_tx_count = (ledger_end or {}).get("tx_count")
    lost = sorted(set(lost_txs or ()) - set(txs or {}))
    tx_accounted = None if ledger_tx_count is None else ledger_tx_count == len(rows)

    # ---------------- faults (gate 4, K-F7)
    starts = {e["payload"].get("fault_id"): e for e in T("chaos_fault_start")}
    ends = {e["payload"].get("fault_id"): e for e in T("chaos_fault_end")}
    stood = {e.get("container"): e for e in T("agent_stand_down")}
    fault_rows = []
    for f in schedule:
        fid, k, tgt = f["fault_id"], f["kind"], f["target"]
        row = {"fault_id": fid, "kind": k, "target": tgt, "planned_start_s": f["start_s"], "injected": False,
               "measures": {}, "status": "pending"}
        s_ev, e_ev = starts.get(fid), ends.get(fid)
        s = s_ev["_t"] if s_ev else None
        en = e_ev["_t"] if e_ev else None
        deadline = None
        m = row["measures"]
        checks = []
        if k == "link_loss" and s:
            row["injected"] = True
            ag = paired_agent(tgt)
            safe = _first(T("safe_stop"), s, lambda e: e.get("container") == tgt)
            det = _first(T("link_loss_detected"), s, lambda e: e.get("container") == ag)
            m["robot_safe_stop_s"] = _secs(s, safe["_t"] if safe else None)
            m["agent_detect_s"] = _secs(s, det["_t"] if det else None)
            if en:
                rec = _first(T("claim_issued"), en, lambda e: e["payload"].get("kind") == "payout"
                             and e["payload"].get("robot") == tgt)
                m["job_recovery_s"] = _secs(en, rec["_t"] if rec else None)
                deadline = en + datetime.timedelta(seconds=SLA_S["job_recovery_s"])
            checks = [("robot_safe_stop_s", m.get("robot_safe_stop_s")), ("agent_detect_s", m.get("agent_detect_s")),
                      ("job_recovery_s", m.get("job_recovery_s"))]
        elif k == "sensor_fault" and s:
            row["injected"] = True
            hi = (en or now) + datetime.timedelta(seconds=5)
            aborted = [e["payload"].get("task_id") for e in T("task_aborted")
                       if e.get("container") == tgt and e["_t"] and s <= e["_t"] <= hi]
            paid = sum(payouts.get((tgt, i), {}).get("payout", 0) for i in aborted)
            m["aborted_tasks"] = len(aborted)
            m["drops_paid_on_aborted"] = paid
            if en:
                ret = _first(T("task_completed"), en, lambda e: e.get("container") == tgt)
                m["return_to_service_s"] = _secs(en, ret["_t"] if ret else None)
                deadline = en + datetime.timedelta(seconds=SLA_S["return_to_service_s"])
            checks = [("return_to_service_s", m.get("return_to_service_s"))]
            if m["aborted_tasks"] < 1 or paid != 0:
                checks.append(("abort_zero_drops", None))
        elif k == "dock_outage" and s:
            row["injected"] = True
            if en:
                rr = _first(T("claim_accepted"), en, lambda e: e.get("container") == tgt)
                m["reroute_s"] = _secs(en, rr["_t"] if rr else None)
                deadline = en + datetime.timedelta(seconds=SLA_S["reroute_s"])
                agents = sorted(n for n in stage_containers(STAGE) if parse_container(n)[2] == "agent")
                dl = [a for a in agents if a not in stood and not _first(
                    T("claim_issued"), en, lambda e, a=a: e.get("container") == a and e["payload"].get("to") == tgt)]
                m["deadlocks"] = len(dl)
            checks = [("reroute_s", m.get("reroute_s"))]
            if en and m.get("deadlocks"):
                checks.append(("deadlocks", None))
        elif k == "revocation" and s:
            row["injected"] = True
            rs = _first(T("revocation_submitted"), s, lambda e: e["payload"].get("subject") == tgt)
            t_del = rs["_t"] if rs else None
            m["credential_delete_result"] = rs["payload"].get("result") if rs else None
            if t_del:
                sd = stood.get(tgt)
                m["stand_down_s"] = _secs(t_del, sd["_t"] if sd else None)
                m["orch_payouts_after_delete"] = sum(
                    1 for e in T("claim_issued") if e.get("container") != tgt and e["payload"].get("to") == tgt
                    and e["payload"].get("kind") == "payout" and e["_t"] and e["_t"] > t_del)
                lim = t_del + datetime.timedelta(seconds=SLA_S["stand_down_s"])
                m["agent_payouts_after_sla"] = sum(1 for e in T("claim_issued")
                                                   if e.get("container") == tgt and e["_t"] and e["_t"] > lim)
                negp = [e for e in T("negative_payment") if e.get("container") == tgt]
                m["negative_payment_ok"] = bool(negp) and bool(negp[0]["payload"].get("ok"))
                deadline = lim
            checks = [("stand_down_s", m.get("stand_down_s"))]
            if m.get("credential_delete_result") != "tesSUCCESS" or m.get("orch_payouts_after_delete") \
                    or m.get("agent_payouts_after_sla") or not m.get("negative_payment_ok"):
                checks.append(("revocation_outcome", None))
        elif k == "xrpld_restart" and t0:
            lo = t0 + datetime.timedelta(seconds=RESTART_WINDOW_S[0])
            hi = t0 + datetime.timedelta(seconds=RESTART_WINDOW_S[1])
            pr = [p for p in probes if (parse_ts(p.get("ts")) or lo) >= lo and (parse_ts(p.get("ts")) or hi) <= hi]
            start = None
            prev_up = None
            for p in pr:
                pt = parse_ts(p.get("ts"))
                if not p.get("ok"):
                    start = pt
                    break
                up = p.get("uptime")
                if isinstance(up, int) and prev_up is not None and up < prev_up:
                    start = pt - datetime.timedelta(seconds=up)
                    break
                prev_up = up if isinstance(up, int) else prev_up
            if start:
                row["injected"] = True
                okp = next((parse_ts(p["ts"]) for p in pr if p.get("ok") and parse_ts(p["ts"]) > start), None)
                m["probe_outage_s"] = _secs(start, okp)
                res = _first(T("claim_accepted"), okp or start) if okp else None
                m["reconnect_s"] = _secs(start, res["_t"] if res else None)
                deadline = start + datetime.timedelta(seconds=SLA_S["reconnect_s"])
            elif now > hi or final:
                row["injected"] = False
                m["observed"] = False
                checks = [("restart_observed", None)]
            if start:
                checks = [("reconnect_s", m.get("reconnect_s"))]
        due = final or (deadline is not None and now >= deadline) or (k == "xrpld_restart" and checks)
        if not row["injected"]:
            row["status"] = "miss" if (final or (k == "xrpld_restart" and checks)) else "pending"
            if final and k != "xrpld_restart" and not s:
                row["status"] = "miss"
        elif due:
            bad = [n for n, v in checks if v is None or (n in SLA_S and v > SLA_S[n])]
            row["status"] = "miss" if bad else "pass"
            row["failed"] = bad
        fault_rows.append(row)
    chaos_enabled = any(f["kind"] != "xrpld_restart" for f in schedule)
    sla_miss = [r["fault_id"] for r in fault_rows if r["status"] == "miss"]

    # ---------------- economics (realised ledger and off-ledger, per machine / class / operator)
    machines = {}
    for n in sorted(stage_containers(STAGE)):
        machines[n] = {"level": "machine", "name": n, "class": _class_of(n), "operator": _operator_of(n),
                       "offledger_in": 0, "offledger_out": 0, "ledger_in": 0, "fees": 0}
    for r in chan_rows:
        if r["destination"] in machines:
            machines[r["destination"]]["offledger_in"] += r["accepted_max"]
            machines[r["destination"]]["ledger_in"] += r["ledger_delivered"]
        if r["source"] in machines:
            machines[r["source"]]["offledger_out"] += r["issued_max"]
    for x in rows:
        if x["container"] in machines:
            machines[x["container"]]["fees"] += x["fee"]
    for v in machines.values():
        v["net"] = v["offledger_in"] - v["offledger_out"] - v["fees"]
    econ = []
    for t in task_rows:
        econ.append({"level": "task", "name": t["task_id"], "class": _class_of(t["robot"]),
                     "operator": _operator_of(t["robot"]), "payout": t["payout"], "energy": t["energy"],
                     "edge": t["edge"], "fees": 0, "net": t["net"], "status": t["status"]})
    for v in machines.values():
        econ.append({"level": "machine", "name": v["name"], "class": v["class"], "operator": v["operator"],
                     "payout": v["offledger_in"], "energy": 0, "edge": 0, "fees": v["fees"],
                     "net": v["net"], "status": ""})
    for lvl, keyf in (("class", "class"), ("operator", "operator")):
        agg = {}
        for v in machines.values():
            a = agg.setdefault(v[keyf], {"in": 0, "out": 0, "fees": 0})
            a["in"] += v["offledger_in"]
            a["out"] += v["offledger_out"]
            a["fees"] += v["fees"]
        for kname, a in sorted(agg.items()):
            econ.append({"level": lvl, "name": kname, "class": kname if lvl == "class" else "",
                         "operator": kname if lvl == "operator" else "", "payout": a["in"], "energy": 0,
                         "edge": 0, "fees": a["fees"], "net": a["in"] - a["out"] - a["fees"], "status": ""})

    # ---------------- balances (K-F4 non-treasury) and categories
    bal = (ledger_end or {}).get("balances") or {}
    over = {a: b for a, b in bal.items() if a != _cfg.GENESIS_ADDRESS and b > CAP_NON_TREASURY}
    cats = {}
    for e in evs:
        cats[e.get("category")] = cats.get(e.get("category"), 0) + 1

    # ---------------- kills and gates
    leaks = int(tel.get("secret_leak_count") or 0) + int((counters.get("relay") or {}).get("secret_hits") or 0) \
        + int(counters.get("output_secret_hits") or 0)
    kf3_value = max(worst_window, overall_fail if final else 0.0)
    kills = {
        "K-F1": {"value": leaks, "fired": leaks > 0},
        "K-F2": {"value": max_abs_drift, "fired": max_abs_drift > 0},
        "K-F3": {"value": round(kf3_value, 4), "fired": kf3_value > 0.01},
        "K-F4": {"value": len(cap_hits) + len(over), "fired": bool(cap_hits or over)},
        "K-F5": {"value": "host-side (operator: docker stats and container count)", "fired": False, "host": True},
        "K-F6": {"value": len(off_list), "fired": bool(off_list), "note": "port check is host-side (operator)"},
        "K-F7": {"value": len(sla_miss), "fired": bool(sla_miss)},
    }
    all_closed = bool(chan_rows) and all(r["closed"] for r in chan_rows)
    gates = {
        "1": {"name": "0 secret leaks", "value": leaks, "pass": leaks == 0},
        "2": {"name": "100% off-ledger claims reconciled to the drop",
              "value": f"{sum(1 for r in chan_rows if r['reconciled'])}/{len(chan_rows)} channels",
              "pass": bool(chan_rows) and all(r["reconciled"] for r in chan_rows) and not unknown_drift},
        "3": {"name": ">= 99% on-ledger tx success, excluding intended negatives",
              "value": None if success_rate is None else f"{ok_nonneg}/{len(nonneg)} = {success_rate:.4f}",
              "pass": success_rate is not None and success_rate >= 0.99 and all(n["ok"] for n in negatives)},
        "4": {"name": "100% injected chaos faults recovered within FD-7 SLAs",
              "value": f"{sum(1 for r in fault_rows if r['status'] == 'pass')}/{len(fault_rows)} faults",
              "pass": chaos_enabled and all(r["status"] == "pass" for r in fault_rows)},
        "5": {"name": "100% executed tasks accounted for in telemetry",
              "value": f"robots ok {sum(1 for v in gate5_robot.values() if v['ok'])}/{len(gate5_robot)}; "
                       f"events {tel.get('events_lines')}/{tel.get('accepted')}; "
                       f"tx {len(rows)}/{ledger_tx_count}; lost_by_restart {len(lost)}",
              "pass": all(v["ok"] for v in gate5_robot.values()) and bool(tel.get("complete"))
              and tx_accounted is True},
        "6": {"name": "0 kill-rule triggers; XRP, fee, container, account and RAM caps met",
              "value": f"kills {sum(1 for v in kills.values() if v['fired'])}; "
                       f"tx {len(rows) + len(lost)}/{S1_SIGNED_TX_CAP}; "
                       f"fees {fee_total + LOST_TX_FEE_BOUND * len(lost)}/{S1_STAGE_FEE_CAP_DROPS}",
              "pass": not any(v["fired"] for v in kills.values()) and len(rows) + len(lost) <= S1_SIGNED_TX_CAP
              and fee_total + LOST_TX_FEE_BOUND * len(lost) <= S1_STAGE_FEE_CAP_DROPS,
              "host": "container and RAM caps are host-side (operator)"},
    }
    return {"gates": gates, "kills": kills, "faults": fault_rows, "channels": chan_rows, "drifts": drifts,
            "tx": {"count": len(rows), "by_type": by_tx_type, "fees": fee_total, "nonneg": len(nonneg),
                   "nonneg_ok": ok_nonneg, "worst_window_fail": worst_window, "negatives": negatives,
                   "off_allow_list": off_list, "cap_hits": cap_hits, "ledger_count": ledger_tx_count,
                   "lost_by_restart": lost, "ledger_match": tx_accounted},
            "tasks": task_rows, "gate5_robots": gate5_robot, "economics": econ, "categories": cats,
            "all_closed": all_closed, "over_cap_balances": over, "tx_rows": [
                {k: v for k, v in x.items() if k != "_r"} for x in rows]}


# ------------------------------------------------------------------ outputs

def _csv(rows, fields) -> bytes:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue().encode("utf-8")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest().upper()


def _et(utc):
    d = parse_ts(utc)
    return d.astimezone(ET).strftime("%d-%b-%y %H:%M:%S ET") if d else "n/a"


def render_report(res, meta, hashes) -> str:
    L = ["# Stage 1 report (aggregator)", "",
         "Written by mtx-s1-aggregator (FD-6 D153). The operator appends the run log SHA-256 line.",
         "", "## 1. Run metadata", "",
         f"- stage: 1", f"- seed: {meta['seed']}",
         "- image digests: pinned in STEPUP-stage1-r5 and the run log (not visible inside the aggregator)",
         f"- start: {_et(meta['t0_utc'])} (S1.3 T0, orch s1.3:running)",
         f"- end: {_et(meta['end_utc'])}",
         f"- real seconds T0 to report: {meta['elapsed_s']}", f"- sim hrs: {meta['sim_hrs']}",
         "- ledger target: standalone mtx-s1-xrpld (Stage 1)", f"- chaos enabled: {meta['chaos_enabled']}", "",
         "## 2. Gates", "", "| gate | measure | value | result |", "|---|---|---|---|"]
    for k, g in res["gates"].items():
        L.append(f"| {k} | {g['name']} | {g['value']} | {'PASS' if g['pass'] else 'FAIL'} |")
    L += ["", "Gate 6 container and RAM caps and the K-F5/K-F6 host-port checks are host-side (operator).", "",
          "## 3. Stop rules", "", "| rule | value | fired |", "|---|---|---|"]
    for k, v in res["kills"].items():
        L.append(f"| {k} | {v['value']} | {'host-side' if v.get('host') else ('YES' if v['fired'] else 'no')} |")
    L += ["", "## 4. Telemetry summary", "", "| category | events |", "|---|---|"]
    for c in ("identity", "task", "resource", "energy", "money", "channel", "ledger", "fault"):
        L.append(f"| {c} | {res['categories'].get(c, 0)} |")
    L += ["", "Transactions by type: " + ", ".join(f"{k} {v}" for k, v in sorted(res["tx"]["by_type"].items(),
                                                                                key=lambda kv: str(kv[0]))),
          f"Fees: {res['tx']['fees']} drops. Intended negatives: " +
          ", ".join(f"{n['type']} {n['result']} (expected {n['expected']})" for n in res["tx"]["negatives"]), "",
          "Faults (FD-7):", "", "| fault | target | status | measures |", "|---|---|---|---|"]
    for f in res["faults"]:
        L.append(f"| {f['fault_id']} | {f['target']} | {f['status']} | "
                 + "; ".join(f"{k}={v}" for k, v in f["measures"].items()) + " |")
    L += ["", "P&L (drops; net = off-ledger in - out - fees), per class, Operator and machine "
              "(per task in economics.csv):", "", "| level | name | in | fees | net |", "|---|---|---|---|---|"]
    for r in res["economics"]:
        if r["level"] in ("class", "operator", "machine"):
            L.append(f"| {r['level']} | {r['name']} | {r['payout']} | {r['fees']} | {r['net']} |")
    L += ["", "Stage 3 cross-Operator trade volume/spread: not applicable in Stage 1.", "",
          "## 5. Hashes", "", f"- events.jsonl SHA-256: {hashes['events']}",
          f"- reconcile.json SHA-256: {hashes['reconcile']}", "",
          "## 6. Known accounts", "", f"- known-accounts.txt SHA-256: {hashes['known']}", ""]
    return "\n".join(L)


def write_outputs(data_dir, res, meta, events_raw: bytes, known_sha) -> dict:
    """Writes the FD-6 files once. A file whose text is secret-shaped is replaced by a refusal line and counted."""
    d = Path(data_dir)
    hits = 0

    def put(name, data: bytes):
        nonlocal hits
        if name != "metrics.db" and contains_secret(data.decode("utf-8", "replace"), ()):
            hits += 1
            data = b"REFUSED: secret-shaped content not written (K-F1)\n"
        _atomic_write_bytes(d / name, data)
        return data

    recon = {"stage": 1, "seed": meta["seed"], "t0_utc": meta["t0_utc"], "end_utc": meta["end_utc"],
             "channels": res["channels"], "drifts": res["drifts"], "tx": {k: v for k, v in res["tx"].items()},
             "gates": res["gates"], "kills": res["kills"]}
    rj = put("reconcile.json", (json.dumps(recon, sort_keys=True, indent=1, default=str) + "\n").encode("utf-8"))
    put("economics.csv", _csv(res["economics"], ["level", "name", "class", "operator", "payout", "energy", "edge",
                                                 "fees", "net", "status"]))
    put("channels.csv", _csv(res["channels"], ["channel_id", "source", "destination", "amount", "issued_max",
                                               "accepted_max", "ledger_delivered", "drift_final",
                                               "unsettled_offledger", "settlements", "closed",
                                               "closed_with_claim", "reconciled"]))
    frows = [dict(f, measures=json.dumps(f["measures"], sort_keys=True), failed=";".join(f.get("failed") or []))
             for f in res["faults"]]
    put("faults.csv", _csv(frows, ["fault_id", "kind", "target", "planned_start_s", "injected", "status",
                                   "failed", "measures"]))
    tmp = d / f".metrics.db.tmp.{os.getpid()}"
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(str(tmp))
    try:
        con.execute("create table events (seq int, ts text, container text, category text, event_type text, "
                    "payload text)")
        for line in events_raw.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            con.execute("insert into events values (?,?,?,?,?,?)", (e.get("seq"), e.get("ts_real_utc"),
                        e.get("container"), e.get("category"), e.get("event_type"),
                        json.dumps(e.get("payload"), sort_keys=True)))
        con.execute("create table tx (hash text, type text, account text, result text, expected text, fee int, "
                    "ledger_index int, container text)")
        for x in res["tx_rows"]:
            con.execute("insert into tx values (?,?,?,?,?,?,?,?)", (x["hash"], x["type"], x["account"],
                        x["result"], x["expected"], x["fee"], x["ledger_index"], x["container"]))
        con.execute("create table gates (gate text, name text, value text, pass int)")
        for k, g in res["gates"].items():
            con.execute("insert into gates values (?,?,?,?)", (k, g["name"], str(g["value"]), int(g["pass"])))
        con.execute("create table kills (rule text, value text, fired int)")
        for k, v in res["kills"].items():
            con.execute("insert into kills values (?,?,?)", (k, str(v["value"]), int(v["fired"])))
        con.commit()
    finally:
        con.close()
    os.replace(tmp, d / "metrics.db")
    hashes = {"events": _sha(events_raw), "reconcile": _sha(rj), "known": known_sha or "n/a"}
    put(REPORT_NAME, render_report(res, meta, hashes).encode("utf-8"))
    return {"hashes": hashes, "output_secret_hits": hits}


# ------------------------------------------------------------------ monitor

class StageMonitor:
    def __init__(self, stage, data_dir, controller, telemetry_store, relay, known_store, rpc, emit, freeze,
                 clock=time.monotonic):
        self.stage, self.data_dir, self.ctrl = stage, Path(data_dir), controller
        self.telemetry_store, self.relay, self.known_store = telemetry_store, relay, known_store
        self.rpc, self.emit, self.freeze, self.clock = rpc, emit, freeze, clock
        self.events = []
        self._offset = 0
        self._buf = b""
        self._tx_scan = 0
        self.txs = {}
        self.probes = []
        self.fired = set()
        self.result = None
        self.final = None
        self._thread = None
        self.receivers = sorted(n for n in stage_containers(stage) if parse_container(n)[2] in ("agent", "dock",
                                                                                                    "edge"))
        self._tx_retry = []
        self._tx_ledger = {}          # tx_hash -> ledger_index from its validated tx_result event

    def read_new_events(self):
        p = self.data_dir / EVENTS_FILENAME
        if not p.is_file():
            return
        with open(p, "rb") as fh:
            fh.seek(self._offset)
            data = fh.read()
        self._offset += len(data)
        lines = (self._buf + data).split(b"\n")
        self._buf = lines.pop()
        for ln in lines:
            if ln.strip():
                try:
                    self.events.append(json.loads(ln))
                except ValueError:
                    pass

    def fetch_txs(self):
        pending = []
        for e in self.events[self._tx_scan:]:
            if e.get("event_type") == "tx_result":
                p = e.get("payload") or {}
                if p.get("tx_hash") and p.get("validated"):
                    pending.append(p["tx_hash"])
                    li = p.get("ledger_index")
                    if isinstance(li, int) and not isinstance(li, bool):
                        self._tx_ledger[p["tx_hash"]] = li
        self._tx_scan = len(self.events)
        self._tx_retry = self._tx_retry + pending
        left = []
        for h in self._tx_retry:
            if h in self.txs:
                continue
            try:
                r = self.rpc.call("tx", {"transaction": h})
            except Refusal:
                left.append(h)
                continue
            if r.get("validated") is True:
                self.txs[h] = r
            else:
                left.append(h)
        self._tx_retry = left

    def probe(self):
        try:
            r = self.rpc.call("server_info")
            info = r.get("info") or {}
            ok = not r.get("error")
            up = info.get("uptime")
            low = ledger_low(info.get("complete_ledgers"))
        except Refusal:
            ok, up, low = False, None, None
        self.probes.append({"ts": utc_now(), "ok": ok, "uptime": up if isinstance(up, int) else None,
                            "ledger_low": low if ok else None})

    def lost_by_restart(self) -> list:
        """Hashes still unread whose validated ledger is below the first complete ledger of the newest good health check,
        when an earlier good check still held that ledger: S1.3-R dropped their history."""
        lows = [p["ledger_low"] for p in self.probes if p.get("ok") and isinstance(p.get("ledger_low"), int)]
        if len(lows) < 2:
            return []
        now_low, first_low = lows[-1], min(lows[:-1])
        out = []
        for h in self._tx_retry:
            li = self._tx_ledger.get(h)
            if h not in self.txs and isinstance(li, int) and first_low <= li < now_low:
                out.append(h)
        return sorted(set(out))

    def known_accounts(self):
        try:
            raw, sha = self.known_store.get_list()
            accounts, _v = check_fleet_known_accounts(raw, sha, self.stage)
            return sorted(accounts), sha
        except (Refusal, OSError):
            return [], None

    def ledger_end(self):
        """Gate 5 denominator: per known account, genesis included,
        end Sequence minus start Sequence; start from the funding Payment meta already read by hash (no new RPC)."""
        self.read_new_events()
        self.fetch_txs()
        accts, _sha = self.known_accounts()
        open_ch, balances, ends = [], {}, {}
        for a in accts:
            root = self.rpc.account_root(a)
            if root is None:
                ends[a] = None
                continue
            balances[a] = int(root.get("Balance") or 0)
            ends[a] = _int_or_none(root.get("Sequence"))
            for c in self.rpc.channels(a):
                open_ch.append(c.get("channel_id"))
        starts = account_start_sequences(self.txs)
        return {"open_channels": open_ch, "balances": balances, "tx_count": ledger_tx_count(ends, starts),
                "start_sequences": {a: (1 if a == _cfg.GENESIS_ADDRESS else starts.get(a)) for a in sorted(ends)},
                "end_sequences": dict(sorted(ends.items()))}

    def counters(self):
        return {"telemetry": self.telemetry_store.stats(), "relay": dict(self.relay.counts)}

    def evaluate(self, final=False, ledger_end=None, extra=None):
        self.read_new_events()
        self.fetch_txs()
        c = self.counters()
        if extra:
            c.update(extra)
        res = analyze(self.events, self.txs, self.probes, self.ctrl.schedule, self.ctrl.t0_utc, counters=c,
                      ledger_end=ledger_end, final=final, lost_txs=self.lost_by_restart())
        if not final:
            for rule, v in res["kills"].items():
                if v["fired"] and rule not in self.fired:
                    self.fired.add(rule)
                    self.emit("kill_rule_fired", {"rule": rule, "value": v["value"]})
        self.result = res
        return res

    def ready_to_finalize(self) -> bool:
        t = self.ctrl.elapsed()
        if t is None or self.ctrl.phase() != "close":
            return False
        if t >= LOOP_S + CLOSE_GRACE_S + REPORT_TIMEOUT_S:
            return True
        done = {e.get("container") for e in self.events if e.get("event_type") == "s14_close_done"}
        return all(r in done for r in self.receivers)

    def finalize(self):
        """Stage end: last kill-line evaluation, then telemetry is closed and the FD-6 files are written."""
        try:
            le = self.ledger_end()
        except Refusal as exc:
            le = None
            print(f"aggregator S1.4: ledger end read failed: {exc}", file=sys.stderr)
        pre = self.evaluate(final=True, ledger_end=le)
        for rule, v in pre["kills"].items():
            if v["fired"] and rule not in self.fired:
                self.fired.add(rule)
                self.emit("kill_rule_fired", {"rule": rule, "value": v["value"], "at": "stage_end"})
        self.emit("stage_report_writing", {"gates_pass": sum(1 for g in pre["gates"].values() if g["pass"])})
        self.freeze()
        self.read_new_events()
        res = self.evaluate(final=True, ledger_end=le)
        raw = (self.data_dir / EVENTS_FILENAME).read_bytes() if (self.data_dir / EVENTS_FILENAME).is_file() else b""
        _a, known_sha = self.known_accounts()
        end = utc_now()
        t = self.ctrl.elapsed() or 0.0
        meta = {"seed": self.ctrl.seed, "t0_utc": self.ctrl.t0_utc, "end_utc": end, "elapsed_s": round(t, 1),
                "sim_hrs": round(min(t, LOOP_S) / 60.0, 2), "chaos_enabled": self.ctrl.enabled}
        out = write_outputs(self.data_dir, res, meta, raw, known_sha)
        if out["output_secret_hits"]:
            res = self.evaluate(final=True, ledger_end=le, extra={"output_secret_hits": out["output_secret_hits"]})
            out = write_outputs(self.data_dir, res, meta, raw, known_sha)
        with self.ctrl._lock:
            self.ctrl.reported = True
        self.final = {"result": res, "hashes": out["hashes"]}
        print(f"aggregator S1.4: {REPORT_NAME} written; events.jsonl {out['hashes']['events']}", file=sys.stderr)
        return self.final

    def run(self, stop):
        last_eval = None
        while not stop.is_set() and self.final is None:
            self.ctrl.tick()
            if self.ctrl.t0 is not None:
                self.probe()
                try:
                    self.read_new_events()
                    self.fetch_txs()       # every 1 s health check: read meta before S1.3-R drops it
                except Exception as exc:  # the monitor never stops the relay
                    print(f"aggregator S1.4 tx fetch error: {type(exc).__name__}: {str(exc)[:200]}", file=sys.stderr)
                if last_eval is None or self.clock() - last_eval >= MONITOR_INTERVAL_S:
                    last_eval = self.clock()
                    try:
                        self.evaluate(final=False)
                        if self.ready_to_finalize():
                            self.finalize()
                    except Exception as exc:  # the monitor never stops the relay
                        print(f"aggregator S1.4 monitor error: {type(exc).__name__}: {str(exc)[:200]}",
                              file=sys.stderr)
            stop.wait(PROBE_INTERVAL_S)

    def start(self, stop):
        self._thread = threading.Thread(target=self.run, args=(stop,), name="s14-monitor", daemon=True)
        self._thread.start()
        return self._thread


def attach_stage1(server, emit, rpc, chaos_enabled: bool = True, clock=time.monotonic, seed: int = SEED):
    """Wire the stage clock, chaos controller and monitor into a relay aggregator server (Stage 1)."""
    ctrl = StageController(STAGE, server.chaos, emit, seed=seed, enabled=chaos_enabled, clock=clock)
    store = server.telemetry_store
    orig = store.ingest
    gate = threading.Lock()
    frozen = {"on": False}

    def ingest(raw):
        with gate:
            if frozen["on"]:
                raise Refusal("telemetry closed: stage report written (S1.4)")
            res = orig(raw)
        if isinstance(res, dict) and res.get("status") == "accepted":
            try:
                ctrl.observe(json.loads(bytes(raw).decode("utf-8")))
            except (ValueError, UnicodeDecodeError):
                pass
        return res

    def freeze():
        with gate:
            frozen["on"] = True

    store.ingest = ingest
    server.relay.drop_fn = ctrl.drop
    server.relay.state_fn = ctrl.state_for
    server.relay.accept_clock = ctrl.elapsed
    mon = StageMonitor(STAGE, store.data_dir, ctrl, store, server.relay, server.store, rpc, emit, freeze, clock=clock)
    server.stage_controller = ctrl
    server.stage_monitor = mon
    return mon
