"""S1.4: stage clock, chaos schedule and controller, S13 close and
stand-down paths, the gated robot loop, the drop-level analysis and the FD-6 outputs. No network, no Docker."""
import datetime
import json
import tempfile
import threading
import types
import unittest
from pathlib import Path

from mtxnet import fleet_ledger_runner as L
from mtxnet import fleet_relay as fr
from mtxnet import fleet_s13 as S
from mtxnet import fleet_s14 as X
from mtxnet.errors import Refusal
from mtxnet.fleet_aggregator_runner import TelemetryStore
from mtxnet.fleet_ledger_entry import robot_s13_loop
from tests.test_fleet_s1_ledger import AGENTS, DOCK, EDGE, ORCH
from tests.test_fleet_s13 import ROBOTS, LocalRelay, World

S1 = sorted(fr.stage_containers(1))
S1_ROBOTS = [n for n in S1 if n.endswith("-robot")]
S1_DOCKS = [n for n in S1 if "-dock-" in n]
TF_CLOSE = 0x00020000


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def add_tfclose(fake):
    """tfClose: a Claim with tfClose deletes the channel (destination close, D101); a Balance is applied first."""
    inner = fake.apply

    def apply(tx):
        if tx["TransactionType"] == "PaymentChannelClaim" and int(tx.get("Flags") or 0) & TF_CLOSE:
            for src, chans in fake.chans.items():
                for c in chans:
                    if c["channel_id"] == tx["Channel"]:
                        if tx["Account"] != c["destination_account"]:
                            return "tecNO_PERMISSION"
                        if "Balance" in tx:
                            if int(tx["Balance"]) <= int(c.get("balance") or 0):
                                return "temBAD_AMOUNT"
                            c["balance"] = tx["Balance"]
                        chans.remove(c)
                        fake.closed.append(dict(c, with_balance="Balance" in tx))
                        return "tesSUCCESS"
            return "tecNO_ENTRY"
        return inner(tx)

    fake.closed = []
    fake.apply = apply


class Schedule(unittest.TestCase):
    def test_deterministic_and_placed(self):
        a = X.build_schedule(X.SEED, S1_ROBOTS, S1_DOCKS)
        b = X.build_schedule(X.SEED, list(reversed(S1_ROBOTS)), S1_DOCKS)
        self.assertEqual(a, b)
        self.assertNotEqual(a, X.build_schedule(X.SEED + 1, S1_ROBOTS, S1_DOCKS))
        kinds = sorted(f["kind"] for f in a)
        self.assertEqual(kinds, ["dock_outage", "link_loss", "revocation", "sensor_fault", "xrpld_restart"])
        self.assertEqual([f["fault_id"][:3] for f in a], ["F1-", "F2-", "F3-", "F4-", "F5-"])
        spans = [X.RESTART_GUARD_S]
        pairs = set()
        for f in a:
            if f["kind"] == "xrpld_restart":
                self.assertEqual(f["start_s"], X.RESTART_AT_S)
                continue
            dur, margin = X.FAULT_SPAN_S[f["kind"]]
            self.assertGreaterEqual(f["start_s"], X.BASELINE_S)
            self.assertLessEqual(f["start_s"] + dur + margin, X.LAST_FAULT_END_S)
            s = (f["start_s"], f["start_s"] + dur + margin)
            for o in spans:
                self.assertTrue(s[1] <= o[0] or s[0] >= o[1], (f, o))
            spans.append(s)
            if f["kind"] == "dock_outage":
                self.assertEqual(f["target"], S1_DOCKS[0])
            else:
                pairs.add(f["target"].rsplit("-", 1)[0])
        self.assertEqual(len(pairs), 3)
        rev = [f for f in a if f["kind"] == "revocation"][0]
        self.assertTrue(rev["target"].endswith("-agent"))

    def test_disabled_keeps_only_s13r(self):
        s = X.build_schedule(X.SEED, S1_ROBOTS, S1_DOCKS, enabled=False)
        self.assertEqual([f["kind"] for f in s], ["xrpld_restart"])

    def test_phase_and_env(self):
        self.assertEqual(X.phase_at(None), "wait")
        self.assertEqual(X.phase_at(0), "running")
        self.assertEqual(X.phase_at(899.9), "running")
        self.assertEqual(X.phase_at(900), "closing")
        self.assertEqual(X.phase_at(930), "close")
        self.assertTrue(X.chaos_enabled_from_env({}))
        self.assertFalse(X.chaos_enabled_from_env({"CHAOS_ENABLED": "false"}))
        with self.assertRaises(Refusal):
            X.chaos_enabled_from_env({"CHAOS_ENABLED": "maybe"})


def orch_running():
    return {"container": "mtx-s1-a-orch", "event_type": "s1_plan_status",
            "payload": {"role": "orch", "status": "s1.3:running"}}


class Controller(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.ev = []
        self.chaos = fr.ChaosDrops()
        self.c = X.StageController(1, self.chaos, lambda t, p: self.ev.append((t, p)), clock=self.clk)
        self.f = {f["kind"]: f for f in self.c.schedule}

    def at(self, s):
        self.clk.t = self.c.t0 + s
        self.c.tick()

    def test_t0_once_from_orch_only(self):
        self.assertEqual(self.c.state_for(S1_ROBOTS[0])["phase"], "wait")
        self.c.observe(dict(orch_running(), container=AGENTS[0]))
        self.assertIsNone(self.c.t0)
        self.c.observe(orch_running())
        self.c.observe(orch_running())
        self.assertEqual([t for t, _ in self.ev], ["stage_clock_t0"])
        self.assertEqual(self.ev[0][1]["schedule"], self.c.schedule)
        self.assertEqual(self.c.state_for(S1_ROBOTS[0])["phase"], "running")

    def test_link_dock_sensor_toggle(self):
        self.c.observe(orch_running())
        lk, dk, sn = self.f["link_loss"], self.f["dock_outage"], self.f["sensor_fault"]
        msg = {"from": lk["target"], "to": fr.paired_agent(lk["target"])}
        self.at(lk["start_s"] - 1)
        self.assertIsNone(self.c.drop(msg))
        self.at(lk["start_s"] + 1)
        self.assertEqual(self.c.drop(msg), "link_loss")
        self.at(lk["end_s"] + 0.1)
        self.assertIsNone(self.c.drop(msg))
        self.at(dk["start_s"] + 1)
        self.assertEqual(self.c.drop({"from": AGENTS[0], "to": dk["target"]}), "dock_outage")
        self.at(dk["end_s"] + 1)
        self.assertIsNone(self.c.drop({"from": AGENTS[0], "to": dk["target"]}))
        self.at(sn["start_s"] + 1)
        self.assertTrue(self.c.state_for(sn["target"]).get("sensor_fault"))
        self.assertNotIn("sensor_fault", self.c.state_for(lk["target"]))
        self.at(sn["end_s"] + 1)
        self.assertNotIn("sensor_fault", self.c.state_for(sn["target"]))
        starts = [p["fault_id"] for t, p in self.ev if t == "chaos_fault_start"]
        ends = [p["fault_id"] for t, p in self.ev if t == "chaos_fault_end"]
        for k in ("link_loss", "dock_outage", "sensor_fault"):
            self.assertEqual(starts.count(self.f[k]["fault_id"]), 1)
            self.assertEqual(ends.count(self.f[k]["fault_id"]), 1)

    def test_revoke_only_to_orch_until_submitted(self):
        self.c.observe(orch_running())
        rv = self.f["revocation"]
        self.at(rv["start_s"] - 1)
        self.assertNotIn("revoke", self.c.state_for(self.c.orch))
        self.at(rv["start_s"] + 1)
        st = self.c.state_for(self.c.orch)
        self.assertEqual(st["revoke"], {"fault_id": rv["fault_id"], "subject": rv["target"]})
        self.assertNotIn("revoke", self.c.state_for(rv["target"]))
        self.c.observe({"container": self.c.orch, "event_type": "revocation_submitted", "payload": {}})
        self.assertNotIn("revoke", self.c.state_for(self.c.orch))
        self.assertIn(rv["fault_id"], [p["fault_id"] for t, p in self.ev if t == "chaos_fault_end"])

    def test_phases_and_disabled(self):
        self.c.observe(orch_running())
        self.at(905)
        self.assertEqual(self.c.state_for(ORCH)["phase"], "closing")
        self.at(931)
        self.assertEqual(self.c.state_for(ORCH)["phase"], "close")
        self.c.reported = True
        self.assertEqual(self.c.state_for(ORCH)["phase"], "reported")
        off = X.StageController(1, fr.ChaosDrops(), lambda t, p: None, enabled=False, clock=self.clk)
        off.observe(orch_running())
        for s in range(0, 900, 5):
            self.clk.t = off.t0 + s
            self.assertIsNone(off.drop({"from": S1_ROBOTS[0], "to": fr.paired_agent(S1_ROBOTS[0])}))
            self.assertNotIn("sensor_fault", off.state_for(S1_ROBOTS[0]))


class ClockedWorld(World):
    def __init__(self):
        super().__init__()
        add_tfclose(self.f.fake)
        self.st = {"v": 1, "phase": "running", "t_s": 10.0}
        self.t = [0.0]
        self.events = []
        # One stage clock: t_s advances with self.t; the relay stamps accepts from it (RULING 89B51589 s1).
        self.store.accept_clock = lambda: self.st["t_s"] + self.t[0]
        for n, r in self.roles.items():
            r.clock = lambda: dict(self.st, t_s=self.st["t_s"] + self.t[0])
            r.now = lambda: self.t[0]
            r.on_event = lambda et, p, name=n: self.events.append((name, et, p))

    def ev(self, et, name=None):
        return [p for n, e, p in self.events if e == et and (name is None or n == name)]


class S13Close(unittest.TestCase):
    def setUp(self):
        self.w = ClockedWorld()

    def tearDown(self):
        self.w.close()

    def test_close_claims_unsettled_and_plain_closes_settled(self):
        w = self.w
        for r in ROBOTS:
            w.proof(r, task="c1")
        w.cycle(0.1)
        w.cycle(5.2)        # settle everything (8 claims)
        self.assertEqual(len(w.txs("PaymentChannelClaim")), 8)
        w.proof(ROBOTS[0], task="c2")
        w.cycle(5.3)        # new unsettled value on agent0's orch channel, agent0->dock, agent0->edge
        n_before = len(w.txs("PaymentChannelClaim"))
        w.st["phase"] = "closing"
        w.proof(ROBOTS[1], task="late")
        st = w.cycle(5.4)
        self.assertTrue(all(v == "s1.4:closing" for v in st.values()), st)
        self.assertEqual(len(w.txs("PaymentChannelClaim")), n_before)
        self.assertTrue(any(p.get("reason") == "stage_closing" for p in w.ev("s13_refused")))
        w.st["phase"] = "close"
        st = w.cycle(5.5)
        self.assertEqual({st[DOCK], st[EDGE]}, {"s1.4:wait_agents"}, st)
        self.assertTrue(all(st[n] == "s1.4:closed" for n in list(AGENTS) + [ORCH]), st)
        w.st["agents_closed"] = True
        st = w.cycle(5.55)
        self.assertTrue(all(v == "s1.4:closed" for v in st.values()), st)
        self.assertEqual(sum(len(v) for v in w.f.fake.chans.values()), 0)
        closed = w.ev("channel_closed")
        self.assertEqual(len(closed), len(w.f.fake.closed))
        with_claim = [c for c in closed if c["with_claim"]]
        self.assertGreaterEqual(len(with_claim), 1)
        for c in with_claim:
            self.assertGreater(c["balance"], c["ledger_balance_before"])
        for c in closed:
            if not c["with_claim"]:
                self.assertEqual(c["balance"], c["ledger_balance_before"])
        a0 = [c for c in closed if c["source"] == ORCH and c["with_claim"]]
        self.assertEqual(len(a0), 1)
        self.assertEqual(sorted(p["role"] for p in w.ev("s14_close_done")), ["agent"] * 3 + ["dock", "edge"])
        # closed is final: a later step signs nothing
        n = len(w.f.fake.submitted)
        w.cycle(5.6)
        self.assertEqual(len(w.f.fake.submitted), n)

    def test_revoke_once_then_agent_stands_down_and_negative_payment(self):
        w = self.w
        target = AGENTS[1]
        w.proof(ROBOTS[1], task="pre")
        w.cycle(0.1)        # agents cache their CERT_V1 index
        w.st["revoke"] = {"fault_id": "F4-revocation", "subject": target}
        w.cycle(0.2)
        w.cycle(0.3)
        self.assertEqual(len(w.txs("CredentialDelete")), 1)
        self.assertEqual(len(w.ev("revocation_submitted", ORCH)), 1)
        self.assertEqual(w.ev("revocation_submitted", ORCH)[0]["result"], "tesSUCCESS")
        del w.st["revoke"]
        w.t[0] = CRED_AGE                  # run 13: the agent re-reads CERT_V1 by age, not by step count
        for i in range(4):
            w.cycle(0.4 + i / 10)
        self.assertEqual(len(w.ev("agent_stand_down", target)), 1)
        neg = w.ev("negative_payment", target)
        self.assertEqual(len(neg), 1)
        self.assertTrue(neg[0]["ok"], neg)
        self.assertEqual(neg[0]["result"], "tecBAD_CREDENTIALS")
        pays = [t for t in w.txs("Payment") if t["Account"] == w.f.keys[target].classic_address]
        self.assertEqual(len(pays), 1)
        self.assertEqual(pays[0]["CredentialIDs"], [neg and w.ev("agent_stand_down", target)[0]["credential_id"]])
        before = len(w.ev("claim_issued", target))
        w.proof(ROBOTS[1], task="post")
        w.cycle(1.0)
        self.assertEqual(len(w.ev("claim_issued", target)), before)
        self.assertTrue(any(p.get("reason") == "agent_stood_down" for p in w.ev("s13_refused", target)))
        self.assertEqual(len(w.ev("agent_stand_down", AGENTS[0])), 0)

    def test_revoke_refuses_non_agent_subject(self):
        w = self.w
        w.st["revoke"] = {"fault_id": "F4-revocation", "subject": DOCK}
        w.cycle(0.1)
        w.cycle(0.2)
        self.assertEqual(w.txs("CredentialDelete"), [])
        self.assertEqual(len(w.ev("revocation_refused", ORCH)), 1)

    def test_link_loss_detected_and_restored(self):
        w = self.w
        a = AGENTS[0]
        w.proof(ROBOTS[0], task="l1")
        w.cycle(0.1)
        w.t[0] = 3.0
        w.cycle(0.2)
        self.assertEqual(len(w.ev("link_loss_detected", a)), 1)
        w.t[0] = 4.0
        w.cycle(0.3)
        self.assertEqual(len(w.ev("link_loss_detected", a)), 1)
        w.proof(ROBOTS[0], task="l2")
        w.t[0] = 5.0
        w.cycle(0.4)
        self.assertEqual(len(w.ev("link_restored", a)), 1)


class RobotLoop(unittest.TestCase):
    def run_loop(self, script, drop_when=lambda cycle, body: False):
        sent, tel = [], []
        it = iter(script)
        cyc = [0]

        class Relay:
            last_state = None

            def poll(self):
                cyc[0] += 1
                self.last_state = next(it)
                return []

            def send(self, to, t, body):
                sent.append(body)
                return {"status": "accepted", "dropped": True} if drop_when(cyc[0], body) else {"status": "accepted"}

        class Tel:
            def emit(self, category, event_type, payload, **kw):
                tel.append((category, event_type, payload))

            def flush(self):
                pass

        class Rt:
            stage = 1
            container = ROBOTS[0]
            telemetry = Tel()

            def run_phase_b_cycle(self, task_id, ts_sim_hr, require_readonly=False):
                tel.append(("task", "task_completed", {"task_id": task_id}))
                return {"proof_for": task_id}

        with tempfile.TemporaryDirectory() as td:
            robot_s13_loop(Rt(), Relay(), max_cycles=len(script), interval_s=0,
                           health_path=str(Path(td) / "health.json"))
        return sent, tel

    def ids(self, tel):
        return [p["task_id"] for c, e, p in tel if e in ("task_completed", "task_aborted")]

    def test_gated_by_phase_and_stop(self):
        run = {"v": 1, "phase": "running", "t_s": 1.0}
        script = [{"v": 1, "phase": "wait"}, None, run, run, {"v": 1, "phase": "closing"}, {"v": 1, "phase": "close"}]
        sent, tel = self.run_loop(script)
        ids = self.ids(tel)
        self.assertEqual(ids, [f"{ROBOTS[0]}-tick-1", f"{ROBOTS[0]}-tick-2"])
        self.assertEqual([e for c, e, p in tel].count("robot_stopped"), 1)

    def test_sensor_abort_and_link_safe_stop(self):
        run = {"v": 1, "phase": "running", "t_s": 1.0}
        sens = dict(run, sensor_fault=True)
        script = [run, sens, sens, run, run, run, run, run]
        def drop(cycle, body):
            # link loss over cycles 4 and 5: tick-4 is dropped, then every resend in cycle 5
            return cycle in (4, 5)
        sent, tel = self.run_loop(script, drop)
        names = [e for c, e, p in tel]
        self.assertEqual(names.count("sensor_fault_detected"), 1)
        self.assertEqual(names.count("sensor_fault_cleared"), 1)
        ab = [p for c, e, p in tel if e == "task_aborted"]
        self.assertEqual([p["drops_paid"] for p in ab], [0, 0])
        self.assertEqual(names.count("safe_stop"), 1)
        self.assertEqual(names.count("safe_stop_end"), 1)
        ids = self.ids(tel)
        nums = [int(i.rsplit("-", 1)[1]) for i in ids]
        self.assertEqual(nums, list(range(1, len(nums) + 1)))
        self.assertEqual(len(set(ids)), len(ids))
        self.assertNotIn({"proof_for": ab[0]["task_id"]}, sent)
        # no new task in the cycle that found the link down
        i_stop = names.index("safe_stop")
        i_end = names.index("safe_stop_end")
        between = [e for e in names[i_stop:i_end] if e in ("task_completed", "task_aborted")]
        self.assertEqual(between, [])
        # cycle 4: the resend of tick-1 is dropped first, so no task in cycles 4 and 5; tick-4..6 in cycles 6..8
        self.assertEqual(ids[-1], f"{ROBOTS[0]}-tick-6")


# ---------------------------------------------------------------- analysis with synthetic ledger meta

T0 = datetime.datetime(2026, 12, 27, 15, 0, 0, tzinfo=datetime.timezone.utc)
ORCH_ADDR, A0_ADDR = "rFAKE0ORCH0ADDR", "rFAKE0AGENT0ZERO"
CID = "C" * 64


def ts(s):
    return (T0 + datetime.timedelta(seconds=s)).isoformat().replace("+00:00", "Z")


def event(s, container, et, payload, cat="money"):
    return {"ts_real_utc": ts(s), "container": container, "event_type": et, "payload": payload, "category": cat}


def tx(h, ttype, account, meta_nodes, result="tesSUCCESS", li=20, **fields):
    return {"validated": True, "ledger_index": li, "tx_json": dict(TransactionType=ttype, Account=account, Fee="12",
                                                                   **fields),
            "meta": {"TransactionResult": result, "AffectedNodes": meta_nodes}}


def root(addr, before, after):
    return {"ModifiedNode": {"LedgerEntryType": "AccountRoot", "FinalFields": {"Account": addr, "Balance": str(after)},
                             "PreviousFields": {"Balance": str(before)}}}


def chan_node(kind, amount=500_000, balance=None):
    f = {"Account": ORCH_ADDR, "Destination": A0_ADDR, "Amount": str(amount)}
    if balance is not None:
        f["Balance"] = str(balance)
    key = "NewFields" if kind == "CreatedNode" else "FinalFields"
    return {kind: {"LedgerEntryType": "PayChannel", "LedgerIndex": CID, key: f}}


class Analysis(unittest.TestCase):
    def base(self, accepted=9_000, close_delivered=3_000):
        sched = [{"fault_id": "F1-link_loss", "kind": "link_loss", "target": ROBOTS[0], "start_s": 200.0,
                  "end_s": 215.0}]
        agent = fr.paired_agent(ROBOTS[0])
        evs = [
            event(1, ORCH, "tx_result", {"tx_hash": "H1", "validated": True}, "ledger"),
            event(10, ORCH, "claim_issued", {"channel_id": CID, "to": agent, "amount": 6_000, "add": 6_000,
                                             "kind": "payout", "robot": ROBOTS[0], "task_id": "t-1"}),
            event(11, agent, "claim_accepted", {"channel_id": CID, "from": ORCH, "amount": 6_000}),
            event(12, agent, "tx_result", {"tx_hash": "H2", "validated": True}, "ledger"),
            event(12, agent, "channel_settled", {"channel_id": CID, "balance": 6_000, "tx_hash": "H2"}, "channel"),
            event(200, "aggregator", "chaos_fault_start", {"fault_id": "F1-link_loss"}, "fault"),
            event(201.5, ROBOTS[0], "safe_stop", {}, "fault"),
            event(203, agent, "link_loss_detected", {}, "fault"),
            event(215, "aggregator", "chaos_fault_end", {"fault_id": "F1-link_loss"}, "fault"),
            event(220, ORCH, "claim_issued", {"channel_id": CID, "to": agent, "amount": 9_000, "add": 3_000,
                                              "kind": "payout", "robot": ROBOTS[0], "task_id": "t-2"}),
            event(221, agent, "claim_accepted", {"channel_id": CID, "from": ORCH, "amount": accepted}),
            event(931, agent, "tx_result", {"tx_hash": "H3", "validated": True}, "ledger"),
            event(931, agent, "channel_closed", {"channel_id": CID, "balance": 9_000, "tx_hash": "H3",
                                                 "with_claim": True, "source": ORCH}, "channel"),
        ]
        txs = {
            "H1": tx("H1", "PaymentChannelCreate", ORCH_ADDR, [chan_node("CreatedNode")], li=11, Amount="500000"),
            "H2": tx("H2", "PaymentChannelClaim", A0_ADDR, [chan_node("ModifiedNode", balance=6_000),
                                                            root(A0_ADDR, 100_000, 105_988)], li=12,
                     Channel=CID, Balance="6000"),
            "H3": tx("H3", "PaymentChannelClaim", A0_ADDR, [chan_node("DeletedNode", balance=9_000),
                                                            root(A0_ADDR, 105_988, 105_988 + close_delivered - 12)],
                     li=40, Channel=CID, Balance="9000", Flags=TF_CLOSE),
        }
        tel = {"secret_leak_count": 0, "complete": True, "events_lines": 13, "accepted": 13}
        return evs, txs, sched, tel

    def run_it(self, **kw):
        evs, txs, sched, tel = self.base(**kw)
        return analyze_fixture(evs, txs, sched, tel)

    def test_clean_channel_reconciles(self):
        r = self.run_it()
        ch = r["channels"][0]
        self.assertEqual(ch["ledger_delivered"], 9_000)
        self.assertEqual(ch["drift_final"], 0)
        self.assertTrue(ch["closed"])
        self.assertTrue(ch["reconciled"], ch)
        self.assertTrue(r["gates"]["2"]["pass"])
        self.assertFalse(r["kills"]["K-F2"]["fired"])
        self.assertEqual([d["drift"] for d in r["drifts"]], [0, 0])
        f = r["faults"][0]
        self.assertEqual(f["status"], "pass", f)
        self.assertEqual(f["measures"]["robot_safe_stop_s"], 1.5)
        self.assertEqual(f["measures"]["agent_detect_s"], 3.0)
        self.assertEqual(f["measures"]["job_recovery_s"], 5.0)

    def test_open_channel_not_reconciled(self):
        evs, txs, sched, tel = self.base()
        r = X.analyze(evs, txs, [], sched, ts(0), counters={"telemetry": tel}, now_utc=ts(1200), final=True,
                      ledger_end={"open_channels": [CID], "tx_count": len(txs)})
        self.assertFalse(r["channels"][0]["closed"])
        self.assertFalse(r["channels"][0]["reconciled"])
        self.assertFalse(r["gates"]["2"]["pass"])

    def test_drift_fires_kf2_and_fails_gate2(self):
        r = self.run_it(close_delivered=2_000)       # ledger delivered 1,000 drops short of the receiver's claim
        self.assertEqual(r["channels"][0]["drift_final"], -1_000)
        self.assertTrue(r["kills"]["K-F2"]["fired"])
        self.assertFalse(r["gates"]["2"]["pass"])
        r = self.run_it(accepted=6_000)               # issued 9,000 never accepted: not reconciled
        self.assertFalse(r["channels"][0]["reconciled"])

    def test_sla_miss_fires_kf7(self):
        evs, txs, sched, tel = self.base()
        for e in evs:
            if e["event_type"] == "safe_stop":
                e["ts_real_utc"] = ts(207)
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertEqual(r["faults"][0]["status"], "miss")
        self.assertIn("robot_safe_stop_s", r["faults"][0]["failed"])
        self.assertTrue(r["kills"]["K-F7"]["fired"])
        self.assertFalse(r["gates"]["4"]["pass"])

    def test_negative_excluded_and_kf3(self):
        evs, txs, sched, tel = self.base()
        evs.append(event(300, AGENTS[1], "tx_result", {"tx_hash": "N1", "validated": True,
                                                       "expected": "tecBAD_CREDENTIALS"}, "ledger"))
        txs["N1"] = tx("N1", "Payment", "rFAKE0NEG0SENDER", [], result="tecBAD_CREDENTIALS",
                       Amount="1000", Destination=ORCH_ADDR)
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertEqual(r["tx"]["nonneg"], 3)
        self.assertTrue(r["tx"]["negatives"][0]["ok"])
        self.assertFalse(r["kills"]["K-F3"]["fired"])
        txs["N1"]["meta"]["TransactionResult"] = "tesSUCCESS"
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertFalse(r["tx"]["negatives"][0]["ok"])
        self.assertFalse(r["gates"]["3"]["pass"])
        evs2, txs2, sched2, tel2 = self.base()
        txs2["H2"]["meta"]["TransactionResult"] = "tecUNFUNDED"
        r = analyze_fixture(evs2, txs2, sched2, tel2)
        self.assertTrue(r["kills"]["K-F3"]["fired"])

    def test_caps_and_off_list(self):
        evs, txs, sched, tel = self.base()
        txs["H1"]["tx_json"]["Amount"] = "2000001"
        txs["Z"] = tx("Z", "OfferCreate", ORCH_ADDR, [])
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertTrue(r["kills"]["K-F4"]["fired"])
        self.assertTrue(r["kills"]["K-F6"]["fired"])
        self.assertFalse(r["gates"]["6"]["pass"])

    def test_restart_from_probes(self):
        evs, txs, _s, tel = self.base()
        sched = [{"fault_id": "F1-xrpld_restart", "kind": "xrpld_restart", "target": "mtx-s1-xrpld",
                  "start_s": 420.0, "end_s": 420.0}]
        probes = [{"ts": ts(s), "ok": True, "uptime": 500 + s} for s in range(400, 420)]
        probes += [{"ts": ts(s), "ok": False, "uptime": None} for s in range(420, 430)]
        probes += [{"ts": ts(s), "ok": True, "uptime": s - 430} for s in range(430, 470)]
        evs.append(event(440, AGENTS[0], "claim_accepted", {"channel_id": CID, "from": ORCH, "amount": 9_000}))
        r = X.analyze(evs, txs, probes, sched, ts(0), counters={"telemetry": tel}, now_utc=ts(1200), final=True,
                      ledger_end={"open_channels": [], "tx_count": 3})
        f = r["faults"][0]
        self.assertEqual(f["status"], "pass", f)
        self.assertEqual(f["measures"]["probe_outage_s"], 10.0)
        self.assertEqual(f["measures"]["reconnect_s"], 20.0)
        none = X.analyze(evs, txs, probes[:20], sched, ts(0), counters={"telemetry": tel}, now_utc=ts(1200),
                         final=True, ledger_end={"open_channels": [], "tx_count": 3})
        self.assertEqual(none["faults"][0]["status"], "miss")

    def test_gate5_task_ids(self):
        evs, txs, sched, tel = self.base()
        for i in (1, 2, 4):
            evs.append(event(100 + i, ROBOTS[0], "task_completed", {"task_id": f"{ROBOTS[0]}-tick-{i}"}, "task"))
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertFalse(r["gate5_robots"][ROBOTS[0]]["ok"])
        self.assertFalse(r["gates"]["5"]["pass"])
        evs.append(event(103, ROBOTS[0], "task_aborted", {"task_id": f"{ROBOTS[0]}-tick-3"}, "task"))
        r = analyze_fixture(evs, txs, sched, tel)
        self.assertTrue(r["gate5_robots"][ROBOTS[0]]["ok"])
        r = X.analyze(evs, txs, [], sched, ts(0), counters={"telemetry": tel}, now_utc=ts(1200), final=True,
                      ledger_end={"open_channels": [], "tx_count": 4})
        self.assertFalse(r["gates"]["5"]["pass"])


def analyze_fixture(evs, txs, sched, tel):
    return X.analyze(evs, txs, [], sched, ts(0), counters={"telemetry": tel}, now_utc=ts(1200), final=True,
                     ledger_end={"open_channels": [], "tx_count": len(txs)})


class Outputs(unittest.TestCase):
    def test_files_and_hashes(self):
        a = Analysis()
        evs, txs, sched, tel = a.base()
        r = analyze_fixture(evs, txs, sched, tel)
        raw = b"".join((json.dumps(e) + "\n").encode() for e in evs)
        with tempfile.TemporaryDirectory() as td:
            meta = {"seed": X.SEED, "t0_utc": ts(0), "end_utc": ts(1000), "elapsed_s": 1000.0, "sim_hrs": 15.0,
                    "chaos_enabled": True}
            out = X.write_outputs(td, r, meta, raw, "AB" * 32)
            for n in X.OUTPUT_NAMES:
                self.assertTrue((Path(td) / n).is_file(), n)
            rep = (Path(td) / X.REPORT_NAME).read_text(encoding="utf-8")
            self.assertIn(f"events.jsonl SHA-256: {X._sha(raw)}", rep)
            rj = (Path(td) / "reconcile.json").read_bytes()
            self.assertIn(f"reconcile.json SHA-256: {X._sha(rj)}", rep)
            self.assertIn("known-accounts.txt SHA-256: " + "AB" * 32, rep)
            self.assertNotIn("run log SHA-256: ", rep.replace("`RUNLOG", ""))
            for g in ("| 1 |", "| 2 |", "| 3 |", "| 4 |", "| 5 |", "| 6 |", "| K-F1 |", "| K-F7 |"):
                self.assertIn(g, rep)
            self.assertEqual(out["output_secret_hits"], 0)
            import sqlite3
            con = sqlite3.connect(str(Path(td) / "metrics.db"))
            self.assertEqual(con.execute("select count(*) from events").fetchone()[0], len(evs))
            self.assertEqual(con.execute("select count(*) from gates").fetchone()[0], 6)
            con.close()

    def test_secret_shaped_output_refused(self):
        a = Analysis()
        evs, txs, sched, tel = a.base()
        r = analyze_fixture(evs, txs, sched, tel)
        r["channels"][0]["source"] = "sEd" + "FAKE" * 7
        with tempfile.TemporaryDirectory() as td:
            meta = {"seed": X.SEED, "t0_utc": ts(0), "end_utc": ts(1000), "elapsed_s": 1.0, "sim_hrs": 0.0,
                    "chaos_enabled": True}
            out = X.write_outputs(td, r, meta, b"", None)
            self.assertGreaterEqual(out["output_secret_hits"], 1)
            self.assertTrue((Path(td) / "channels.csv").read_text().startswith("REFUSED"))


class Attach(unittest.TestCase):
    def test_ingest_wrapper_t0_and_freeze(self):
        with tempfile.TemporaryDirectory() as td:
            emitted = []

            class Server:
                pass
            s = Server()
            s.chaos = fr.ChaosDrops()
            s.relay = fr.RelayStore(1, drop_fn=s.chaos)
            s.telemetry_store = TelemetryStore(td, 1)
            s.store = None
            clk = FakeClock()
            mon = X.attach_stage1(s, lambda t, p: emitted.append(t), rpc=None, clock=clk)
            ctrl = s.stage_controller

            def body(container, et, payload):
                return json.dumps({"ts_real_utc": X.utc_now(), "ts_sim_hr": 0.0, "stage": 1, "operator": "A",
                                   "container": container, "machine_class": "orch", "account": None,
                                   "category": "ledger", "event_type": et, "payload": payload}).encode()
            s.telemetry_store.ingest(body("mtx-s1-a-orch", "s1_plan_status", {"role": "orch", "status": "s1.3:ready"}))
            self.assertIsNone(ctrl.t0)
            s.telemetry_store.ingest(body("mtx-s1-a-orch", "s1_plan_status",
                                          {"role": "orch", "status": "s1.3:running"}))
            self.assertIsNotNone(ctrl.t0)
            self.assertEqual(emitted, ["stage_clock_t0"])
            self.assertIs(s.relay.drop_fn.__func__, X.StageController.drop)
            self.assertIs(s.relay.accept_clock.__func__, X.StageController.elapsed)
            inbox = s.relay.inbox(ROBOTS[0])
            self.assertEqual(inbox["stage_clock"]["phase"], "running")
            mon.freeze()
            with self.assertRaises(Refusal):
                s.telemetry_store.ingest(body("mtx-s1-a-orch", "x", {}))
            self.assertEqual(s.telemetry_store.accepted_count, 2)


class F1AcceptStamp(unittest.TestCase):
    """Link-loss detection on the run-09 shape: the agent works ~23 proofs behind its robot
    (as in run 09) when F1 drops robot->agent. Detection must come within 5 s of the drop."""
    PROC_S = 1.7      # agent work per proof
    TICK_S = 1.9      # robot task period

    def setUp(self):
        self.w = ClockedWorld()

    def tearDown(self):
        self.w.close()

    def run_drop(self, backlog=23, drop_at=6.0, drop_len=15.0, until=40.0):
        w, a, robot = self.w, AGENTS[0], ROBOTS[0]
        agent = w.roles[a]
        drop_end = drop_at + drop_len
        w.store.drop_fn = lambda m: ("link_loss" if drop_at <= w.t[0] < drop_end and m.get("from") == robot
                                     and m.get("to") == a else None)
        n = [0]

        def robot_send():
            n[0] += 1
            w.proof(robot, task=f"bk-{n[0]}")
        for _ in range(backlog):
            robot_send()
        nxt = [self.TICK_S]
        inner = agent._handle_agent_proof

        def advance(dt):
            w.t[0] += dt
            while nxt[0] <= w.t[0]:
                now, w.t[0] = w.t[0], nxt[0]
                robot_send()            # the robot keeps its own period, stamped at its own send time
                w.t[0] = now
                nxt[0] += self.TICK_S

        def slow(frm, body):
            inner(frm, body)
            advance(self.PROC_S)
        agent._handle_agent_proof = slow
        seen = []
        agent.on_event = lambda et, p: seen.append((w.t[0], et, p))
        for _ in range(400):
            if w.t[0] >= until:
                break
            before = w.t[0]
            agent.step(0.1)
            if w.t[0] == before:
                advance(0.5)
        return seen, drop_end

    def test_backlog_replayed_during_drop_detected_within_5s(self):
        seen, _end = self.run_drop()
        det = [t for t, et, p in seen if et == "link_loss_detected"]
        self.assertTrue(det, "no link_loss_detected")
        self.assertGreaterEqual(det[0], 6.0, "detected before the drop")
        self.assertLessEqual(det[0] - 6.0, 5.0, det[0])

    def test_restored_after_drop_ends(self):
        seen, end = self.run_drop()
        res = [t for t, et, p in seen if et == "link_restored"]
        self.assertTrue(res and res[0] >= end, res)

    def test_no_false_loss_without_drop(self):
        seen, _end = self.run_drop(drop_at=1e9)
        self.assertEqual([t for t, et, p in seen if et == "link_loss_detected"], [])

    def test_carried_item_keeps_accept_stamp(self):
        w, a = self.w, AGENTS[0]
        agent = w.roles[a]
        w.t[0] = 2.0
        w.proof(ROBOTS[0], task="c2-1")
        agent._anchor = (10.0, 0.0)          # clock reading 2 s old: the next message triggers a re-read
        agent._carry = []
        agent._refresh_link()
        self.assertEqual([m.get("accept_t_s") for m in agent._carry], [12.0])
        w.t[0] = 9.0
        msgs = fr.inbox_messages({"messages": [{"seq": 1, "msg": agent._carry[0], "t_s": 99.0}]}, a)
        self.assertEqual(agent._carry[0]["accept_t_s"], 12.0)
        self.assertEqual(agent._robot_accept_t, 12.0)
        self.assertEqual(msgs[0]["accept_t_s"], 99.0)   # a new accept is a new stamp


# Run 09 ledger (RUN-fleet-s1-09 35F534AE; events.jsonl 02044A88 tx_result lines): per account the first and
# last Sequence used, and the genesis Payment ledger that created it. 112 validated tx in total.
RUN09_ACCOUNTS = {          # name: (start Sequence = creating ledger index, end Sequence)
    "acct-l29": (29, 37), "acct-l30": (30, 37), "acct-l31": (31, 38), "acct-l32": (32, 45), "acct-l33": (33, 43),
    "acct-l34": (34, 49), "acct-l35": (35, 48), "acct-l36": (36, 49), "acct-l38": (38, 55),
}
RUN09_GENESIS_LEDGERS = [29, 30, 31, 32, 33, 34, 35, 36, 38]   # genesis Sequence 1..9 -> 10 at end


def run09_ledger():
    g = X._cfg.GENESIS_ADDRESS
    by_ledger = {s: a for a, (s, _e) in RUN09_ACCOUNTS.items()}
    txs = {}
    for i, li in enumerate(RUN09_GENESIS_LEDGERS, start=1):
        created = {"CreatedNode": {"LedgerEntryType": "AccountRoot",
                                   "NewFields": {"Account": by_ledger[li], "Sequence": li, "Balance": "100000000"}}}
        txs[f"g-{i}"] = tx(f"g-{i}", "Payment", g, [created], li=li, Sequence=i, Destination=by_ledger[li])
    for a, (s, e) in RUN09_ACCOUNTS.items():
        for q in range(s, e):
            txs[f"{a}-{q}"] = tx(f"{a}-{q}", "DIDSet", a, [], li=q + 1, Sequence=q)
    ends = {a: e for a, (_s, e) in RUN09_ACCOUNTS.items()}
    ends[g] = len(RUN09_GENESIS_LEDGERS) + 1
    return txs, ends


def monitor_stub(txs, ends):
    class Rpc:
        def account_root(self, a):
            return None if a not in ends else {"Balance": "1000", "Sequence": ends[a]}

        def channels(self, a):
            return []
    return types.SimpleNamespace(read_new_events=lambda: None, fetch_txs=lambda: None, txs=txs, rpc=Rpc(),
                                 known_accounts=lambda: (sorted(ends), "sha"))


class Gate5StartSequence(unittest.TestCase):
    """Gate 5 denominator from start and end Sequence."""

    def test_run09_counts_112_of_112(self):
        txs, ends = run09_ledger()
        self.assertEqual(len(txs), 112)
        le = X.StageMonitor.ledger_end(monitor_stub(txs, ends))
        self.assertEqual(le["tx_count"], 112)
        self.assertEqual(le["start_sequences"][X._cfg.GENESIS_ADDRESS], 1)
        self.assertEqual(le["start_sequences"]["acct-l38"], 38)

    def test_missing_start_fails_closed(self):
        txs, ends = run09_ledger()
        del txs["g-9"]
        self.assertIsNone(X.StageMonitor.ledger_end(monitor_stub(txs, ends))["tx_count"])

    def test_missing_account_root_fails_closed(self):
        txs, ends = run09_ledger()
        stub = monitor_stub(txs, dict(ends))
        stub.known_accounts = lambda: (sorted(ends) + ["acct-gone"], "sha")
        self.assertIsNone(X.StageMonitor.ledger_end(stub)["tx_count"])

    def test_negative_count_fails_closed(self):
        self.assertIsNone(X.ledger_tx_count({"a": 5}, {"a": 6}, genesis="g"))
        self.assertIsNone(X.ledger_tx_count({}, {}, genesis="g"))
        self.assertEqual(X.ledger_tx_count({"g": 10, "a": 37}, {"a": 29}, genesis="g"), 17)

    def test_failed_or_unvalidated_create_not_a_start(self):
        txs, _ends = run09_ledger()
        txs["g-1"]["meta"]["TransactionResult"] = "tecUNFUNDED_PAYMENT"
        txs["g-2"]["validated"] = False
        starts = X.account_start_sequences(txs)
        self.assertNotIn("acct-l29", starts)
        self.assertNotIn("acct-l30", starts)
        self.assertEqual(starts["acct-l31"], 31)

    def test_gate5_passes_on_run09_and_fails_when_count_none(self):
        txs, ends = run09_ledger()
        le = X.StageMonitor.ledger_end(monitor_stub(txs, ends))
        self.assertEqual(le["tx_count"], len(txs))
        self.assertIsNone(X.ledger_tx_count(dict(ends, extra=None), {}, genesis=X._cfg.GENESIS_ADDRESS))


ARM_AGENT = "mtx-s1-a-arm-01-agent"
ARM_ROBOT = "mtx-s1-a-arm-01-robot"


class TwoStepClose(unittest.TestCase):
    """Seen in run 10 (K-F2): dock and edge closed arm-01-agent's outgoing channels while the
    agent still issued claims; the channel-gone Refusal ended the agent loop before its own close."""

    def setUp(self):
        self.w = ClockedWorld()

    def tearDown(self):
        self.w.close()

    def _paid_and_unsettled(self):
        w = self.w
        for r in ROBOTS:
            w.proof(r, task="c1")
        w.cycle(0.1)
        w.cycle(5.2)                      # settle everything
        w.proof(ARM_ROBOT, task="c2")
        w.cycle(5.3)                      # unsettled value on orch -> arm agent, arm -> dock, arm -> edge

    def _orch_to_arm(self):
        arm = self.w.roles[ARM_AGENT].plan.own.classic_address
        return [c for c in self.w.f.fake.chans.get(self.w.roles[ORCH].plan.own.classic_address, [])
                if c["destination_account"] == arm]

    def test_run10_order_dest_closes_first_agent_still_closes_own_channel(self):
        """Dest close before source close (run 10 ledger 288), with the agent's clock reading still "running":
        the agent's next claims hit gone channels. Live code raises Refusal out of step(); new code counts
        claim_channel_gone and the agent still closes orch -> agent with its best claim."""
        w = self._paid_and_unsettled()
        w = self.w
        self.assertEqual(len(self._orch_to_arm()), 1)
        w.st["phase"] = "close"
        w.st["agents_closed"] = True      # the fallback path: dock and edge do not wait
        self.assertEqual(w.roles[DOCK].step(5.4), "s1.4:closed")
        self.assertEqual(w.roles[EDGE].step(5.4), "s1.4:closed")
        stale = lambda: dict(w.st, phase="running", t_s=w.st["t_s"] + w.t[0])   # noqa: E731
        w.roles[ARM_AGENT].clock = stale
        w.proof(ARM_ROBOT, task="c3")
        st = w.roles[ARM_AGENT].step(5.45)           # live code: Refusal "... found 0"
        self.assertEqual(st, "s1.3:running")
        self.assertEqual(w.roles[ARM_AGENT].counts.get("claim_channel_gone"), 2)
        gone = [p for p in w.ev("s13_refused", ARM_AGENT) if str(p.get("reason")).startswith("channel_gone:")]
        self.assertEqual(len(gone), 2)
        w.roles[ARM_AGENT].clock = lambda: dict(w.st, t_s=w.st["t_s"] + w.t[0])
        self.assertEqual(w.roles[ARM_AGENT].step(5.5), "s1.4:closed")
        self.assertEqual(self._orch_to_arm(), [])
        self.assertEqual([p["role"] for p in w.ev("s14_close_done", ARM_AGENT)], ["agent"])
        mine = [c for c in w.ev("channel_closed", ARM_AGENT) if c["source"] == ORCH]
        self.assertEqual(len(mine), 1)
        self.assertTrue(mine[0]["with_claim"])

    def test_dock_and_edge_wait_for_agents_then_claim_in_flight_is_settled_by_close(self):
        """Close without agents_closed: dock and edge stay open, still accept a claim already in flight, and
        close it with tfClose once agents_closed is set. Live code closes them at once and the claim is lost."""
        self._paid_and_unsettled()
        w = self.w
        dock_addr = w.roles[DOCK].plan.own.classic_address
        arm_addr = w.roles[ARM_AGENT].plan.own.classic_address
        w.proof(ARM_ROBOT, task="c3")
        w.roles[ARM_AGENT].step(5.35)                # claim to dock in flight, phase running
        w.st["phase"] = "close"
        self.assertEqual(w.roles[DOCK].step(5.4), "s1.4:wait_agents")
        self.assertEqual(w.roles[EDGE].step(5.4), "s1.4:wait_agents")
        to_dock = [c for c in w.f.fake.chans.get(arm_addr, []) if c["destination_account"] == dock_addr]
        self.assertEqual(len(to_dock), 1)
        best = w.roles[DOCK].receiver.best[to_dock[0]["channel_id"]]["amount"]
        for n in AGENTS:
            self.assertEqual(w.roles[n].step(5.45), "s1.4:closed")
        w.st["agents_closed"] = True
        self.assertEqual(w.roles[DOCK].step(5.5), "s1.4:closed")
        closed = [c for c in w.ev("channel_closed", DOCK) if c["channel_id"] == to_dock[0]["channel_id"]]
        self.assertEqual(len(closed), 1)
        self.assertEqual(closed[0]["balance"], best)
        self.assertEqual(sum(len(v) for v in w.f.fake.chans.values()), len(AGENTS))   # agent -> edge, edge waits
        self.assertEqual(w.roles[EDGE].step(5.5), "s1.4:closed")
        self.assertEqual(sum(len(v) for v in w.f.fake.chans.values()), 0)

    def test_without_clock_channel_gone_still_raises(self):
        """S1.3 without a stage clock is unchanged: a missing destination channel is a refusal (control)."""
        w = World()
        try:
            w.cycle(0.1)
            arm = w.roles[ARM_AGENT]
            dock_addr = w.roles[DOCK].plan.own.classic_address
            src = arm.plan.own.classic_address
            w.f.fake.chans[src] = [c for c in w.f.fake.chans.get(src, []) if c["destination_account"] != dock_addr]
            w.proof(ARM_ROBOT, task="n1")
            with self.assertRaises(Refusal) as cm:
                arm.step(0.2)
            self.assertTrue(str(cm.exception).startswith("S1.3 refused: expected 1 channel"))
        finally:
            w.close()


class AgentsClosedClock(unittest.TestCase):
    def setUp(self):
        self.clk = FakeClock()
        self.ev = []
        self.c = X.StageController(1, fr.ChaosDrops(), lambda t, p: self.ev.append((t, p)), clock=self.clk)
        self.c.observe(orch_running())

    def at(self, s):
        self.clk.t = self.c.t0 + s

    def test_set_only_after_every_agent_closed(self):
        self.at(905)
        self.c.observe({"container": AGENTS[0], "event_type": "s14_close_done", "payload": {"role": "agent"}})
        self.assertNotIn("agents_closed", self.c.state_for(DOCK))      # closing, not close
        self.at(931)
        self.assertNotIn("agents_closed", self.c.state_for(DOCK))
        self.c.observe({"container": DOCK, "event_type": "s14_close_done", "payload": {"role": "dock"}})
        self.c.observe({"container": AGENTS[1], "event_type": "s14_close_done", "payload": {"role": "agent"}})
        self.assertNotIn("agents_closed", self.c.state_for(EDGE))
        self.c.observe({"container": AGENTS[2], "event_type": "s14_close_done", "payload": {"role": "agent"}})
        self.assertIs(self.c.state_for(DOCK)["agents_closed"], True)
        self.assertIs(self.c.state_for(EDGE)["agents_closed"], True)
        self.assertEqual([t for t, _p in self.ev if t == "s14_agent_close_timeout"], [])

    def test_timeout_sets_it_and_reports_missing_agents_once(self):
        self.c.observe({"container": AGENTS[0], "event_type": "s14_close_done", "payload": {"role": "agent"}})
        self.at(X.LOOP_S + X.CLOSE_GRACE_S + X.AGENT_CLOSE_WAIT_S - 0.5)
        self.assertNotIn("agents_closed", self.c.state_for(DOCK))
        self.at(X.LOOP_S + X.CLOSE_GRACE_S + X.AGENT_CLOSE_WAIT_S)
        self.assertIs(self.c.state_for(DOCK)["agents_closed"], True)
        self.c.state_for(EDGE)
        tos = [p for t, p in self.ev if t == "s14_agent_close_timeout"]
        self.assertEqual(len(tos), 1)
        self.assertEqual(tos[0]["missing"], sorted(AGENTS[1:]))


LOST_TX_HASH = "AB" * 32


def run10_tx_world(restart=True):
    """112 validated tx_result events; the aggregator read 111; the 112th (run 10's orch PaymentChannelFund,
    ledger 167) is txnNotFound after S1.3-R reloaded from ledger 168."""
    hashes = [f"{i:064X}" for i in range(1, 112)] + [LOST_TX_HASH]
    events = [{"event_type": "tx_result", "container": ORCH,
               "payload": {"tx_hash": h, "validated": True, "ledger_index": 10 + i}}
              for i, h in enumerate(hashes[:-1])]
    events.append({"event_type": "tx_result", "container": ORCH,
                   "payload": {"tx_hash": LOST_TX_HASH, "validated": True, "ledger_index": 167}})
    read = set(hashes[:-1])

    class Rpc:
        def call(self, method, params):
            h = params["transaction"]
            if h in read:
                return {"validated": True, "hash": h, "ledger_index": 20, "meta": {"TransactionResult": "tesSUCCESS"}}
            return {"error": "txnNotFound"}

    probes = [{"ok": True, "ledger_low": 1}, {"ok": False, "ledger_low": None}]
    probes.append({"ok": True, "ledger_low": 168 if restart else 1})
    return types.SimpleNamespace(events=events, _tx_scan=0, _tx_retry=[], _tx_ledger={}, txs={}, rpc=Rpc(),
                                 probes=probes)


class Gate5LostByRestart(unittest.TestCase):
    """Seen in run 10 (Gate 5): tx.count 111 vs ledger_count 112, the missing hash validated 7 s
    before S1.3-R."""

    def test_run10_hash_lost_to_restart_is_listed(self):
        m = run10_tx_world()
        X.StageMonitor.fetch_txs(m)
        self.assertEqual(len(m.txs), 111)
        self.assertEqual(X.StageMonitor.lost_by_restart(m), [LOST_TX_HASH])

    def test_no_restart_seen_lists_nothing(self):
        m = run10_tx_world(restart=False)
        X.StageMonitor.fetch_txs(m)
        self.assertEqual(X.StageMonitor.lost_by_restart(m), [])

    def test_hash_at_or_above_new_low_is_not_lost(self):
        m = run10_tx_world()
        m.events[-1]["payload"]["ledger_index"] = 168
        X.StageMonitor.fetch_txs(m)
        self.assertEqual(X.StageMonitor.lost_by_restart(m), [])

    def test_event_without_ledger_index_is_not_lost(self):
        m = run10_tx_world()
        del m.events[-1]["payload"]["ledger_index"]
        X.StageMonitor.fetch_txs(m)
        self.assertEqual(X.StageMonitor.lost_by_restart(m), [])

    def test_gate5_lost_still_fails_and_gate6_charges_fee_bound(self):
        m = run10_tx_world()
        X.StageMonitor.fetch_txs(m)
        lost = X.StageMonitor.lost_by_restart(m)
        base = X.analyze([], m.txs, [], [], None, ledger_end={"tx_count": 112}, final=True)
        self.assertIn("tx 111/112; lost_by_restart 0", base["gates"]["5"]["value"])
        self.assertIs(base["tx"]["ledger_match"], False)
        res = X.analyze([], m.txs, [], [], None, ledger_end={"tx_count": 112}, final=True, lost_txs=lost)
        self.assertEqual(res["tx"]["lost_by_restart"], [LOST_TX_HASH])
        self.assertEqual(res["tx"]["count"], 111)
        self.assertIn("tx 111/112; lost_by_restart 1", res["gates"]["5"]["value"])
        # a lost hash is listed but never counted as read: Gate 5 still fails
        self.assertIs(res["tx"]["ledger_match"], False)
        self.assertFalse(res["gates"]["5"]["pass"])
        self.assertIn("tx 112/", res["gates"]["6"]["value"])
        self.assertIn(f"fees {res['tx']['fees'] + X.LOST_TX_FEE_BOUND}/", res["gates"]["6"]["value"])
        # a hash the monitor did read is never also counted lost
        again = X.analyze([], m.txs, [], [], None, ledger_end={"tx_count": 112}, final=True,
                          lost_txs=lost + [sorted(m.txs)[0]])
        self.assertEqual(again["tx"]["lost_by_restart"], [LOST_TX_HASH])
        matched = X.analyze([], m.txs, [], [], None, ledger_end={"tx_count": 111}, final=True, lost_txs=lost)
        self.assertIs(matched["tx"]["ledger_match"], True)

    def test_ledger_low(self):
        self.assertEqual(X.ledger_low("168-354"), 168)
        self.assertEqual(X.ledger_low("7-9,1-5"), 1)
        self.assertEqual(X.ledger_low("354"), 354)
        self.assertIsNone(X.ledger_low("empty"))
        self.assertIsNone(X.ledger_low(None))

    def test_probe_records_ledger_low(self):
        class Rpc:
            def call(self, method, params=None):
                return {"info": {"uptime": 9, "complete_ledgers": "168-354"}}
        m = types.SimpleNamespace(rpc=Rpc(), probes=[])
        X.StageMonitor.probe(m)
        self.assertEqual(m.probes[-1]["ledger_low"], 168)

    def test_monitor_fetches_tx_meta_every_probe(self):
        """Live code fetches only inside the 10 s evaluate; a tx validated 7 s before S1.3-R was never read."""
        calls = {"fetch": 0, "eval": 0}
        state = {"n": 0}

        class Stop:
            def is_set(self):
                state["n"] += 1
                return state["n"] > 3

            def wait(self, _s):
                return None

        ctrl = types.SimpleNamespace(t0=1.0, tick=lambda: None)
        t = [0.0]

        def clock():
            t[0] += 1.0
            return t[0]
        m = types.SimpleNamespace(final=None, ctrl=ctrl, clock=clock, probe=lambda: None,
                                  read_new_events=lambda: None,
                                  fetch_txs=lambda: calls.__setitem__("fetch", calls["fetch"] + 1),
                                  evaluate=lambda final=False: calls.__setitem__("eval", calls["eval"] + 1),
                                  ready_to_finalize=lambda: False)
        X.StageMonitor.run(m, Stop())
        self.assertEqual(calls["eval"], 1)
        self.assertEqual(calls["fetch"], 3)


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------- run 12: F-A close drain, F-B last-claim re-send
# Close drain and claim re-send, added after run 11 (Gate 2 was 6 of 9 there).

DRONE_AGENT = next(a for a in AGENTS if "-drone-" in a)
DRONE_ROBOT = DRONE_AGENT[: -len("agent")] + "robot"
R12_T_DEL = datetime.datetime(2026, 12, 27, 11, 16, 51, 117000, tzinfo=datetime.timezone.utc)   # BB4565D1 delete


def r12_iso(d):
    return d.isoformat().replace("+00:00", "Z")


class Run12CloseDrainResend(unittest.TestCase):
    def setUp(self):
        self.w = ClockedWorld()
        self.sent = []          # every message the relay saw, dropped or not: (msg, drop reason)
        self.drop = lambda m: None

        def drop_fn(m):
            reason = self.drop(m)
            self.sent.append((json.loads(json.dumps(m)), reason))
            return reason
        self.w.store.drop_fn = drop_fn

    def tearDown(self):
        self.w.close()

    def settle(self):
        w = self.w
        for r in ROBOTS:
            w.proof(r, task="c1")
        w.cycle(0.1)
        w.cycle(5.2)

    def chan(self, src, dst):
        s, d = self.w.roles[src].plan.own.classic_address, self.w.roles[dst].plan.own.classic_address
        return next(c["channel_id"] for c in self.w.f.fake.chans.get(s, []) if c["destination_account"] == d)

    def last_issued(self, src, cid):
        return [p for p in self.w.ev("claim_issued", src) if p["channel_id"] == cid][-1]

    def close_all(self, t=5.5):
        w = self.w
        w.st["phase"] = "close"
        for n in list(AGENTS) + [ORCH]:
            w.roles[n].step(t)
        w.st["agents_closed"] = True
        for n in (DOCK, EDGE):
            self.assertEqual(w.roles[n].step(t + 0.01), "s1.4:closed")

    def closed_balance(self, dest, cid):
        rows = [c for c in self.w.ev("channel_closed", dest) if c["channel_id"] == cid]
        self.assertEqual(len(rows), 1, rows)
        return rows[0]["balance"]

    # F-A ------------------------------------------------------------------------------------------------------
    def test_fa_claim_carried_mid_step_is_handled_before_close(self):
        """Cause 1 (BB4565D1 / C84D6CBB shape): a claim read into _carry in the step that flips to close. Live code
        closes and the next step returns "closed" without handling it, so the channel closes short."""
        self.settle()
        w = self.w
        arm, orch = w.roles[ARM_AGENT], w.roles[ORCH]
        w.proof(ARM_ROBOT, task="c2")
        arm.step(5.3)                                     # proof forwarded
        orch.step(5.3)                                    # orch pays: the claim is in the arm agent's inbox
        cid = self.chan(ORCH, ARM_AGENT)
        want = self.last_issued(ORCH, cid)["amount"]
        held = arm.relay.poll()                           # read by _refresh_link mid-step, not by the step's poll
        self.assertEqual([m["type"] for m in held], ["claim"])
        inner = arm._refresh_link

        def refresh():
            inner()
            if held:
                arm._carry.extend(held)
                held.clear()
        arm._refresh_link = refresh
        w.st["phase"] = "close"
        self.assertEqual(arm.step(5.4), "s1.4:closed")
        self.assertEqual(self.closed_balance(ARM_AGENT, cid), want)
        drain = w.ev("s14_close_drain", ARM_AGENT)
        self.assertEqual(len(drain), 1)
        self.assertEqual((drain[0]["carried"], drain[0]["stop"]), (1, "empty"))

    def test_fa_destination_drains_inbox_before_close(self):
        """A claim that reaches the dock after its step's poll but before its tfClose is read by the drain."""
        self.settle()
        w = self.w
        dock = w.roles[DOCK]
        cid = self.chan(ARM_AGENT, DOCK)
        w.proof(ARM_ROBOT, task="c2")
        w.roles[ARM_AGENT].step(5.3)
        w.roles[ORCH].step(5.3)
        w.roles[ARM_AGENT].step(5.31)                     # arm -> dock claim posted
        want = self.last_issued(ARM_AGENT, cid)["amount"]
        late = dock.relay.poll()
        real_poll, calls = dock.relay.poll, [0]

        def poll():
            calls[0] += 1
            if calls[0] == 1:
                return []                                 # the step's own poll: not there yet
            if late:
                out = list(late)
                late.clear()
                return out
            return real_poll()
        dock.relay.poll = poll
        w.st["phase"] = "close"
        w.st["agents_closed"] = True
        self.assertEqual(dock.step(5.5), "s1.4:closed")
        self.assertEqual(self.closed_balance(DOCK, cid), want)
        d = w.ev("s14_close_drain", DOCK)[0]
        self.assertEqual((d["drained"], d["stop"]), (1, "empty"))
        self.assertGreaterEqual(d["polls"], 2)

    def test_fa_drain_is_bounded(self):
        self.settle()
        w = self.w
        dock = w.roles[DOCK]
        dock.relay.poll = lambda: [{"type": "topup", "from": "nobody", "body": {}}]
        w.st["phase"] = "close"
        w.st["agents_closed"] = True
        self.assertEqual(dock.step(5.5), "s1.4:closed")
        d = w.ev("s14_close_drain", DOCK)[0]
        self.assertEqual((d["polls"], d["stop"]), (S.CLOSE_DRAIN_POLLS, "bound"))

    def test_fa_claim_after_close_is_counted_not_silent(self):
        """Cause 2 / condition 4: a claim reaching a closed destination is emitted as s14_claim_after_close."""
        self.settle()
        w = self.w
        cid = self.chan(ARM_AGENT, DOCK)
        body = [m for m, _r in self.sent if m["type"] == "claim" and m["to"] == DOCK
                and m["body"]["channel_id"] == cid][-1]["body"]
        self.close_all()
        LocalRelay(w.store, ARM_AGENT).send(DOCK, "claim", body)
        self.assertEqual(w.roles[DOCK].step(5.6), "s1.4:closed")
        late = w.ev("s14_claim_after_close", DOCK)
        self.assertEqual(late, [{"channel_id": cid, "from": ARM_AGENT, "amount": int(body["amount"])}])
        self.assertEqual(w.roles[DOCK].counts.get("claim_after_close"), 1)

    # F-B ------------------------------------------------------------------------------------------------------
    def test_fb_case1_dropped_last_claim_is_resent_and_reconciles(self):
        """Ruling condition 5 case 1: the last arm -> dock claim is dropped and no later claim follows. Live code
        closes the channel at the earlier balance; the re-send at closing entry carries it."""
        self.settle()
        w = self.w
        cid = self.chan(ARM_AGENT, DOCK)
        self.drop = lambda m: "dock_outage" if m["type"] == "claim" and m["to"] == DOCK else None
        w.proof(ARM_ROBOT, task="c2")
        w.cycle(5.3)
        last = self.last_issued(ARM_AGENT, cid)
        orig = [m for m, r in self.sent if r and m["to"] == DOCK and m["body"]["channel_id"] == cid]
        self.assertEqual(len(orig), 1)
        self.assertLess(w.roles[DOCK].receiver.best[cid]["amount"], last["amount"])
        self.drop = lambda m: None
        arm = w.roles[ARM_AGENT]

        def no_sign(*a, **k):
            raise AssertionError("signing call during re-send")
        n_issued = len(w.ev("claim_issued"))
        for n in w.roles.values():
            if n.issuer is not None:
                n.issuer.issue = no_sign
        w.st["phase"] = "closing"
        w.cycle(5.4)
        w.cycle(5.45)                                     # one re-send per source per channel, not one per step
        self.assertEqual(w.roles[DOCK].receiver.best[cid]["amount"], last["amount"])     # live code: earlier best
        self.assertEqual(len(w.ev("claim_issued")), n_issued)
        resent = [p for p in w.ev("claim_resent", ARM_AGENT) if p["channel_id"] == cid]
        self.assertEqual(resent, [{"channel_id": cid, "to": DOCK, "amount": last["amount"],
                                   "repeats_event_id": last.get("_event_id")}])
        again = [m for m, r in self.sent if not r and m["to"] == DOCK and m["from"] == ARM_AGENT
                 and m["body"]["channel_id"] == cid]
        self.assertEqual(again[-1]["body"], orig[0]["body"])
        self.assertEqual(arm.counts.get("claim_resent"), len(w.ev("claim_resent", ARM_AGENT)))
        # Condition 1: a channel with no claim is not re-sent on (drone -> edge carries no value).
        self.assertEqual([p for p in w.ev("claim_resent", DRONE_AGENT) if p["to"] == EDGE], [])
        self.close_all()
        self.assertEqual(self.closed_balance(DOCK, cid), last["amount"])

    def _stood_down_drop(self, issued_after_del_s):
        """BB4565D1 shape: the drone agent's last claim to the dock is dropped; the orch deleted its credential."""
        self.settle()
        w = self.w
        drone = w.roles[DRONE_AGENT]
        cid = self.chan(DRONE_AGENT, DOCK)
        drone.utc_now = lambda: R12_T_DEL + datetime.timedelta(seconds=issued_after_del_s)
        self.drop = lambda m: "dock_outage" if m["type"] == "claim" and m["to"] == DOCK and m["from"] == DRONE_AGENT \
            else None
        w.proof(DRONE_ROBOT, task="c2")
        w.cycle(5.3)
        last = self.last_issued(DRONE_AGENT, cid)
        orig = [m for m, r in self.sent if r and m["to"] == DOCK and m["body"]["channel_id"] == cid]
        self.assertEqual(len(orig), 1)
        before = w.roles[DOCK].receiver.best[cid]["amount"]
        self.assertLess(before, last["amount"])
        drone._stood_down = True
        drone.clock = lambda: dict(w.st, t_s=w.st["t_s"] + w.t[0], revoked_at_utc=r12_iso(R12_T_DEL))
        self.drop = lambda m: None
        n_issued = len(w.ev("claim_issued", DRONE_AGENT))
        w.st["phase"] = "closing"
        w.cycle(5.4)
        self.assertEqual(len(w.ev("claim_issued", DRONE_AGENT)), n_issued)
        return cid, last, orig[0], before

    def test_fb_case2_stood_down_in_window_resent_byte_identical(self):
        """Ruling condition 5 case 2: claim issued 12.2 s after the delete (inside 15 s) is re-sent as claim_resent,
        byte-identical, and the channel reconciles; no claim_issued, so agent_payouts_after_sla stays 0."""
        cid, last, orig, _before = self._stood_down_drop(12.2)
        w = self.w
        self.assertEqual(w.roles[DOCK].receiver.best[cid]["amount"], last["amount"])     # live code: earlier best
        resent = [p for p in w.ev("claim_resent", DRONE_AGENT) if p["channel_id"] == cid]
        self.assertEqual(resent, [{"channel_id": cid, "to": DOCK, "amount": last["amount"],
                                   "repeats_event_id": last.get("_event_id")}])
        again = [m for m, r in self.sent if not r and m["to"] == DOCK and m["from"] == DRONE_AGENT
                 and m["body"]["channel_id"] == cid]
        self.assertEqual(again[-1]["body"], orig["body"])              # a different payload fails here
        self.assertEqual(json.dumps(again[-1]["body"], sort_keys=True), json.dumps(orig["body"], sort_keys=True))
        self.close_all()
        self.assertEqual(self.closed_balance(DOCK, cid), last["amount"])

    def test_fb_stood_down_outside_window_not_resent(self):
        cid, last, _orig, before = self._stood_down_drop(15.2)
        w = self.w
        self.assertEqual([p for p in w.ev("claim_resent", DRONE_AGENT) if p["channel_id"] == cid], [])
        skip = [p for p in w.ev("claim_resend_skipped", DRONE_AGENT) if p["channel_id"] == cid]
        self.assertEqual([(p["reason"], p["repeats_event_id"]) for p in skip],
                         [("after_stand_down_sla", last.get("_event_id"))])
        self.assertEqual(w.roles[DOCK].receiver.best[cid]["amount"], before)

    def test_fb_stood_down_without_delete_time_resends_nothing(self):
        self.settle()
        w = self.w
        drone = w.roles[DRONE_AGENT]
        drone._stood_down = True
        w.st["phase"] = "closing"
        w.cycle(5.4)
        self.assertEqual(w.ev("claim_resent", DRONE_AGENT), [])
        self.assertTrue(w.ev("claim_resend_skipped", DRONE_AGENT))
        self.assertEqual({p["reason"] for p in w.ev("claim_resend_skipped", DRONE_AGENT)}, {"no_delete_time"})

    def test_stand_down_sla_matches_gate(self):
        self.assertEqual(S.STAND_DOWN_SLA_S, X.SLA_S["stand_down_s"])

    def test_controller_gives_revoked_at_to_subject_only(self):
        clk = FakeClock()
        c = X.StageController(1, fr.ChaosDrops(), lambda t, p: None, clock=clk)
        c.observe(orch_running())
        self.assertNotIn("revoked_at_utc", c.state_for(DRONE_AGENT))
        t1, t2 = r12_iso(R12_T_DEL), r12_iso(R12_T_DEL + datetime.timedelta(seconds=3))
        c.observe({"container": c.orch, "event_type": "revocation_submitted", "ts_real_utc": t1,
                   "payload": {"subject": DRONE_AGENT, "result": "tesSUCCESS"}})
        c.observe({"container": c.orch, "event_type": "revocation_submitted", "ts_real_utc": t2,
                   "payload": {"subject": DRONE_AGENT, "result": "tesSUCCESS"}})
        self.assertEqual(c.state_for(DRONE_AGENT)["revoked_at_utc"], t1)        # the first, as the gate reads it
        self.assertNotIn("revoked_at_utc", c.state_for(AGENTS[0] if AGENTS[0] != DRONE_AGENT else AGENTS[1]))
        self.assertNotIn("revoked_at_utc", c.state_for(DOCK))

    def test_analysis_claim_resent_is_not_a_payout_after_sla(self):
        """Condition 3: agent_payouts_after_sla counts claim_issued only (L683-L685, unchanged)."""
        sched = [{"fault_id": "F4-revocation", "kind": "revocation", "target": DRONE_AGENT, "start_s": 100.0,
                  "end_s": 100.0}]
        evs = [
            event(100, "aggregator", "chaos_fault_start", {"fault_id": "F4-revocation"}, "fault"),
            event(101, ORCH, "revocation_submitted", {"subject": DRONE_AGENT, "result": "tesSUCCESS"}, "identity"),
            event(113.2, DRONE_AGENT, "claim_issued", {"channel_id": CID, "to": DOCK, "amount": 56_850, "add": 150,
                                                       "kind": "energy", "robot": DRONE_ROBOT, "task_id": "t"}),
            event(114, DRONE_AGENT, "agent_stand_down", {"credential_id": "X"}, "identity"),
            event(115, DRONE_AGENT, "negative_payment", {"ok": True, "result": "tecBAD_CREDENTIALS"}, "identity"),
            event(905, DRONE_AGENT, "claim_resent", {"channel_id": CID, "to": DOCK, "amount": 56_850,
                                                     "repeats_event_id": "e"}),
        ]
        r = X.analyze(evs, {}, [], sched, ts(0), counters={"telemetry": {"secret_leak_count": 0, "complete": True,
                                                                          "events_lines": 6, "accepted": 6}},
                      now_utc=ts(1200), final=True, ledger_end={"open_channels": [], "tx_count": 0})
        m = r["faults"][0]["measures"]
        self.assertEqual(m["agent_payouts_after_sla"], 0)
        evs[-1]["event_type"] = "claim_issued"
        r = X.analyze(evs, {}, [], sched, ts(0), counters={"telemetry": {"secret_leak_count": 0, "complete": True,
                                                                          "events_lines": 6, "accepted": 6}},
                      now_utc=ts(1200), final=True, ledger_end={"open_channels": [], "tx_count": 0})
        self.assertEqual(r["faults"][0]["measures"]["agent_payouts_after_sla"], 1)   # control

    # event_id plumbing -----------------------------------------------------------------------------------------
    def test_claim_issued_event_id_reaches_telemetry(self):
        from mtxnet import fleet_ledger_entry as E
        from mtxnet.fleet_runtime_runner import TelemetryClient
        tel = TelemetryClient(1, "A", DRONE_AGENT, "drone")
        out = []
        rt = types.SimpleNamespace(telemetry=types.SimpleNamespace(
            emit=lambda **kw: out.append(tel.build_event(kw["category"], kw["event_type"], kw["payload"],
                                                         event_id=kw.get("event_id")))))
        sink = E._s13_event_sink(rt)
        eid = "3bfe5653-76ca-4722-b37f-750bb6d8b576"
        sink("claim_issued", {"channel_id": CID, "amount": 1, "_event_id": eid})
        sink("claim_resent", {"channel_id": CID, "amount": 1, "repeats_event_id": eid})
        self.assertEqual(out[0]["event_id"], eid)
        self.assertNotIn("_event_id", out[0]["payload"])
        self.assertEqual(out[1]["category"], "money")
        self.assertNotEqual(out[1]["event_id"], eid)
        for bad in ("", "x", eid.upper(), "3bfe5653-76ca-1722-b37f-750bb6d8b576"):
            with self.assertRaises(Refusal):
                tel.build_event("money", "claim_issued", {}, event_id=bad)


CRED_AGE = getattr(S, "CRED_MAX_AGE_S", 2.5)     # getattr: the behaviour tests fail on live code by assertion
CRED_RETRY = getattr(S, "CRED_RETRY_S", 0.5)


class Run13CertAge(unittest.TestCase):
    """CAUSE-run12 (run 12 F4 miss, K-F7: stand_down_s 19.865 > 15, agent_payouts_after_sla 2). Live code read
    CERT_V1 once every CRED_CHECK_EVERY = 3 steps, after the message batch, so a long step under load claimed and
    forwarded after the delete. Run 13: the read is time-based and every agent forward and claim is gated on it."""

    def setUp(self):
        self.w = ClockedWorld()
        self.agent_name = AGENTS[1]
        self.robot = ROBOTS[1]
        self.w.proof(self.robot, task="pre")
        self.w.cycle(0.1)                                  # t = 0: agents read CERT_V1
        self.agent = self.w.roles[self.agent_name]

    def tearDown(self):
        self.w.close()

    def revoke(self):
        w = self.w
        L.revoke_credential(w.f.plans[ORCH].signer, w.f.keys["ISS_CERT"], w.f.keys[self.agent_name].classic_address)

    def claimed_tasks(self):
        return [p["task_id"] for p in self.w.ev("claim_issued", self.agent_name)]

    def proofs_at_orch(self):
        return [m for m in self.w.roles[ORCH].relay.poll() if m["type"] == "proof" and m["from"] == self.agent_name]

    def test_constants_keep_stand_down_inside_sla(self):
        self.assertFalse(hasattr(S, "CRED_CHECK_EVERY"))
        self.assertTrue(2.0 <= CRED_AGE <= 3.0)
        self.assertLess(CRED_AGE + CRED_RETRY, S.STAND_DOWN_SLA_S)

    def test_batch_after_delete_no_claim_no_forward(self):
        """Five proofs queued after the delete, one step once the read is stale: stand down before the first."""
        w, a = self.w, self.agent
        before = self.claimed_tasks()
        self.proofs_at_orch()
        self.revoke()
        for i in range(5):
            w.proof(self.robot, task=f"b{i}")
        w.t[0] = CRED_AGE + 0.1
        a.step(0.2)
        self.assertEqual(len(w.ev("agent_stand_down", self.agent_name)), 1)
        self.assertEqual(self.claimed_tasks(), before)                       # live code: b0..b4 claimed
        self.assertEqual(self.proofs_at_orch(), [])                          # live code: five forwards
        self.assertEqual(a.counts.get("proof_stood_down"), 5)

    def test_long_step_stands_down_by_age_not_step(self):
        """One step, six proofs, 1 s per message; the delete lands while message 2 is handled. Only proofs handled
        inside CRED_MAX_AGE_S of the last good read are paid; stand-down comes mid-batch, not at step end."""
        w, a = self.w, self.agent
        for i in range(6):
            w.proof(self.robot, task=f"L{i}")
        inner = a._handle_msg
        seen, t_del, t_sd = [], [], []

        def slow(m):
            seen.append(w.t[0])
            if len(seen) == 2:
                self.revoke()
                t_del.append(w.t[0])
            inner(m)
            if a._stood_down and not t_sd:
                t_sd.append(w.t[0])
            w.t[0] += 1.0
        a._handle_msg = slow
        a.step(0.2)
        self.assertEqual(len(w.ev("agent_stand_down", self.agent_name)), 1)
        self.assertEqual([t for t in self.claimed_tasks() if t.startswith("L")], ["L0", "L1", "L2"])
        self.assertLessEqual(t_sd[0] - t_del[0], CRED_AGE + 1.0)    # one message past the age limit
        self.assertEqual(a.counts.get("proof_stood_down"), 3)

    def test_failed_read_holds_forward_and_claim(self):
        w, a = self.w, self.agent
        before = self.claimed_tasks()
        self.proofs_at_orch()
        real = a.plan.rpc.objects

        def down(addr, kind, *args, **kw):
            if kind == "credential":                                    # CERT_V1 read fails; DIDs still read
                raise Refusal("rpc transport: down")
            return real(addr, kind, *args, **kw)
        a.plan.rpc.objects = down
        try:
            w.proof(self.robot, task="h1")
            w.t[0] = CRED_AGE + 0.1
            a.step(0.2)
            self.assertEqual(self.claimed_tasks(), before)                   # live code: h1 claimed
            self.assertEqual(self.proofs_at_orch(), [])                      # live code: h1 forwarded
            self.assertEqual(a.counts.get("proof_cert_held"), 1)
            self.assertEqual(w.ev("agent_stand_down", self.agent_name), [])
            self.assertIsNone(a._issue_or_gone(DOCK, 10, "energy"))
            self.assertEqual(a.counts.get("claim_cert_unverified"), 1)
        finally:
            a.plan.rpc.objects = real
        w.t[0] += CRED_RETRY
        a.step(0.3)                                                          # held proof handled first
        self.assertEqual(self.claimed_tasks()[len(before):], ["h1"])
        self.assertEqual(len(self.proofs_at_orch()), 1)

    def test_retry_spacing_after_failed_read(self):
        a = self.agent
        calls = []

        def down(*_a, **_k):
            calls.append(1)
            raise Refusal("rpc transport: down")
        real = a.plan.rpc.objects
        a.plan.rpc.objects = down
        try:
            self.w.t[0] = CRED_AGE
            for _ in range(5):
                self.assertFalse(a._cert_fresh())
            self.assertEqual(len(calls), 1)
            self.w.t[0] += CRED_RETRY
            self.assertFalse(a._cert_fresh())
            self.assertEqual(len(calls), 2)
        finally:
            a.plan.rpc.objects = real

    def test_fresh_read_reads_once_per_age(self):
        a = self.agent
        calls = []
        real = a.plan.rpc.objects

        def counted(*args, **kw):
            calls.append(1)
            return real(*args, **kw)
        a.plan.rpc.objects = counted
        try:
            self.w.t[0] = 1.0
            for _ in range(10):
                self.assertTrue(a._cert_fresh())
            self.assertEqual(calls, [])
            self.w.t[0] = CRED_AGE
            self.assertTrue(a._cert_fresh())
            self.assertEqual(len(calls), 1)
        finally:
            a.plan.rpc.objects = real

    def test_long_non_proof_batch_still_stands_down(self):
        """A step of six non-proof messages, 1 s each, after the delete: stand-down comes mid-batch (per-message
        read by age), not at step end."""
        w, a = self.w, self.agent
        self.revoke()
        a._carry.extend({"type": "noise", "from": ORCH, "body": {}} for _ in range(6))
        inner = a._handle_msg
        t_sd = []

        def slow(m):
            inner(m)
            if a._stood_down and not t_sd:
                t_sd.append(w.t[0])
            w.t[0] += 1.0
        a._handle_msg = slow
        a.step(0.2)
        self.assertEqual(len(w.ev("agent_stand_down", self.agent_name)), 1)
        self.assertTrue(t_sd and t_sd[0] <= CRED_AGE + 1.0, t_sd)            # delete at t = 0; step ends at 6
