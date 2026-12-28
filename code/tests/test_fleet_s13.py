"""S1.3 over the Q8 relay (Q5, Q8, Q9) against the in-memory fake xrpld. No network."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from xrpl.constants import CryptoAlgorithm
from xrpl.wallet import Wallet

from mtxnet import fleet_ledger_runner as L
from mtxnet import fleet_relay as fr
from mtxnet import fleet_s13 as S
from mtxnet.errors import Refusal
from mtxnet.fleet_ledger_entry import (
    PROVISIONED,
    agent_main,
    make_work_fn,
    robot_main,
    robot_on_proof,
    robot_phase_b_loop,
    PROOF_RESEND_PER_CYCLE,
    PROOF_RESEND_WINDOW,
    robot_phase_a_write_pub,
)
from mtxnet.fleet_runtime_runner import LoadedKey, sign_completion_proof
from tests.test_fleet_s1_ledger import AGENTS, DOCK, EDGE, ORCH, Fleet

ROBOTS = tuple(a[: -len("agent")] + "robot" for a in AGENTS)


def robot_key(name):
    w = Wallet.create(algorithm=CryptoAlgorithm.ED25519)
    return LoadedKey(account=name, classic_address=w.classic_address, public_key=w.public_key.upper(),
                     private_key=w.private_key, seed=w.seed)


def proof_for(k, task="t1", kwh=2.0, stage=1, mclass=None):
    return sign_completion_proof(k, {
        "container": k.account,
        "machine_class": mclass or k.account.split("-")[3],
        "stage": stage,
        "task_id": task,
        "ts_sim_hr": 0.1,
        "energy_kwh": kwh,
        "wear": 0.0005,
    })


class LocalRelay:
    """Same contract as RelayClient, straight into a Q8 RelayStore (drain on read)."""

    def __init__(self, store, container):
        self.store, self.container = store, container

    def send(self, to, msg_type, body):
        fr.check_pair(1, self.container, to)
        raw = json.dumps({
            "v": fr.VERSION, "type": msg_type, "from": self.container, "to": to, "body": body,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self.store.post(raw)

    def poll(self):
        return fr.inbox_messages(self.store.inbox(self.container), self.container)


def extend_fake(fake):
    """Store full tx fields in fake.txs; add PaymentChannelFund/Claim and CredentialDelete rules."""
    base_apply = fake.apply
    base_submit = fake.rpc_submit

    def rpc_submit(p):
        res = base_submit(p)
        tx = fake.submitted[-1]
        h = res["tx_json"]["hash"]
        fake.txs[h].update(tx)
        return res

    def rpc_account_channels(p):
        out = []
        for c in fake.chans.get(p["account"], []):
            d = dict(c, account=p["account"], public_key_hex=c["public_key"])
            d.setdefault("balance", "0")
            out.append(d)
        return {"channels": out}

    def apply(tx):
        t = tx["TransactionType"]
        if t in ("PaymentChannelClaim", "PaymentChannelFund"):
            for chans in fake.chans.values():
                for c in chans:
                    if c["channel_id"] == tx["Channel"]:
                        if t == "PaymentChannelFund":
                            c["amount"] = str(int(c["amount"]) + int(tx["Amount"]))
                        else:
                            c["balance"] = tx["Balance"]
                        return "tesSUCCESS"
            return "tecNO_ENTRY"
        if t == "CredentialDelete":
            removed = False
            for acct in list(fake.objects):
                before = len(fake.objects[acct])
                fake.objects[acct] = [
                    o for o in fake.objects[acct]
                    if not (
                        o.get("LedgerEntryType") == "Credential"
                        and o.get("Issuer") == tx["Issuer"]
                        and o.get("Subject") == tx["Subject"]
                        and o.get("CredentialType") == tx["CredentialType"]
                    )
                ]
                if len(fake.objects[acct]) < before:
                    removed = True
            return "tesSUCCESS" if removed else "tecNO_ENTRY"
        return base_apply(tx)

    fake.rpc_submit = rpc_submit
    fake.rpc_account_channels = rpc_account_channels
    fake.apply = apply


class World:
    def __init__(self, write_pubs=True):
        self.tmp = tempfile.TemporaryDirectory()
        self.all_addr = Path(self.tmp.name) / "all-addresses"
        self.all_addr.mkdir()
        self.f = Fleet()
        extend_fake(self.f.fake)
        st = self.f.run()
        assert st[ORCH] == "s1.3:ready", st
        self.store = fr.RelayStore(1, drop_fn=fr.ChaosDrops())
        self.rk = {r: robot_key(r) for r in ROBOTS}
        for r in ROBOTS:
            rdir = self.all_addr / r
            rdir.mkdir()
            if write_pubs:
                (rdir / f"{r}.pub").write_text(self.rk[r].public_key + "\n", encoding="utf-8")
        self.refused_events = []
        self.roles = {}
        for n, plan in self.f.plans.items():
            role = L.role_of_name(n)
            kp = None
            if role == "orch":
                kp = S.PubKeyFile(self.all_addr, per_robot_subdir=True)
            elif role == "agent":
                kp = S.PubKeyFile(self.all_addr / fr.paired_robot(n), per_robot_subdir=False)
            self.roles[n] = S.S13Role(
                role, n, plan, LocalRelay(self.store, n), key_provider=kp,
                on_event=lambda et, p, name=n: self.refused_events.append((name, et, p)),
            )
        self.robots = {r: LocalRelay(self.store, r) for r in ROBOTS}

    def proof(self, robot, **kw):
        p = proof_for(self.rk[robot], **kw)
        self.robots[robot].send(fr.paired_agent(robot), "proof", p)
        return p

    def cycle(self, sim_hr):
        order = list(AGENTS) + [ORCH] + list(AGENTS) + [DOCK, EDGE]
        return {n: self.roles[n].step(sim_hr) for n in order}

    def txs(self, t):
        return [x for x in self.f.fake.submitted if x["TransactionType"] == t]

    def close(self):
        self.f.close()
        self.tmp.cleanup()


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def test_proof_to_claims_edge_dock_and_settlement(self):
        for r in ROBOTS:
            self.w.proof(r)
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 3)
        # Orch -> agents D93 payouts: AMR 6,000, Drone 4,500, Arm 3,000
        agent_amounts = sorted(
            v["amount"] for a in AGENTS for v in self.w.roles[a].receiver.best.values()
        )
        self.assertEqual(agent_amounts, [3_000, 4_500, 6_000])
        # Agents -> dock D94 energy: 2.0 kWh * 1,500 = 3,000 each
        dock_amounts = sorted(v["amount"] for v in self.w.roles[DOCK].receiver.best.values())
        self.assertEqual(dock_amounts, [3_000, 3_000, 3_000])
        # Agents -> edge D82/D83/D84/D95: AMR 500, Arm 500, Drone 0
        edge_amounts = sorted(v["amount"] for v in self.w.roles[EDGE].receiver.best.values())
        self.assertEqual(edge_amounts, [500, 500])
        self.assertEqual(self.w.txs("PaymentChannelClaim"), [])
        self.w.cycle(5.2)
        claims = self.w.txs("PaymentChannelClaim")
        self.assertEqual(len(claims), 8)
        self.assertEqual(sorted(int(c["Balance"]) for c in claims), [500, 500, 3_000, 3_000, 3_000, 3_000, 4_500, 6_000])
        self.assertTrue(all(e["ok"] for e in self.w.f.events))
        # No second settlement without new value
        self.w.cycle(11.0)
        self.assertEqual(len(self.w.txs("PaymentChannelClaim")), 8)

    def test_byte_for_byte_proof_forward(self):
        sent = self.w.proof(ROBOTS[0], task="fwd-1")
        self.w.roles[AGENTS[0]].step(0.1)
        inbox = self.w.store.inbox(ORCH)["messages"]
        self.assertEqual(len(inbox), 1)
        self.assertEqual(inbox[0]["msg"]["type"], "proof")
        self.assertEqual(inbox[0]["msg"]["body"], sent)

    def test_cumulative_claims_and_replay_refused(self):
        r = ROBOTS[0]
        self.w.proof(r, task="a"); self.w.cycle(0.1)
        self.w.proof(r, task="a"); self.w.cycle(0.15)  # replay refused
        self.w.proof(r, task="b"); self.w.cycle(0.2)
        b = list(self.w.roles[AGENTS[0]].receiver.best.values())[0]
        self.assertEqual(b["amount"], 12_000)
        self.assertEqual(self.w.roles[AGENTS[0]].counts.get("proof_replayed"), 1)

    def test_orch_replay_refused_directly(self):
        r, a = ROBOTS[0], AGENTS[0]
        p = proof_for(self.w.rk[r], task="orch-rep-1")
        self.w.roles[a].relay.send(ORCH, "proof", p)
        self.w.roles[ORCH].step(0.1)
        self.w.roles[a].relay.send(ORCH, "proof", p)
        self.w.roles[ORCH].step(0.2)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_replayed"), 1)

    def test_relayed_key_rejected(self):
        r = ROBOTS[0]
        attacker = robot_key(r)
        forged = proof_for(attacker, task="forged-1")
        self.w.robots[r].send(AGENTS[0], "proof", forged)
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[AGENTS[0]].counts.get("proof_refused"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)
        # Direct send from agent to orch with forged key also rejected by orch
        self.w.roles[AGENTS[0]].relay.send(ORCH, "proof", forged)
        self.w.roles[ORCH].step(0.2)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_refused"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)
        # Telemetry emitted with no key material
        self.assertTrue(len(self.w.refused_events) >= 2)
        dumped = json.dumps(self.w.refused_events)
        self.assertNotIn(attacker.public_key, dumped)
        self.assertNotIn(forged["signature"], dumped)

    def test_revoked_cert_refused_by_orch(self):
        a = AGENTS[0]
        L.revoke_credential(self.w.f.plans[ORCH].signer, self.w.f.keys["ISS_CERT"], self.w.f.keys[a].classic_address)
        self.w.proof(ROBOTS[0], task="after-revoke")
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_revoked"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)

    def test_link_loss_drops_but_never_halts(self):
        self.w.store.drop_fn.set_link_loss(ROBOTS[0], True)
        self.w.proof(ROBOTS[0])
        st = self.w.cycle(0.1)
        self.assertEqual(st[AGENTS[0]], "s1.3:running")
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)
        self.assertGreater(self.w.store.counts["dropped"], 0)

    def test_threshold_settles_before_five_hours(self):
        a = AGENTS[0]
        orch = self.w.roles[ORCH]
        body = orch.issuer.issue(self.w.f.keys[a].classic_address, 200_000)
        self.assertEqual(set(body), S.CLAIM_FIELDS)
        self.assertEqual(body["amount"], "200000")
        orch.relay.send(a, "claim", body)
        self.w.cycle(0.5)
        self.assertEqual(len(self.w.txs("PaymentChannelClaim")), 1)

    def test_refund_sends_topup_and_receiver_confirms(self):
        a = AGENTS[0]
        self.w.roles[ORCH].issuer.issue(self.w.f.keys[a].classic_address, 260_000)
        self.w.roles[ORCH].step(0.1)
        funds = self.w.txs("PaymentChannelFund")
        self.assertEqual([int(f["Amount"]) for f in funds], [500_000])
        self.assertEqual(self.w.roles[ORCH].counts.get("topup_sent"), 1)
        self.w.roles[a].step(0.1)
        self.assertEqual(self.w.roles[a].counts.get("topup_accepted"), 1)
        cid = funds[0]["Channel"]
        self.assertEqual(self.w.roles[a].receiver.channel_amounts[cid], 1_000_000)
        self.w.roles[ORCH].step(0.2)
        self.assertEqual(len(self.w.txs("PaymentChannelFund")), 1)

    def test_edge_call_bound_is_not_a_per_agent_stop(self):
        # Q11(2): 120 is one Stage 1 arithmetic total, not a per-agent stop.
        agent = self.w.roles[AGENTS[0]]
        agent._edge_calls = S.EDGE_CALL_BOUND
        self.w.proof(ROBOTS[0], task="past-stage-bound")
        self.w.cycle(0.1)
        self.assertEqual(agent._edge_calls, S.EDGE_CALL_BOUND + 1)
        self.assertIsNone(agent.counts.get("edge_bound_reached"))
        self.assertEqual(sorted(v["amount"] for v in self.w.roles[EDGE].receiver.best.values()), [500])

    def test_issue_past_channel_amount_refused(self):
        a = self.w.f.keys[AGENTS[0]].classic_address
        with self.assertRaises(Refusal):
            self.w.roles[ORCH].issuer.issue(a, 500_001)


class MissingPubAndConstructorTests(unittest.TestCase):
    def test_missing_pub_refuses_proof(self):
        w = World(write_pubs=False)
        try:
            w.proof(ROBOTS[0], task="no-pub")
            w.cycle(0.1)
            self.assertEqual(w.roles[AGENTS[0]].counts.get("proof_refused"), 1)
            self.assertEqual(w.roles[ORCH].counts.get("proof_paid"), None)
        finally:
            w.close()

    def test_constructor_requires_key_provider_for_orch_and_agent(self):
        w = World()
        try:
            with self.assertRaises(Refusal):
                S.S13Role("orch", ORCH, w.f.plans[ORCH], LocalRelay(w.store, ORCH))
            with self.assertRaises(Refusal):
                S.S13Role("agent", AGENTS[0], w.f.plans[AGENTS[0]], LocalRelay(w.store, AGENTS[0]))
            # dock and edge do not require key_provider
            S.S13Role("dock", DOCK, w.f.plans[DOCK], LocalRelay(w.store, DOCK))
            S.S13Role("edge", EDGE, w.f.plans[EDGE], LocalRelay(w.store, EDGE))
        finally:
            w.close()

    def test_pubkey_file_validation_and_cache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ROBOTS[0]).mkdir()
            p = root / ROBOTS[0] / f"{ROBOTS[0]}.pub"
            p.write_text("NOT_A_KEY\n", encoding="utf-8")
            prov = S.PubKeyFile(root, per_robot_subdir=True)
            with self.assertRaisesRegex(Refusal, "completion proof refused"):
                prov(ROBOTS[0])
            rk = robot_key(ROBOTS[0])
            p.write_text(rk.public_key + "\n", encoding="utf-8")
            self.assertEqual(prov(ROBOTS[0]), rk.public_key)
            p.unlink()
            self.assertEqual(prov(ROBOTS[0]), rk.public_key)  # cached


class ReceiverAndTopupRefusals(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.orch = self.w.roles[ORCH]
        self.a = AGENTS[0]
        self.rec = self.w.roles[self.a].receiver
        self.orch_addr = self.w.f.keys[ORCH].classic_address

    def tearDown(self):
        self.w.close()

    def _msg(self, body, mtype="claim"):
        return {"v": 1, "type": mtype, "from": ORCH, "to": self.a, "body": body}

    def test_claim_refusals(self):
        good = self.orch.issuer.issue(self.w.f.keys[self.a].classic_address, 10_000)
        self.assertEqual(self.rec.accept(self._msg(good, mtype="proof"), self.orch_addr), "refused:type")
        self.assertEqual(self.rec.accept(self._msg({"channel_id": "x"}), self.orch_addr), "refused:shape")
        self.assertEqual(self.rec.accept(self._msg(dict(good, amount=10_000)), self.orch_addr), "refused:amount")
        self.assertEqual(self.rec.accept(self._msg(dict(good, amount="0")), self.orch_addr), "refused:amount")
        self.assertEqual(self.rec.accept(self._msg(dict(good, amount="20000001")), self.orch_addr), "refused:over_cap")
        self.assertEqual(self.rec.accept(self._msg(dict(good, channel_id="0" * 64)), self.orch_addr), "refused:no_channel")
        self.assertEqual(self.rec.accept(self._msg(dict(good, public_key="0" * 66)), self.orch_addr), "refused:key_mismatch")
        self.assertEqual(self.rec.accept(self._msg(dict(good, amount="500001")), self.orch_addr), "refused:over_amount")
        self.assertEqual(self.rec.accept(self._msg(dict(good, signature="00" * 64)), self.orch_addr), "refused:signature")
        # Not destination
        other_rec = self.w.roles[AGENTS[1]].receiver
        self.assertEqual(other_rec.accept(self._msg(good), self.orch_addr), "refused:not_destination")
        # Closed channel (expiration set)
        ch = next(c for c in self.w.f.fake.chans[self.orch_addr] if c["channel_id"] == good["channel_id"])
        ch["expiration"] = 12345
        self.assertEqual(self.rec.accept(self._msg(good), self.orch_addr), "refused:closed")
        del ch["expiration"]
        # Accept then stale
        self.assertEqual(self.rec.accept(self._msg(good), self.orch_addr), "accepted")
        self.assertEqual(self.rec.accept(self._msg(good), self.orch_addr), "stale")

    def test_topup_refusals(self):
        ch = self.w.f.fake.chans[self.orch_addr][0]
        cid = ch["channel_id"]
        rec = L.fund_channel(self.w.f.plans[ORCH].signer, self.w.f.keys[ORCH], cid)
        h = rec["tx_hash"]
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": h}, "claim"), self.orch_addr), "refused:type")
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid}, "topup"), self.orch_addr), "refused:shape")
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": "0" * 64}, "topup"), self.orch_addr), "refused:tx_unvalidated")
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": "0" * 64, "tx_hash": h}, "topup"), self.orch_addr), "refused:tx_channel")
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": h}, "topup"), self.w.f.keys[DOCK].classic_address), "refused:tx_account")
        # Wrong tx type
        pay_h = next(k for k, v in self.w.f.fake.txs.items() if v.get("TransactionType") == "Payment")
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": pay_h}, "topup"), self.orch_addr), "refused:tx_type")
        # Failed tx
        saved = copy.deepcopy(self.w.f.fake.txs[h])
        self.w.f.fake.txs[h]["meta"]["TransactionResult"] = "tecUNFUNDED"
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": h}, "topup"), self.orch_addr), "refused:tx_failed")
        self.w.f.fake.txs[h] = saved
        # Valid
        self.assertEqual(self.rec.accept_topup(self._msg({"channel_id": cid, "tx_hash": h}, "topup"), self.orch_addr), "accepted")


class RobotPhaseAPubAndEntryTests(unittest.TestCase):
    def test_robot_phase_a_writes_pub_only_no_addr(self):
        with tempfile.TemporaryDirectory() as td:
            kdir = Path(td) / "keys"; kdir.mkdir()
            adir = Path(td) / "addr"; adir.mkdir()
            hpath = Path(td) / "health.json"
            rc = robot_main({
                "MTXNET_STAGE": "1",
                "MTXNET_PHASE": "A",
                "MTXNET_OPERATOR": "A",
                "MTXNET_CONTAINER_NAME": ROBOTS[0],
                "MACHINE_CLASS": "amr",
                "MTXNET_KEY_DIR": str(kdir),
                "MTXNET_ADDR_DIR": str(adir),
                "MTXNET_HEALTH_PATH": str(hpath),
            })
            self.assertEqual(rc, 0)
            pub_file = adir / f"{ROBOTS[0]}.pub"
            self.assertTrue(pub_file.is_file())
            self.assertEqual(list(adir.glob("*.addr")), [])
            pub = pub_file.read_text(encoding="utf-8").strip()
            self.assertRegex(pub, r"^ED[0-9A-F]{64}$")
            key_json = json.loads((kdir / f"{ROBOTS[0]}.key.json").read_text(encoding="utf-8"))
            self.assertEqual(pub, key_json["public_key"].upper())
            self.assertNotIn(key_json["private_key"], pub)
            self.assertNotIn(key_json["seed"], pub)
            # Refuses if .pub already exists
            with self.assertRaises(Refusal):
                robot_phase_a_write_pub(kdir, adir, ROBOTS[0])

    def test_robot_on_proof_uses_type_proof_and_counts_loss(self):
        sent = []
        class DummyRelay:
            def send(self, to, msg_type, body):
                sent.append((to, msg_type, body))
                if len(sent) == 2:
                    raise Refusal(f"{fr.RELAY_TRANSPORT_PREFIX}: down")
        cb = robot_on_proof(1, ROBOTS[0], relay=DummyRelay())
        cb({"a": 1}); cb({"a": 2})
        self.assertEqual(sent[0][0], AGENTS[0])
        self.assertEqual(sent[0][1], "proof")
        self.assertEqual(cb.counts, {"sent": 1, "lost": 1})

    def test_agent_main_refuses_missing_robot_addr_dir(self):
        with tempfile.TemporaryDirectory() as td:
            rc = agent_main({
                "MTXNET_STAGE": "1",
                "MTXNET_PHASE": "B",
                "MTXNET_CONTAINER_NAME": AGENTS[0],
                "MACHINE_CLASS": "amr",
                "MTXNET_ROBOT_ADDR_DIR": str(Path(td) / "missing"),
            })
            self.assertEqual(rc, 3)

    def test_make_work_fn_transitions_to_s13(self):
        w = World()
        try:
            class FakeGate:
                def require_accounts(self):
                    return w.f.known
            class FakeTel:
                def __init__(self): self.events = []
                def emit(self, **kw): self.events.append(kw)
            class FakeRt:
                xrpld_url = w.f.rpc.url
                gate = FakeGate()
                telemetry = FakeTel()
            rt = FakeRt()
            orch_keys = {n: w.f.keys[n] for n in (ORCH, "ISS_MFG", "ISS_OP_A", "ISS_CERT")}
            work, st = make_work_fn(
                rt, "orch", orch_keys, all_names=w.f.all_names, rpc=w.f.rpc,
                genesis_provider=lambda: w.f.gen, s11h_check=lambda: True,
                s13_factory=lambda plan: S.S13Role("orch", ORCH, plan, LocalRelay(w.store, ORCH),
                                                   key_provider=S.PubKeyFile(w.all_addr, per_robot_subdir=True)),
            )
            work(1)
            self.assertIn(st["status"], PROVISIONED)
            self.assertIsNotNone(st["s13"])
            work(2)
            self.assertEqual(st["status"], "s1.3:running")
        finally:
            w.close()


    def test_make_work_fn_does_not_start_s13_before_provisioned(self):
        class DummyPlan:
            def step(self): return "s1.1:funding"
        class FakeTel:
            def emit(self, **kw): pass
        class FakeRt:
            telemetry = FakeTel()
        called = []
        work, st = make_work_fn(FakeRt(), "orch", {}, s11h_check=lambda: True, s13_factory=lambda p: called.append(p) or object())
        st["plan"] = DummyPlan()
        work(1)
        self.assertEqual(st["status"], "s1.1:funding")
        self.assertIsNone(st["s13"])
        self.assertEqual(called, [])


if __name__ == "__main__":
    unittest.main()


class EdgeCallOnAcceptedProof(unittest.TestCase):
    """Q11(1): one edge call per accepted completion proof, keyed by (robot, task_id).

    AMR 1, Pick Arm 1, Drone 0, paid by a 500-drop claim to edge. No start or edge_call relay type.
    Q11(2): each agent counts its own edge calls; 120 is not enforced per agent.
    """

    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def _edge_claims(self):
        return sorted(v["amount"] for v in self.w.roles[EDGE].receiver.best.values())

    def test_relay_types_are_only_claim_proof_topup(self):
        self.assertEqual(fr.TYPES, frozenset({"claim", "proof", "topup"}))
        self.assertFalse(hasattr(S.S13Role, "_handle_agent_start"))
        self.assertFalse(hasattr(S.S13Role, "_handle_edge_call"))

    def test_accepted_proof_pays_edge_for_amr_and_arm(self):
        amr, drone, arm = ROBOTS
        self.w.proof(amr, task="amr-1")
        self.w.proof(arm, task="arm-1")
        self.w.cycle(0.1)
        self.assertEqual(self._edge_claims(), [500, 500])
        self.assertEqual(self.w.roles[AGENTS[0]].counts.get("edge_paid"), 1)
        self.assertEqual(self.w.roles[AGENTS[2]].counts.get("edge_paid"), 1)
        self.assertEqual(self.w.roles[AGENTS[0]]._edge_calls, 1)
        self.assertEqual(self.w.roles[AGENTS[2]]._edge_calls, 1)

    def test_drone_accepted_proof_makes_no_edge_call(self):
        drone = ROBOTS[1]
        self.assertIn("drone", drone)
        self.w.proof(drone, task="drone-1")
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
        self.assertEqual(self._edge_claims(), [])
        self.assertIsNone(self.w.roles[AGENTS[1]].counts.get("edge_paid"))
        self.assertEqual(self.w.roles[AGENTS[1]]._edge_calls, 0)

    def test_replay_of_paid_proof_does_not_count_a_second_edge_call(self):
        amr = ROBOTS[0]
        p = self.w.proof(amr, task="amr-dup")
        self.w.cycle(0.1)
        self.w.cycle(0.2)
        agent = self.w.roles[AGENTS[0]]
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(self._edge_claims(), [500])
        self.w.robots[amr].send(AGENTS[0], "proof", p)
        self.w.cycle(0.3)
        self.w.cycle(0.4)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(agent._edge_calls, 1)
        self.assertGreaterEqual(agent.counts.get("proof_replayed", 0), 1)
        self.assertEqual(self._edge_claims(), [500])
        self.w.proof(amr, task="amr-next")
        self.w.cycle(0.5)
        self.assertEqual(agent.counts.get("edge_paid"), 2)
        self.assertEqual(agent._edge_calls, 2)
        self.assertEqual(self._edge_claims(), [1000])

    def test_unpaid_resend_does_not_count_a_second_edge_call(self):
        amr = ROBOTS[0]
        p = self.w.proof(amr, task="amr-unpaid")
        agent = self.w.roles[AGENTS[0]]
        agent.step(0.1)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.w.store._queues.pop(ORCH, None)
        self.w.robots[amr].send(AGENTS[0], "proof", p)
        agent.step(0.2)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(agent._edge_calls, 1)
        self.assertGreaterEqual(agent.counts.get("proof_resent", 0), 1)

    def test_edge_claim_is_500_per_call(self):
        self.assertEqual(S.EDGE_DROPS_PER_CALL, 500)
        self.w.proof(ROBOTS[0], task="amr-amt")
        self.w.cycle(0.1)
        self.assertEqual(self._edge_claims(), [500])

    def test_count_continues_past_120_on_one_agent(self):
        self.assertEqual(S.EDGE_CALL_BOUND, 120)
        agent = self.w.roles[AGENTS[0]]
        agent._edge_calls = S.EDGE_CALL_BOUND
        self.w.proof(ROBOTS[0], task="call-121")
        self.w.cycle(0.1)
        self.assertEqual(agent._edge_calls, 121)
        self.assertIsNone(agent.counts.get("edge_bound_reached"))
        self.assertEqual(self._edge_claims(), [500])

    def test_start_type_is_refused_by_the_relay(self):
        with self.assertRaises(fr.RelayError):
            self.w.robots[ROBOTS[0]].send(AGENTS[0], "start", {"task_id": "no-start"})
        with self.assertRaises(fr.RelayError):
            self.w.roles[AGENTS[0]].relay.send(EDGE, "edge_call", {"task_id": "no-edge-call"})
        self.assertEqual(self._edge_claims(), [])

    def test_robot_loop_sends_no_start_before_proof(self):
        sent = []

        class DummyRelay:
            def send(self, to, msg_type, body):
                sent.append((to, msg_type, dict(body) if isinstance(body, dict) else body))

        class DummyTelemetry:
            def flush(self):
                pass

        class DummyRobot:
            stage = 1
            container = ROBOTS[0]
            telemetry = DummyTelemetry()

            def run_phase_b_cycle(self, task_id, ts_sim_hr, require_readonly=False):
                sent.append(("cycle", task_id))
                return {"proof_for": task_id}

        with tempfile.TemporaryDirectory() as td:
            n = robot_phase_b_loop(DummyRobot(), DummyRelay(), max_cycles=2, interval_s=0,
                                   health_path=str(Path(td) / "health.json"))
        self.assertEqual(n, 2)
        kinds = [s[1] if s[0] != "cycle" else "cycle" for s in sent]
        self.assertNotIn("start", kinds)
        self.assertEqual(kinds, ["cycle", "proof", "proof", "cycle", "proof"])
        self.assertEqual(sent[1][2], {"proof_for": f"{ROBOTS[0]}-tick-1"})


    def test_proof_accepted_again_after_resend_expiry_counts_one_edge_call(self):
        # Q11(1): the edge call is keyed by (robot, task_id). After the unpaid forward expires,
        # the same proof is accepted again, and that key must not count a second edge call.
        amr = ROBOTS[0]
        p = self.w.proof(amr, task="amr-expire")
        agent = self.w.roles[AGENTS[0]]
        agent.step(0.1)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.w.store._queues.pop(ORCH, None)
        for n in range(S.PROOF_RESEND_WINDOW + 2):
            self.w.store._queues.pop(ORCH, None)
            agent.step(0.2 + n / 100)
        self.assertGreaterEqual(agent.counts.get("proof_resend_expired", 0), 1)
        self.assertNotIn("amr-expire", agent._proofs)
        self.w.robots[amr].send(AGENTS[0], "proof", p)
        agent.step(0.5)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(agent._edge_calls, 1)
        self.w.roles[EDGE].step(0.6)
        self.assertEqual(self._edge_claims(), [500])


class ProofResendUntilPaid(unittest.TestCase):
    """Q10(2): an unpaid completion proof is sent again; a paid (robot, task_id) is never paid twice."""

    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def _drop_queued(self, name):
        self.w.store._queues.pop(name, None)

    def test_robot_loop_resends_earlier_proofs_byte_for_byte(self):
        sent = []

        class DummyRelay:
            def send(self, to, msg_type, body):
                sent.append((msg_type, body))

        class DummyTelemetry:
            def flush(self):
                pass

        class DummyRobot:
            stage = 1
            container = ROBOTS[0]
            telemetry = DummyTelemetry()

            def run_phase_b_cycle(self, task_id, ts_sim_hr, require_readonly=False):
                return {"proof_for": task_id, "sig": "same"}

        with tempfile.TemporaryDirectory() as td:
            robot_phase_b_loop(DummyRobot(), DummyRelay(), max_cycles=3, interval_s=0,
                               health_path=str(Path(td) / "health.json"))
        proofs = [b for k, b in sent if k == "proof"]
        first = {"proof_for": f"{ROBOTS[0]}-tick-1", "sig": "same"}
        self.assertEqual(proofs.count(first), 3)
        self.assertEqual(proofs.count({"proof_for": f"{ROBOTS[0]}-tick-2", "sig": "same"}), 2)

    def test_proof_lost_in_relay_is_paid_after_robot_resend(self):
        r = ROBOTS[0]
        p = self.w.proof(r, task="lost-1")
        self._drop_queued(AGENTS[0])
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)
        self.w.robots[r].send(AGENTS[0], "proof", p)
        self.w.cycle(0.2)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)

    def test_forwarded_proof_lost_before_orch_is_resent_by_agent(self):
        r = ROBOTS[0]
        self.w.proof(r, task="lost-fwd")
        self.w.roles[AGENTS[0]].step(0.1)
        self._drop_queued(ORCH)
        self.w.roles[ORCH].step(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), None)
        self.w.cycle(0.2)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
        self.assertGreaterEqual(self.w.roles[AGENTS[0]].counts.get("proof_resent", 0), 1)

    def test_resend_after_paid_does_not_pay_twice(self):
        r = ROBOTS[0]
        p = self.w.proof(r, task="paid-1")
        self.w.cycle(0.1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
        before = list(self.w.roles[AGENTS[0]].receiver.best.values())[0]["amount"]
        self.w.robots[r].send(AGENTS[0], "proof", p)
        self.w.cycle(0.2)
        self.w.roles[AGENTS[0]].relay.send(ORCH, "proof", p)
        self.w.roles[ORCH].step(0.3)
        self.w.cycle(0.4)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
        after = list(self.w.roles[AGENTS[0]].receiver.best.values())[0]["amount"]
        self.assertEqual(after, before)
        self.assertEqual(before, 6_000)


class ProofResendBound(unittest.TestCase):
    """Proof resends are capped per cycle and expire, so they stay well below the relay queue cap of 256."""

    def _run_robot(self, cycles):
        sent = []

        class DummyRelay:
            def send(self, to, msg_type, body):
                sent.append((msg_type, body))

        class DummyTelemetry:
            def flush(self):
                pass

        class DummyRobot:
            stage = 1
            container = ROBOTS[0]
            telemetry = DummyTelemetry()

            def run_phase_b_cycle(self, task_id, ts_sim_hr, require_readonly=False):
                sent.append(("cycle", task_id))
                return {"proof_for": task_id}

        with tempfile.TemporaryDirectory() as td:
            robot_phase_b_loop(DummyRobot(), DummyRelay(), max_cycles=cycles, interval_s=0,
                               health_path=str(Path(td) / "health.json"))
        return sent

    def test_robot_resends_at_most_cap_per_cycle(self):
        from mtxnet import fleet_ledger_entry as E
        self.assertEqual(E.PROOF_RESEND_PER_CYCLE, 4)
        self.assertEqual(E.PROOF_RESEND_WINDOW, 4)
        sent = self._run_robot(12)
        per_cycle = []
        count = 0
        seen_cycle = False
        for kind, body in sent:
            if kind == "cycle":
                seen_cycle = True
                per_cycle.append(0)
            elif kind == "proof" and seen_cycle and per_cycle:
                # proofs before the cycle marker are resends of earlier proofs
                pass
        # each cycle begins with resends of earlier proofs, then the cycle, then the new proof
        # After each cycle marker the next proof is that cycle's new proof.
        # Proofs after it and before the next cycle marker are resends.
        groups = []
        cur = []
        expect_new = False
        for kind, body in sent:
            if kind == "cycle":
                groups.append(cur)
                cur = []
                expect_new = True
            elif kind == "proof":
                if expect_new:
                    expect_new = False
                else:
                    cur.append(body)
        resend_counts = [len(g) for g in groups]
        self.assertTrue(all(c <= E.PROOF_RESEND_PER_CYCLE for c in resend_counts), resend_counts)
        self.assertEqual(max(resend_counts), E.PROOF_RESEND_PER_CYCLE)

    def test_robot_proof_expires_after_window(self):
        from mtxnet import fleet_ledger_entry as E
        sent = self._run_robot(10)
        proofs = [b for k, b in sent if k == "proof"]
        first = {"proof_for": f"{ROBOTS[0]}-tick-1"}
        # original send plus one resend on each of the next WINDOW cycles
        self.assertEqual(proofs.count(first), 1 + E.PROOF_RESEND_WINDOW)
        later = [b for k, b in sent if k == "proof"]
        self.assertLess(proofs.count(first), 10)

    def test_agent_resend_cap_and_expiry(self):
        self.assertEqual(S.PROOF_RESEND_PER_CYCLE, 4)
        self.assertEqual(S.PROOF_RESEND_WINDOW, 8)
        w = World()
        try:
            agent = w.roles[AGENTS[0]]
            r = ROBOTS[0]
            for i in range(6):
                w.proof(r, task=f"cap-{i}")
            agent.step(0.1)
            w.store._queues.pop(ORCH, None)
            before = agent.counts.get("proof_resent", 0)
            agent.step(0.2)
            self.assertEqual(agent.counts.get("proof_resent", 0) - before, S.PROOF_RESEND_PER_CYCLE)
            for n in range(S.PROOF_RESEND_WINDOW + 2):
                w.store._queues.pop(ORCH, None)
                agent.step(0.3 + n / 100)
            self.assertGreaterEqual(agent.counts.get("proof_resend_expired", 0), 1)
            self.assertEqual(agent._forwarded, [])
        finally:
            w.close()


class MissingEdgeOrDockInDirectory(unittest.TestCase):
    """Seen in run 07: after a ledger reset the directory can hold no edge or dock
    name. The agent refuses that one payment with a count and an s13_refused event; StopIteration never escapes."""

    def setUp(self):
        self.w = World()

    def tearDown(self):
        self.w.close()

    def _hide(self, role):
        plan = self.w.roles[AGENTS[0]].plan
        orig = plan.directory
        plan.directory = lambda: {k: v for k, v in orig().items() if L.role_of_name(k) != role}
        self.addCleanup(lambda: plan.__dict__.pop("directory", None))
        return lambda: plan.__dict__.pop("directory", None)

    def _reasons(self):
        return [p["reason"] for n, et, p in self.w.refused_events if n == AGENTS[0] and et == "s13_refused"]

    def _claims(self, role):
        return sorted(v["amount"] for v in self.w.roles[role].receiver.best.values())

    def test_no_edge_refuses_edge_payment_without_raising(self):
        self._hide("edge")
        self.w.proof(ROBOTS[0], task="amr-noedge")
        self.w.cycle(0.1)
        agent = self.w.roles[AGENTS[0]]
        self.assertEqual(agent.counts.get("edge_missing"), 1)
        self.assertIsNone(agent.counts.get("edge_paid"))
        self.assertEqual(agent._edge_calls, 0)
        self.assertNotIn((ROBOTS[0], "amr-noedge"), agent._edge_started)
        self.assertIn("no_edge_in_directory", self._reasons())
        self.assertEqual(self._claims(EDGE), [])
        self.assertEqual(agent.counts.get("dock_paid"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)

    def test_edge_paid_again_once_directory_has_edge(self):
        restore = self._hide("edge")
        self.w.proof(ROBOTS[0], task="amr-a")
        self.w.cycle(0.1)
        restore()
        self.w.proof(ROBOTS[0], task="amr-b")
        self.w.cycle(0.2)
        agent = self.w.roles[AGENTS[0]]
        self.assertEqual(agent.counts.get("edge_missing"), 1)
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(agent._edge_calls, 1)
        self.assertEqual(self._claims(EDGE), [500])

    def test_no_dock_refuses_dock_payment_without_raising(self):
        self._hide("dock")
        self.w.proof(ROBOTS[0], task="amr-nodock", kwh=2.0)
        self.w.cycle(0.1)
        agent = self.w.roles[AGENTS[0]]
        self.assertEqual(agent.counts.get("dock_missing"), 1)
        self.assertIsNone(agent.counts.get("dock_paid"))
        self.assertIn("no_dock_in_directory", self._reasons())
        self.assertEqual(self._claims(DOCK), [])
        self.assertEqual(agent.counts.get("edge_paid"), 1)
        self.assertEqual(self.w.roles[ORCH].counts.get("proof_paid"), 1)
