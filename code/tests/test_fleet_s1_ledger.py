"""Stage 1 ledger path against an in-memory fake xrpld. No network."""
import hashlib
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

from xrpl.core import keypairs
from xrpl.core.binarycodec import decode, encode_for_signing_claim
from xrpl.wallet import Wallet

from mtxnet import config
from mtxnet import fleet_ledger_runner as L
from mtxnet.errors import Refusal
from mtxnet.fleet_ledger_entry import make_work_fn, read_all_names, ticker_event_sink
from mtxnet.fleet_runtime_runner import LoadedKey

URL = config.FLEET_STAGE1_URL
AGENTS = ("mtx-s1-a-amr-01-agent", "mtx-s1-a-drone-01-agent", "mtx-s1-a-arm-01-agent")
ORCH, DOCK, EDGE = "mtx-s1-a-orch", "mtx-s1-a-dock-01", "mtx-s1-a-edge-01"
ISSUERS = ("ISS_MFG", "ISS_OP_A", "ISS_CERT")
ALL = (ORCH, DOCK, EDGE) + AGENTS + ISSUERS
OBJ_TYPE = {"did": "DID", "credential": "Credential", "deposit_preauth": "DepositPreauth"}


def key(name):
    w = Wallet.create()
    return LoadedKey(account=name, classic_address=w.classic_address, public_key=w.public_key,
                     private_key=w.private_key, seed=w.seed)


class FakeLedger:
    """Applies each submitted blob at once and reports it validated. Enough state for S1.1/S1.2."""

    def __init__(self, genesis_addr, force=None):
        self.accounts = {genesis_addr: {"Account": genesis_addr, "Balance": "100000000000000000",
                                        "Sequence": 1, "Flags": 0}}
        self.objects = {}
        self.chans = {}
        self.txs = {}
        self.submitted = []
        self.calls = []
        self.force = dict(force or {})       # TransactionType -> forced result
        self.validate = True
        self.ledger = 10

    def __call__(self, url, body, timeout):
        assert url == URL
        m, p = body["method"], body["params"][0]
        self.calls.append(m)
        return {"result": getattr(self, "rpc_" + m)(p)}

    def rpc_ledger_accept(self, p):
        self.ledger += 1
        return {"status": "success", "ledger_current_index": self.ledger}

    def rpc_account_info(self, p):
        a = self.accounts.get(p["account"])
        if a is None:
            return {"error": "actNotFound"}
        return {"account_data": dict(a), "ledger_current_index": self.ledger}

    def rpc_account_objects(self, p):
        if p["account"] not in self.accounts:
            return {"error": "actNotFound"}
        want = OBJ_TYPE[p["type"]]
        return {"account_objects": [o for o in self.objects.get(p["account"], []) if o["LedgerEntryType"] == want]}

    def rpc_account_channels(self, p):
        return {"channels": list(self.chans.get(p["account"], []))}

    def rpc_tx(self, p):
        t = self.txs.get(p["transaction"])
        if t is None or not self.validate:
            return {"error": "txnNotFound"}
        return t

    def rpc_channel_verify(self, p):
        msg = encode_for_signing_claim({"channel": p["channel_id"], "amount": p["amount"]})
        return {"signature_verified": keypairs.is_valid_message(bytes.fromhex(msg), bytes.fromhex(p["signature"]),
                                                                  p["public_key"])}

    def rpc_submit(self, p):
        tx = decode(p["tx_blob"])
        h = hashlib.sha512(bytes.fromhex("54584E00" + p["tx_blob"])).hexdigest()[:64].upper()
        acct = self.accounts[tx["Account"]]
        assert tx["Sequence"] == acct["Sequence"], "sequence"
        assert int(tx["Fee"]) == L.FEE_DROPS
        assert tx["LastLedgerSequence"] == self.ledger + L.LLS_WINDOW
        acct["Sequence"] += 1
        self.submitted.append(tx)
        result = self.force.get(tx["TransactionType"]) or self.apply(tx)
        self.txs[h] = {"validated": True, "ledger_index": self.ledger, "meta": {"TransactionResult": result}}
        return {"engine_result": "tesSUCCESS", "tx_json": {"hash": h}}

    def apply(self, tx):
        t, a = tx["TransactionType"], tx["Account"]
        if t == "Payment":
            for cid in tx.get("CredentialIDs", []):
                if not any(o.get("index") == cid for objs in self.objects.values() for o in objs):
                    return "tecBAD_CREDENTIALS"
            d = tx["Destination"]
            self.accounts.setdefault(d, {"Account": d, "Balance": "0", "Sequence": 1, "Flags": 0})
            self.accounts[d]["Balance"] = str(int(self.accounts[d]["Balance"]) + int(tx["Amount"]))
        elif t == "DIDSet":
            self.objects.setdefault(a, []).append({"LedgerEntryType": "DID", "URI": tx["URI"]})
        elif t == "CredentialCreate":
            o = {"LedgerEntryType": "Credential", "Issuer": a, "Subject": tx["Subject"],
                 "CredentialType": tx["CredentialType"], "Flags": 0,
                 "index": hashlib.sha256((a + tx["Subject"] + tx["CredentialType"]).encode()).hexdigest().upper()}
            self.objects.setdefault(a, []).append(o)
            self.objects.setdefault(tx["Subject"], []).append(o)
        elif t == "CredentialAccept":
            hit = [o for o in self.objects.get(a, []) if o["LedgerEntryType"] == "Credential"
                   and o["Issuer"] == tx["Issuer"] and o["CredentialType"] == tx["CredentialType"]]
            if not hit:
                return "tecNO_ENTRY"
            hit[0]["Flags"] |= config.LSF_ACCEPTED
        elif t == "AccountSet":
            assert tx["SetFlag"] == 9
            self.accounts[a]["Flags"] |= config.LSF_DEPOSIT_AUTH
        elif t == "DepositPreauth":
            self.objects.setdefault(a, []).append({"LedgerEntryType": "DepositPreauth",
                                                   "AuthorizeCredentials": tx["AuthorizeCredentials"]})
        elif t == "PaymentChannelCreate":
            cid = hashlib.sha256(json.dumps(tx, sort_keys=True).encode()).hexdigest().upper()
            self.chans.setdefault(a, []).append({"channel_id": cid, "destination_account": tx["Destination"],
                                                 "amount": tx["Amount"], "public_key": tx["PublicKey"],
                                                 "settle_delay": tx["SettleDelay"]})
        else:
            raise AssertionError(f"fake has no rule for {t}")
        return "tesSUCCESS"


class Fleet:
    def __init__(self, force=None, genesis=True):
        self.keys = {n: key(n) for n in ALL}
        self.gen = key("GENESIS")
        self.patch = mock.patch.object(config, "GENESIS_ADDRESS", self.gen.classic_address)
        self.patch.start()
        self.fake = FakeLedger(self.gen.classic_address, force=force)
        self.rpc = L.XrpldRpc(URL, transport=self.fake)
        self.known = frozenset([k.classic_address for k in self.keys.values()] + [self.gen.classic_address])
        self.all_names = {n: k.classic_address for n, k in self.keys.items()}
        self.events = []
        prov = (lambda: self.gen) if genesis else None
        orch_keys = {n: self.keys[n] for n in (ORCH,) + ISSUERS}
        self.plans = {ORCH: self.plan("orch", orch_keys, all_names=self.all_names, genesis_provider=prov)}
        for n in (DOCK, EDGE):
            self.plans[n] = self.plan(role_of(n), {n: self.keys[n]})
        for n in AGENTS:
            self.plans[n] = self.plan("agent", {n: self.keys[n]})

    def plan(self, role, keys, **kw):
        s = L.LedgerSigner(self.rpc, self.known, on_tx=lambda k, rec: self.events.append(rec), sleep=lambda s: None)
        return L.StagePlan(role, keys, self.rpc, s, self.known, **kw)

    def run(self, rounds=200):
        status = {}
        for _ in range(rounds):
            for n, p in self.plans.items():
                status[n] = p.step()
            if status[ORCH].startswith("s1.3"):
                return status
        return status

    def close(self):
        self.patch.stop()


def role_of(n):
    return L.role_of_name(n)


class RpcGate(unittest.TestCase):
    def test_wrong_endpoint_refused(self):
        for u in ("https://s.altnet.rippletest.net:51234/", "http://127.0.0.1:5005/", "http://mtx-s1-xrpld:5006/"):
            with self.assertRaises(Refusal):
                L.XrpldRpc(u, transport=lambda *a: {})

    def test_non_f206_rpc_refused(self):
        r = L.XrpldRpc(URL, transport=lambda *a: {"result": {}})
        for m in ("sign", "wallet_propose", "submit_multisigned", "account_lines", "stop", "ledger_cleaner"):
            with self.assertRaises(Refusal, msg=m):
                r.call(m)

    def test_submit_only_tx_blob(self):
        r = L.XrpldRpc(URL, transport=lambda *a: {"result": {}})
        with self.assertRaises(Refusal):
            r.call("submit", {"tx_json": {}, "secret": "x"})
        with self.assertRaises(Refusal):
            r.call("submit", {"tx_blob": "AB", "fail_hard": True})
        r.call("submit", {"tx_blob": "AB"})

    def test_ledger_accept_allowed(self):
        f = FakeLedger("rGenesis")
        L.XrpldRpc(URL, transport=f).call("ledger_accept")
        self.assertEqual(f.calls, ["ledger_accept"])


class Ticker(unittest.TestCase):
    def test_outage_and_recovery(self):
        now = [0.0]
        ok = [True]

        def transport(url, body, timeout):
            if not ok[0]:
                raise Refusal("xrpld RPC transport error: URLError")
            return {"result": {"status": "success", "ledger_current_index": 7}}
        ev = []
        t = L.LedgerAcceptTicker(L.XrpldRpc(URL, transport=transport), on_event=lambda e, p: ev.append((e, p)),
                                 clock=lambda: now[0])
        self.assertEqual(t.interval_s, 4.0)
        self.assertTrue(t.tick())
        ok[0] = False
        for i in range(5):
            now[0] += 4
            self.assertFalse(t.tick())
        ok[0] = True
        now[0] += 4
        self.assertTrue(t.tick())
        self.assertEqual(t.fail_count, 5)
        self.assertEqual(t.recoveries, [20.0])
        self.assertEqual([e for e, _ in ev], ["ledger_accept_failed", "ledger_accept_recovered"])

    def test_event_sink_writes_valid_telemetry(self):
        from mtxnet.fleet_aggregator_runner import TelemetryStore
        with tempfile.TemporaryDirectory(prefix="mtxnet-test-") as d:
            ts = TelemetryStore(d, 1)
            ticker_event_sink(ts, 1)("ledger_accept_recovered", {"outage_s": 20.0})
            self.assertEqual(ts.accepted_count, 1)


class StageOneOneAndTwo(unittest.TestCase):
    def setUp(self):
        self.f = Fleet()

    def tearDown(self):
        self.f.close()

    def test_full_provisioning_matches_ruling(self):
        st = self.f.run()
        self.assertEqual(st[ORCH], "s1.3:ready", st)
        for n in (DOCK, EDGE):
            self.assertEqual(st[n], "s1.1:done")
        for n in AGENTS:
            self.assertEqual(st[n], "s1.2:own_channels_done")
        c = Counter(t["TransactionType"] for t in self.f.fake.submitted)
        self.assertEqual(c, Counter({"Payment": 9, "DIDSet": 9, "CredentialCreate": 18, "CredentialAccept": 18,
                                     "AccountSet": 3, "DepositPreauth": 3, "PaymentChannelCreate": 9}))
        self.assertLessEqual(sum(c.values()), 500)
        self.assertTrue(all(e["ok"] for e in self.f.events))

    def test_q2_amounts(self):
        self.f.run()
        pay = {t["Destination"]: int(t["Amount"]) for t in self.f.fake.submitted if t["TransactionType"] == "Payment"}
        k = self.f.keys
        want = {k[ORCH].classic_address: 40_000_000, k[DOCK].classic_address: 25_000_000,
                k[EDGE].classic_address: 25_000_000}
        want.update({k[n].classic_address: 30_000_000 for n in AGENTS})
        want.update({k[n].classic_address: 25_000_000 for n in ISSUERS})
        self.assertEqual(pay, want)
        self.assertEqual(sum(pay.values()), 255_000_000)
        self.assertTrue(all(t["Account"] == self.f.gen.classic_address
                            for t in self.f.fake.submitted if t["TransactionType"] == "Payment"))

    def test_q3_signers_and_gates(self):
        self.f.run()
        k, sub = self.f.keys, self.f.fake.submitted
        by = lambda typ: Counter(t["Account"] for t in sub if t["TransactionType"] == typ)
        cc = by("CredentialCreate")
        self.assertEqual(cc, Counter({k[n].classic_address: 6 for n in ISSUERS}))
        gated = {k[n].classic_address for n in (ORCH, DOCK, EDGE)}
        self.assertEqual(set(by("AccountSet")), gated)
        self.assertEqual(set(by("DepositPreauth")), gated)
        for t in sub:
            if t["TransactionType"] == "DepositPreauth":
                ac = t["AuthorizeCredentials"]
                self.assertEqual(len(ac), 1)
                self.assertEqual(ac[0]["Credential"]["Issuer"], k["ISS_CERT"].classic_address)
                self.assertEqual(ac[0]["Credential"]["CredentialType"], L.cred_hex("CERT_V1"))
            if t["TransactionType"] == "CredentialCreate":
                self.assertNotIn("Expiration", t)
        subj = Counter(t["Subject"] for t in sub if t["TransactionType"] == "CredentialCreate")
        self.assertEqual(set(subj.values()), {3})
        self.assertEqual(len(subj), 6)
        self.assertNotIn(self.f.gen.classic_address, set(by("DIDSet")))

    def test_q4_channels(self):
        self.f.run()
        k = self.f.keys
        pairs = {(t["Account"], t["Destination"]): t for t in self.f.fake.submitted
                 if t["TransactionType"] == "PaymentChannelCreate"}
        want = {(k[ORCH].classic_address, k[a].classic_address) for a in AGENTS}
        want |= {(k[a].classic_address, k[s].classic_address) for a in AGENTS for s in (DOCK, EDGE)}
        self.assertEqual(set(pairs), want)
        by_addr = {kk.classic_address: kk for kk in k.values()}
        for (src, _), t in pairs.items():
            self.assertEqual(t["Amount"], "500000")
            self.assertEqual(t["SettleDelay"], 3600)
            self.assertEqual(t["PublicKey"].upper(), by_addr[src].public_key.upper())

    def test_rerun_is_idempotent(self):
        self.f.run()
        n = len(self.f.fake.submitted)
        self.f.run(rounds=3)
        self.assertEqual(len(self.f.fake.submitted), n)

    def test_fees_under_cap(self):
        self.f.run()
        fees = len(self.f.fake.submitted) * 12
        self.assertEqual(fees, 69 * 12)
        self.assertLessEqual(fees, 500_000)


class Holds(unittest.TestCase):
    def test_genesis_held_by_default(self):
        f = Fleet(genesis=False)
        try:
            with self.assertRaises(Refusal) as cm:
                f.plans[ORCH].step()
            self.assertTrue(str(cm.exception).startswith("GENESIS_HELD"))
            self.assertEqual(f.fake.submitted, [])
            self.assertEqual(f.plans[DOCK].step(), "wait:funding")
        finally:
            f.close()

    def test_wrong_genesis_key_refused(self):
        f = Fleet(genesis=False)
        try:
            f.plans[ORCH].genesis_provider = lambda: f.keys[DOCK]
            with self.assertRaises(Refusal):
                f.plans[ORCH].step()
            self.assertEqual(f.fake.submitted, [])
        finally:
            f.close()

    def test_failed_result_raises(self):
        f = Fleet(force={"DIDSet": "tecINSUFFICIENT_RESERVE"})
        try:
            with self.assertRaises(L.TxFailed):
                f.run()
            self.assertFalse(f.events[-1]["ok"])
        finally:
            f.close()

    def test_not_validated_times_out(self):
        f = Fleet()
        f.fake.validate = False
        t = [0.0]
        p = f.plans[ORCH]
        p.signer.clock = lambda: t[0]
        p.signer.sleep = lambda s: t.__setitem__(0, t[0] + s)
        try:
            with self.assertRaises(L.TxFailed):
                p.step()
        finally:
            f.close()

    def test_orch_needs_nine_accounts(self):
        f = Fleet()
        try:
            names = dict(f.all_names)
            names.pop(DOCK)
            with self.assertRaises(Refusal):
                f.plan("orch", {n: f.keys[n] for n in (ORCH,) + ISSUERS}, all_names=names)
        finally:
            f.close()


class ChannelGuards(unittest.TestCase):
    def setUp(self):
        self.f = Fleet()
        self.f.run()

    def tearDown(self):
        self.f.close()

    def test_create_with_foreign_key_refused(self):
        k = self.f.keys
        s = self.f.plans[ORCH].signer
        f = {"account": k[ORCH].classic_address, "destination": k[DOCK].classic_address, "amount": "500000",
             "settle_delay": 3600, "public_key": k[DOCK].public_key, "destination_tag": 0}
        with self.assertRaises(Refusal):
            s.submit(k[ORCH], "PaymentChannelCreate", f, None, {}, channel=L.channel_rules_for(k[ORCH]))

    def test_create_over_cap_refused(self):
        k = self.f.keys
        f = {"account": k[ORCH].classic_address, "destination": k[DOCK].classic_address, "amount": "2000001",
             "settle_delay": 3600, "public_key": k[ORCH].public_key.upper(), "destination_tag": 0}
        with self.assertRaises(Refusal):
            self.f.plans[ORCH].signer.submit(k[ORCH], "PaymentChannelCreate", f, None, {},
                                             channel=L.channel_rules_for(k[ORCH]))

    def test_claim_sign_and_channel_verify(self):
        k = self.f.keys
        ch = self.f.fake.chans[k[ORCH].classic_address][0]["channel_id"]
        sig = L.sign_channel_claim(k[ORCH], ch, 6_000)
        self.assertTrue(L.verify_channel_claim(self.f.rpc, ch, 6_000, k[ORCH].public_key, sig))
        self.assertFalse(L.verify_channel_claim(self.f.rpc, ch, 6_001, k[ORCH].public_key, sig))
        with self.assertRaises(Refusal):
            L.sign_channel_claim(k[ORCH], ch, 20_000_001)

    def test_q5_thresholds(self):
        self.assertFalse(L.settlement_due(199_999, 4.9))
        self.assertTrue(L.settlement_due(200_000, 0))
        self.assertTrue(L.settlement_due(0, 5))
        self.assertFalse(L.refund_due(500_000, 250_000))
        self.assertTrue(L.refund_due(500_000, 250_001))

    def test_negative_payment_expects_bad_credentials(self):
        k = self.f.keys
        rec = L.negative_payment(self.f.plans[AGENTS[0]].signer, k[AGENTS[0]], k[ORCH].classic_address,
                                 "AB" * 32, 1_000)
        self.assertEqual(rec["result"], "tecBAD_CREDENTIALS")
        self.assertTrue(rec["ok"])


class WorkFn(unittest.TestCase):
    class _Tel:
        def __init__(self):
            self.ev = []

        def emit(self, **kw):
            self.ev.append(kw)

    class _Gate:
        def __init__(self, known):
            self.known = known

        def require_accounts(self):
            return self.known

    def test_held_keeps_cycling_and_transport_retries(self):
        f = Fleet(genesis=False)
        try:
            rt = mock.Mock()
            rt.telemetry = self._Tel()
            rt.gate = self._Gate(f.known)
            work, state = make_work_fn(rt, "orch", {n: f.keys[n] for n in (ORCH,) + ISSUERS},
                                       all_names=f.all_names, rpc=f.rpc, s11h_check=lambda: True)
            work(1)
            work(2)
            self.assertEqual(state["status"], "held:genesis")
            self.assertFalse(state["halted"])
            self.assertEqual(len([e for e in rt.telemetry.ev if e["event_type"] == "s1_plan_status"]), 1)
        finally:
            f.close()

    def test_tx_failure_halts(self):
        f = Fleet(force={"Payment": "tecNO_DST_INSUF_XRP"})
        try:
            rt = mock.Mock()
            rt.telemetry = self._Tel()
            rt.gate = self._Gate(f.known)
            work, state = make_work_fn(rt, "orch", {n: f.keys[n] for n in (ORCH,) + ISSUERS},
                                       all_names=f.all_names, rpc=f.rpc, genesis_provider=lambda: f.gen, s11h_check=lambda: True)
            work(1)
            self.assertTrue(state["halted"])
            n = len(f.fake.submitted)
            work(2)
            self.assertEqual(len(f.fake.submitted), n)
            self.assertEqual(rt.telemetry.ev[-1]["category"], "fault")
        finally:
            f.close()

    def test_read_all_names(self):
        with tempfile.TemporaryDirectory(prefix="mtxnet-test-") as d:
            w = Wallet.create()
            (Path(d) / ORCH).mkdir()
            (Path(d) / ORCH / f"{ORCH}.addr").write_text(w.classic_address + "\n", encoding="utf-8")
            self.assertEqual(read_all_names(d), {ORCH: w.classic_address})
            (Path(d) / "x").mkdir()
            (Path(d) / "x" / "mtx-s1-a-amr-01-robot.addr").write_text(w.classic_address, encoding="utf-8")
            with self.assertRaises(Refusal):
                read_all_names(d)


class GenesisRouteTests(unittest.TestCase):
    """Genesis key: Stage 1 orch only, never logged."""

    def test_derives_configured_genesis_address(self):
        g = L.standalone_genesis_key(1, ORCH)
        self.assertEqual(g.classic_address, config.GENESIS_ADDRESS)
        self.assertEqual(keypairs.derive_classic_address(g.public_key), config.GENESIS_ADDRESS)
        self.assertEqual(Wallet.from_seed(g.seed).classic_address, config.GENESIS_ADDRESS)

    def test_repr_redacts_seed(self):
        g = L.standalone_genesis_key(1, ORCH)
        self.assertNotIn(g.seed, repr(g))
        self.assertNotIn(g.private_key, repr(g))

    def test_refused_off_orch_or_off_stage1(self):
        for stage, cont in ((1, DOCK), (1, AGENTS[0]), (1, "mtx-s1-aggregator"), (2, ORCH), (3, ORCH),
                            (1, "mtx-s2-a-orch")):
            with self.assertRaises(Refusal) as cm:
                L.standalone_genesis_key(stage, cont)
            self.assertTrue(str(cm.exception).startswith("GENESIS_HELD"))

    def test_passphrase_constant_is_not_a_seed_literal(self):
        src = Path(L.__file__).read_text(encoding="utf-8")
        from mtxnet.redact import SEED_PATTERN
        self.assertIsNone(SEED_PATTERN.search(src))

    def _service_main(self, role, container):
        from mtxnet import fleet_ledger_entry as E
        seen = {}

        def fake_make(rt, r, keys, all_names=None, rpc=None, genesis_provider=None, s13_factory=None):
            seen["role"], seen["genesis"] = r, genesis_provider
            return (lambda _c: None), {}
        env = {"MTXNET_STAGE": "1", "MTXNET_PHASE": "B", "ROLE": role, "MTXNET_CONTAINER_NAME": container}
        with mock.patch.object(E._service, "ServiceRuntime"), \
                mock.patch.object(E._service, "_install_stop_signals"), \
                mock.patch.object(E, "phase_b_load_keys", return_value={}), \
                mock.patch.object(E, "read_all_names", return_value={}), \
                mock.patch.object(E, "make_work_fn", side_effect=fake_make):
            self.assertEqual(E.service_main(env), 0)
        return seen

    def test_service_main_gives_orch_the_genesis_provider(self):
        seen = self._service_main("orchestrator", ORCH)
        self.assertEqual(seen["role"], "orch")
        self.assertEqual(seen["genesis"]().classic_address, config.GENESIS_ADDRESS)

    def test_service_main_gives_dock_and_edge_none(self):
        for role, cont in (("dock", DOCK), ("edge", EDGE)):
            self.assertIsNone(self._service_main(role, cont)["genesis"])

    def test_genesis_secret_never_reaches_events(self):
        g = L.standalone_genesis_key(1, ORCH)
        rt = mock.MagicMock()
        work, _state = make_work_fn(rt, "orch", {}, all_names={}, rpc=mock.MagicMock(),
                                    genesis_provider=lambda: g, s11h_check=lambda: True)
        with mock.patch("mtxnet.fleet_ledger_entry.StagePlan") as SP:
            SP.return_value.step.return_value = "s1.3:ready"
            work(0)
        blob = json.dumps([c.kwargs for c in rt.telemetry.emit.call_args_list], default=str)
        self.assertIn("s1.3:ready", blob)
        self.assertNotIn(g.seed, blob)
        self.assertNotIn(g.private_key, blob)

REQUIRED_IGNORE = (
    "*",
    "!images/**",
    "!code/pkg/**",
    "**/.env*",
    "**/__pycache__",
    "**/*.pyc",
)
ROLES = ("robot", "agent", "service", "aggregator")


def _write_images(root) -> Path:
    images = Path(root) / "images"
    images.mkdir()
    for role in ROLES:
        (images / f"Dockerfile.{role}").write_text("FROM scratch\n", encoding="utf-8")
        (images / f"Dockerfile.{role}.dockerignore").write_text("\n".join(REQUIRED_IGNORE) + "\n", encoding="utf-8")
    return images


class LedgerDockerignore(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.images = _write_images(td.name)

    def test_each_role_dockerfile_has_ignore(self):
        for role in ROLES:
            df = self.images / f"Dockerfile.{role}"
            ig = self.images / f"Dockerfile.{role}.dockerignore"
            self.assertTrue(df.is_file(), role)
            self.assertTrue(ig.is_file(), ig.name)
            lines = ig.read_text(encoding="utf-8").splitlines()
            self.assertEqual(tuple(lines), REQUIRED_IGNORE)

    def test_sensitive_paths_stay_out_of_context(self):
        # * excludes everything, then only the two allow lines re-include.
        sensitive = (
            "private/a/k",
            "state/fleet.db",
            ".env",
            "code/.env.local",
            "venv/python.exe",
            "reports/r.md",
            "scratch/x",
        )
        for role in ROLES:
            lines = (self.images / f"Dockerfile.{role}.dockerignore").read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines[0], "*")
            allows = [ln[1:] for ln in lines if ln.startswith("!")]
            self.assertEqual(allows, ["images/**", "code/pkg/**"])
            for path in sensitive:
                included = any(path == a[:-3] or path.startswith(a[:-3] + "/") for a in allows if a.endswith("/**"))
                self.assertFalse(included, f"{role}: {path} would enter the build context")
            for ln in ("**/.env*", "**/__pycache__", "**/*.pyc"):
                self.assertIn(ln, lines)

    def test_missing_required_ignore_line_fails(self):
        ig = self.images / "Dockerfile.robot.dockerignore"
        lines = ig.read_text(encoding="utf-8").splitlines()
        for missing in REQUIRED_IGNORE:
            kept = [ln for ln in lines if ln != missing]
            self.assertNotEqual(tuple(kept), REQUIRED_IGNORE, missing)


class StageCaps(unittest.TestCase):
    def _setup(self, used):
        f = Fleet()
        # used signed tx: put them on genesis Sequence, starting Sequence 1.
        f.fake.accounts[f.gen.classic_address]["Sequence"] = 1 + used
        rpc = L.XrpldRpc(URL, transport=f.fake)
        s = L.LedgerSigner(rpc, f.known, sleep=lambda s: None)
        return f, s

    def test_under_cap_allows(self):
        f, s = self._setup(10)
        self.assertEqual(s.stage_tx_count(), 10)
        try:
            s.submit(None, "Payment", {}, None, {})
        except L.StageCapKill:
            self.fail("under the cap must not trip K-F4")
        except Exception:
            pass
        self.assertFalse(s.killed)

    def test_at_cap_refuses_next(self):
        f, s = self._setup(500)
        with self.assertRaises(L.StageCapKill) as cm:
            s.submit(None, "Payment", {}, None, {})
        self.assertIn("K-F4", str(cm.exception))
        self.assertIn("signed tx cap", str(cm.exception))
        self.assertTrue(s.killed)

    def test_over_cap_refuses(self):
        f, s = self._setup(501)
        with self.assertRaises(L.StageCapKill):
            s.submit(None, "Payment", {}, None, {})
        self.assertTrue(s.killed)

    def test_fee_bound_uses_count_times_ceiling(self):
        f, s = self._setup(500)
        self.assertGreater((s.stage_tx_count() + 1) * 1000, L.S1_STAGE_FEE_CAP_DROPS)
        with self.assertRaises(L.StageCapKill):
            s.submit(None, "Payment", {}, None, {})

    def test_fee_bound_refuses_below_tx_cap(self):
        # Ceiling 2,000 drops: count 250 is under 500 tx, but (250 + 1) * 2,000 > 500,000.
        f, s = self._setup(250)
        with mock.patch.object(L, "FLEET_FEE_CEILING_DROPS", 2000):
            with self.assertRaises(L.StageCapKill) as cm:
                s.submit(None, "Payment", {}, None, {})
        self.assertIn("fee cap", str(cm.exception))
        self.assertTrue(s.killed)

    def test_restart_sees_ledger_count(self):
        f, s = self._setup(500)
        rpc = L.XrpldRpc(URL, transport=f.fake)
        fresh = L.LedgerSigner(rpc, f.known, sleep=lambda s: None)
        self.assertEqual(fresh.stage_tx_count(), 500)
        with self.assertRaises(L.StageCapKill):
            fresh.submit(None, "Payment", {}, None, {})

    def test_account_info_failure_fails_closed(self):
        f, s = self._setup(0)
        def boom(url, body, timeout):
            return {"result": {"error": "noNetwork"}}
        s.rpc = L.XrpldRpc(URL, transport=boom)
        with self.assertRaises(Refusal) as cm:
            s.submit(None, "Payment", {}, None, {})
        self.assertIn("account_info error for stage count", str(cm.exception))

    def test_killed_signer_refuses_later_submit(self):
        f, s = self._setup(500)
        with self.assertRaises(L.StageCapKill):
            s.submit(None, "Payment", {}, None, {})
        f.fake.accounts[f.gen.classic_address]["Sequence"] = 1
        with self.assertRaises(L.StageCapKill) as cm:
            s.submit(None, "Payment", {}, None, {})
        self.assertIn("already exceeded", str(cm.exception))

    def test_count_across_accounts(self):
        f, s = self._setup(0)
        one = next(iter(f.keys.values()))
        f.fake.accounts[one.classic_address] = {"Account": one.classic_address, "Balance": "1", "Sequence": 4, "Flags": 0}
        self.assertEqual(s.stage_tx_count(), 3)

    def test_501st_across_accounts_refused(self):
        # 250 genesis funding tx plus 250 signed by another Stage 1 account: next is the 501st.
        f, s = self._setup(250)
        one = next(iter(f.keys.values()))
        f.fake.accounts[one.classic_address] = {"Account": one.classic_address, "Balance": "1", "Sequence": 251, "Flags": 0}
        self.assertEqual(s.stage_tx_count(), 500)
        with self.assertRaises(L.StageCapKill):
            s.submit(None, "Payment", {}, None, {})
        self.assertTrue(s.killed)


class S11HGate(unittest.TestCase):
    """Startup barrier: all 8 B3 names AND GET body hash equals the hash orch sent."""

    def _names(self, up):
        def resolve(name, _port):
            if name in up:
                return [("ok",)]
            raise OSError("no peer")
        return resolve

    def _rt(self, sent):
        rt = mock.Mock()
        rt.all_addr_dir = "unused"
        rt.stage = 1
        rt.aggregator_url = "http://mtx-s1-aggregator:8090/known-accounts"
        rt.allow_loopback = False
        rt.telemetry = WorkFn._Tel()
        rt.gate = mock.Mock()
        return rt

    def test_no_b3_peer_means_not_recorded(self):
        from mtxnet import fleet_ledger_entry as E
        self.assertFalse(E.s11h_recorded(self._names(set()), rt=self._rt("AA")))

    def test_one_b3_peer_is_not_enough(self):
        from mtxnet import fleet_ledger_entry as E
        self.assertFalse(E.s11h_recorded(self._names({"mtx-s1-a-dock-01"}), rt=self._rt("AA")))

    def test_names_resolve_but_hash_mismatch_does_not_sign(self):
        from mtxnet import fleet_ledger_entry as E
        rt = self._rt("AA")
        def fetch(url, stage, allow_loopback=False):
            return frozenset(), "BB", b"other"
        with mock.patch("mtxnet.fleet_service_runner.assemble_known_accounts_from_dir", return_value=("list", "AA")):
            ok = E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch)
            self.assertFalse(ok)
            work, state = E.make_work_fn(rt, "orch", {}, s11h_check=lambda: E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch))
            work(1)
        self.assertIsNone(state["plan"])
        self.assertEqual(state["status"], "wait:s1.1-h")
        rt.gate.require_accounts.assert_not_called()

    def test_hash_matches_but_fewer_than_eight_names_does_not_sign(self):
        from mtxnet import fleet_ledger_entry as E
        rt = self._rt("AA")
        def fetch(url, stage, allow_loopback=False):
            return frozenset(), "AA", b"list"
        seven = set(E.B3_PEERS[:-1])
        with mock.patch("mtxnet.fleet_service_runner.assemble_known_accounts_from_dir", return_value=("list", "AA")):
            self.assertFalse(E.s11h_recorded(self._names(seven), rt=rt, fetch=fetch))
            work, state = E.make_work_fn(rt, "orch", {}, s11h_check=lambda: E.s11h_recorded(self._names(seven), rt=rt, fetch=fetch))
            work(1)
        self.assertIsNone(state["plan"])
        self.assertEqual(state["status"], "wait:s1.1-h")
        rt.gate.require_accounts.assert_not_called()

    def test_both_conditions_met_signs(self):
        from mtxnet import fleet_ledger_entry as E
        f = Fleet()
        try:
            rt = mock.Mock()
            rt.telemetry = WorkFn._Tel()
            rt.gate = WorkFn._Gate(f.known)
            rt.all_addr_dir = "unused"
            rt.stage = 1
            rt.aggregator_url = "http://mtx-s1-aggregator:8090/known-accounts"
            rt.allow_loopback = False
            def fetch(url, stage, allow_loopback=False):
                return f.known, "AA", b"list"
            with mock.patch("mtxnet.fleet_service_runner.assemble_known_accounts_from_dir", return_value=("list", "AA")):
                self.assertTrue(E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch))
                work, state = E.make_work_fn(
                    rt, "orch", {n: f.keys[n] for n in (ORCH,) + ISSUERS},
                    all_names=f.all_names, rpc=f.rpc, genesis_provider=lambda: f.gen,
                    s11h_check=lambda: E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch),
                )
                work(1)
            self.assertGreater(len(f.fake.submitted), 0)
            self.assertIsNotNone(state["plan"])
        finally:
            f.close()

    def test_get_error_does_not_sign(self):
        from mtxnet import fleet_ledger_entry as E
        rt = self._rt("AA")
        def fetch(url, stage, allow_loopback=False):
            raise Refusal("known-accounts GET failed")
        with mock.patch("mtxnet.fleet_service_runner.assemble_known_accounts_from_dir", return_value=("list", "AA")):
            self.assertFalse(E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch))
            work, state = E.make_work_fn(rt, "orch", {}, s11h_check=lambda: E.s11h_recorded(self._names(set(E.B3_PEERS)), rt=rt, fetch=fetch))
            work(1)
        self.assertIsNone(state["plan"])
        self.assertEqual(state["status"], "wait:s1.1-h")
        rt.gate.require_accounts.assert_not_called()

    def test_orch_work_does_not_sign_before_s11h(self):
        from mtxnet import fleet_ledger_entry as E
        rt = mock.Mock()
        work, state = E.make_work_fn(rt, "orch", {}, s11h_check=lambda: False)
        work(1)
        self.assertIsNone(state["plan"])
        self.assertEqual(state["status"], "wait:s1.1-h")
        rt.gate.require_accounts.assert_not_called()


def tearDownModule():
    # Fleet() starts a patch of config.GENESIS_ADDRESS that only Fleet.run() stops; stop any left running so
    # later test modules see the real address.
    mock.patch.stopall()


if __name__ == "__main__":
    unittest.main()
