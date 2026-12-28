"""Q8 relay tests: the aggregator relay for off-ledger messages between Stage 1 containers."""
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from mtxnet.errors import Refusal
from mtxnet import fleet_relay as fr

R1 = "mtx-s1-a-amr-01-robot"
R2 = "mtx-s1-a-drone-01-robot"
A1 = "mtx-s1-a-amr-01-agent"
A2 = "mtx-s1-a-drone-01-agent"
ORCH = "mtx-s1-a-orch"
DOCK = "mtx-s1-a-dock-01"
EDGE = "mtx-s1-a-edge-01"


def raw(frm, to, msg_type="proof", body=None, v=1):
    return json.dumps({
        "v": v, "type": msg_type, "from": frm, "to": to,
        "body": {"x": 1} if body is None else body,
    }).encode("utf-8")


def http_req(url, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return exc.code, json.loads(body) if body.startswith("{") else {"raw": body}


class RouteTests(unittest.TestCase):
    def test_stage_containers(self):
        self.assertEqual(len(fr.stage_containers(1)), 9)
        with self.assertRaises(Refusal):
            fr.stage_containers(2)

    def test_allowed_pairs(self):
        for s, r in [(R1, A1), (A1, ORCH), (ORCH, A1), (A1, DOCK), (A1, EDGE)]:
            fr.check_pair(1, s, r)

    def test_disallowed_pairs_400(self):
        for s, r in [
            (R1, A2), (R1, ORCH), (R1, DOCK), (ORCH, DOCK), (DOCK, A1),
            (EDGE, A1), (A1, A2), (A1, R1), (ORCH, R1), (DOCK, EDGE),
        ]:
            with self.assertRaises(fr.RelayError, msg=f"{s}->{r}") as cm:
                fr.check_pair(1, s, r)
            self.assertEqual(cm.exception.status, 400)

    def test_unknown_or_other_stage_404(self):
        for s, r in [("mtx-s1-b-orch", A1), (A1, "mtx-s2-a-dock-01"), ("bogus", A1), (R1, "bogus")]:
            with self.assertRaises(fr.RelayError, msg=f"{s}->{r}") as cm:
                fr.check_pair(1, s, r)
            self.assertEqual(cm.exception.status, 404)

    def test_paired_helpers(self):
        self.assertEqual(fr.paired_agent(R1), A1)
        self.assertEqual(fr.paired_robot(A1), R1)
        with self.assertRaises(Refusal):
            fr.paired_agent(A1)
        with self.assertRaises(Refusal):
            fr.paired_robot(R1)


class StoreTests(unittest.TestCase):
    def test_post_and_drain_on_read_fifo(self):
        events = []
        st = fr.RelayStore(1, on_event=lambda t, p: events.append((t, p)))
        r1 = st.post(raw(R1, A1, "proof", {"n": 1}))
        r2 = st.post(raw(R1, A1, "proof", {"n": 2}))
        self.assertEqual(r1, {"status": "accepted", "seq": 1})
        self.assertEqual(r2, {"status": "accepted", "seq": 2})
        self.assertEqual(st.inbox(ORCH)["messages"], [])
        got = st.inbox(A1)
        self.assertEqual(got["for"], A1)
        self.assertEqual([m["msg"]["body"]["n"] for m in got["messages"]], [1, 2])
        self.assertEqual([m["seq"] for m in got["messages"]], [1, 2])
        # Drain on read: second poll is empty
        self.assertEqual(st.inbox(A1)["messages"], [])
        self.assertEqual(st.counts["delivered"], 2)
        # Q8 section 8 log shape
        self.assertEqual(len(events), 2)
        self.assertEqual(set(events[0][1]), {"type", "from", "to", "seq", "status", "reason"})

    def test_secret_refused_400_and_counted(self):
        events = []
        st = fr.RelayStore(1, on_event=lambda t, p: events.append((t, p)))
        secret = "s" + "n" * 28
        with self.assertRaises(fr.RelayError) as cm:
            st.post(raw(R1, A1, body={"note": secret}))
        self.assertEqual(cm.exception.status, 400)
        self.assertEqual(st.counts["secret_hits"], 1)
        self.assertEqual(st.inbox(A1)["messages"], [])
        self.assertNotIn(secret, json.dumps(events))

    def test_bad_shapes_400_and_size_413(self):
        st = fr.RelayStore(1)
        bad_400 = [
            b"", b"\xff", b"not json", json.dumps([1]).encode(),
            json.dumps({"v": 1, "type": "proof", "from": R1, "to": A1}).encode(),
            raw(R1, A1, v=2), raw(R1, A1, v=True),
            raw(R1, A1, msg_type="payment"), raw(R1, A1, body={}), raw(R1, A1, body=[]),
            raw(R1, ORCH),
        ]
        for b in bad_400:
            with self.assertRaises(fr.RelayError, msg=repr(b[:40])) as cm:
                st.post(b)
            self.assertEqual(cm.exception.status, 400)
        with self.assertRaises(fr.RelayError) as cm:
            st.post(b"x" * (fr.MAX_MSG_BYTES + 1))
        self.assertEqual(cm.exception.status, 413)
        self.assertEqual(st.counts["accepted"], 0)

    def test_queue_cap_429(self):
        st = fr.RelayStore(1, queue_cap=2)
        st.post(raw(R1, A1, body={"n": 1}))
        st.post(raw(R1, A1, body={"n": 2}))
        with self.assertRaises(fr.RelayError) as cm:
            st.post(raw(R1, A1, body={"n": 3}))
        self.assertEqual(cm.exception.status, 429)
        # Drain frees queue
        self.assertEqual(len(st.inbox(A1)["messages"]), 2)
        self.assertEqual(st.post(raw(R1, A1, body={"n": 4}))["status"], "accepted")

    def test_inbox_bad_for_400(self):
        st = fr.RelayStore(1)
        for bad in (None, "", "mtx-s2-a-orch", "unknown"):
            with self.assertRaises(fr.RelayError) as cm:
                st.inbox(bad)
            self.assertEqual(cm.exception.status, 400)


class AcceptStampTests(unittest.TestCase):
    """Relay accept clock (C1/C2)."""

    def raw(self, frm, to):
        return json.dumps({"v": 1, "type": "proof", "from": frm, "to": to, "body": {"k": 1}}).encode()

    def test_dropped_never_stamped_accepted_stamped_once(self):
        robot = "mtx-s1-a-arm-01-robot"
        agent = fr.paired_agent(robot)
        clk = [5.0]
        drop = [True]
        st = fr.RelayStore(1, drop_fn=lambda m: "link_loss" if drop[0] else None, accept_clock=lambda: clk[0])
        self.assertTrue(st.post(self.raw(robot, agent))["dropped"])
        self.assertEqual(st.inbox(agent)["messages"], [])
        drop[0] = False
        clk[0] = 6.25
        st.post(self.raw(robot, agent))
        clk[0] = 30.0
        res = st.inbox(agent)
        self.assertEqual([i["t_s"] for i in res["messages"]], [6.25])
        self.assertEqual([m["accept_t_s"] for m in fr.inbox_messages(res, agent)], [6.25])

    def test_no_clock_no_stamp_and_bad_stamps_ignored(self):
        robot = "mtx-s1-a-arm-01-robot"
        agent = fr.paired_agent(robot)
        st = fr.RelayStore(1, accept_clock=lambda: None)
        st.post(self.raw(robot, agent))
        res = st.inbox(agent)
        self.assertNotIn("t_s", res["messages"][0])
        bad = {"messages": [{"seq": 1, "t_s": True, "msg": {"to": agent}}, {"seq": 2, "t_s": "7", "msg": {"to": agent}},
                            {"seq": 3, "t_s": 1.0, "msg": {"to": "someone-else"}}]}
        self.assertEqual([("accept_t_s" in m) for m in fr.inbox_messages(bad, agent)], [False, False])


class ChaosTests(unittest.TestCase):
    def test_link_loss_drops_robot_agent_pair_only(self):
        events = []
        ch = fr.ChaosDrops()
        st = fr.RelayStore(1, drop_fn=ch, on_event=lambda t, p: events.append((t, p)))
        ch.set_link_loss(R1, True)
        res = st.post(raw(R1, A1, "proof", {"n": 1}))
        self.assertEqual(res, {"status": "accepted", "dropped": True})
        # Other routes unaffected
        st.post(raw(A1, ORCH, "proof", {"n": 2}))
        st.post(raw(R2, A2, "proof", {"n": 3}))
        self.assertEqual(st.inbox(A1)["messages"], [])
        self.assertEqual(len(st.inbox(ORCH)["messages"]), 1)
        self.assertEqual(len(st.inbox(A2)["messages"]), 1)
        self.assertEqual(st.counts["dropped"], 1)
        self.assertEqual(events[0][1]["reason"], "link_loss")
        ch.set_link_loss(R1, False)
        st.post(raw(R1, A1, "proof", {"n": 4}))
        self.assertEqual(len(st.inbox(A1)["messages"]), 1)
        with self.assertRaises(Refusal):
            ch.set_link_loss(A1, True)

    def test_dock_outage(self):
        ch = fr.ChaosDrops()
        st = fr.RelayStore(1, drop_fn=ch)
        ch.set_dock_outage(DOCK, True)
        res = st.post(raw(A1, DOCK, "claim", {"n": 1}))
        self.assertEqual(res, {"status": "accepted", "dropped": True})
        st.post(raw(A1, EDGE, "claim", {"n": 2}))
        self.assertEqual(st.inbox(DOCK)["messages"], [])
        self.assertEqual(len(st.inbox(EDGE)["messages"]), 1)
        with self.assertRaises(Refusal):
            ch.set_dock_outage(EDGE, True)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = fr.build_relay_aggregator_server(1, self.tmp.name, host="127.0.0.1", port=0, allow_loopback=True)
        self.t = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.t.start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close(); self.t.join(5); self.tmp.cleanup()

    def test_round_trip_and_pinned_paths_kept(self):
        robot = fr.RelayClient(1, R1, base_url=self.url)
        agent = fr.RelayClient(1, A1, base_url=self.url)
        res = robot.send(A1, "proof", {"task_id": "t1"})
        self.assertEqual(res["status"], "accepted")
        self.assertEqual(res["seq"], 1)
        got = agent.poll()
        self.assertEqual([m["body"]["task_id"] for m in got], ["t1"])
        self.assertEqual(agent.poll(), [])
        st, _ = http_req(self.url + "/health")
        self.assertEqual(st, 200)

    def test_http_status_codes(self):
        # 405 on wrong methods
        self.assertEqual(http_req(self.url + "/msg", method="GET")[0], 405)
        self.assertEqual(http_req(self.url + "/inbox?for=" + A1, method="POST", data=b"{}")[0], 405)
        self.assertEqual(http_req(self.url + "/msg", method="PUT", data=b"{}")[0], 405)
        self.assertEqual(http_req(self.url + "/inbox?for=" + A1, method="DELETE")[0], 405)
        # 400 on missing for
        self.assertEqual(http_req(self.url + "/inbox", method="GET")[0], 400)
        # 404 on non-stage container
        self.assertEqual(http_req(self.url + "/msg", method="POST", data=raw("mtx-s2-a-orch", A1))[0], 404)
        # 400 on disallowed pair
        self.assertEqual(http_req(self.url + "/msg", method="POST", data=raw(R1, ORCH))[0], 400)
        # 413 on oversize
        self.assertEqual(http_req(self.url + "/msg", method="POST", data=b"a" * (fr.MAX_MSG_BYTES + 1))[0], 413)
        # 400 on secret
        self.assertEqual(http_req(self.url + "/msg", method="POST", data=raw(R1, A1, body={"k": "s" + "n" * 28}))[0], 400)
        self.assertEqual(self.srv.relay.counts["secret_hits"], 1)

    def test_429_is_transport_error(self):
        self.srv.relay.queue_cap = 1
        robot = fr.RelayClient(1, R1, base_url=self.url)
        robot.send(A1, "proof", {"n": 1})
        with self.assertRaisesRegex(Refusal, fr.RELAY_TRANSPORT_PREFIX):
            robot.send(A1, "proof", {"n": 2})

    def test_chaos_attached(self):
        self.srv.chaos.set_link_loss(R1, True)
        res = fr.RelayClient(1, R1, base_url=self.url).send(A1, "proof", {"x": 1})
        self.assertTrue(res.get("dropped"))
        self.assertEqual(fr.RelayClient(1, A1, base_url=self.url).poll(), [])
        self.assertEqual(self.srv.relay.counts["dropped"], 1)

    def test_transport_error_is_refusal(self):
        c = fr.RelayClient(1, R1, base_url="http://127.0.0.1:1", timeout_s=1)
        with self.assertRaisesRegex(Refusal, fr.RELAY_TRANSPORT_PREFIX):
            c.send(A1, "proof", {"x": 1})


if __name__ == "__main__":
    unittest.main()
