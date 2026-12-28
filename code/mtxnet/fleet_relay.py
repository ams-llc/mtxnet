r"""Aggregator relay for off-ledger messages between Stage 1 containers (spec Q8).

POST /msg {"v": 1, "type": "claim"|"proof"|"topup", "from", "to", "body"} queues one message for "to".
GET /inbox?for=<container> returns and removes that container's queue (drain on read, Q8 section 6).
Same server and port as the pinned aggregator (8090, unpublished): no service, port or mount is added.
The relay is untrusted: it checks shape, names, direction, size and secrets only; every receiver verifies
every signature. Chaos drops happen at acceptance (Q8 section 7). Logs carry type, from, to, seq, status and
drop reason only (Q8 section 8). Only the Stage 1 container set is built here; Stages 2-3 have no relay yet.
S1.4: when the aggregator sets state_fn, each GET /inbox response
also carries "stage_clock" (the stage clock and chaos state for that container). No new endpoint or type.
"""
import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request

from .errors import Refusal
from .fleet_aggregator_runner import AGGREGATOR_DEFAULT_PORT, build_aggregator_server
from .fleet_runtime_runner import _direct_opener
from .redact import contains_secret, scrub

MSG_PATH = "/msg"
INBOX_PATH = "/inbox"
VERSION = 1
TYPES = frozenset({"claim", "proof", "topup"})
MSG_FIELDS = frozenset({"v", "type", "from", "to", "body"})
MAX_MSG_BYTES = 8_192          # Q8 section 6
QUEUE_CAP = 256                # Q8 section 6, per receiver
RELAY_TRANSPORT_PREFIX = "relay transport error"
_NAME_RE = re.compile(r"^mtx-s([123])-([ab])-(?:(amr|drone|arm)-(\d{2})-(robot|agent)|(orch)|(dock|edge)-(\d{2}))$")

# Compose service names (Q8 section 3).
STAGE_CONTAINERS = {
    1: frozenset({
        "mtx-s1-a-orch", "mtx-s1-a-dock-01", "mtx-s1-a-edge-01",
        "mtx-s1-a-amr-01-robot", "mtx-s1-a-drone-01-robot", "mtx-s1-a-arm-01-robot",
        "mtx-s1-a-amr-01-agent", "mtx-s1-a-drone-01-agent", "mtx-s1-a-arm-01-agent",
    }),
}

# Allowed directions: robot -> its agent, agent -> orch, orch -> agent, agent -> dock or edge. Nothing else.
ROUTES = frozenset({("robot", "agent"), ("agent", "orch"), ("orch", "agent"), ("agent", "dock"), ("agent", "edge")})


class RelayError(Refusal):
    """A refusal that carries the Q8 HTTP status."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def parse_container(name):
    """-> (stage, operator, role, unit). role is robot, agent, orch, dock or edge; unit pairs a robot with its agent."""
    if not isinstance(name, str):
        raise Refusal("relay refused: container name must be a string")
    m = _NAME_RE.fullmatch(name)
    if not m:
        raise Refusal(f"relay refused: unknown container name {name[:64]!r}")
    stage, op = int(m.group(1)), m.group(2)
    if m.group(5):
        return stage, op, m.group(5), f"{m.group(3)}-{m.group(4)}"
    if m.group(6):
        return stage, op, "orch", None
    return stage, op, m.group(7), f"{m.group(7)}-{m.group(8)}"


def stage_containers(stage: int) -> frozenset:
    if stage not in STAGE_CONTAINERS:
        raise Refusal(f"relay refused: no container set for stage {stage!r}")
    return STAGE_CONTAINERS[stage]


def is_stage_container(stage: int, name) -> bool:
    return isinstance(name, str) and name in stage_containers(stage)


def check_pair(stage: int, sender, recipient):
    """404 for a name outside the running stage, 400 for a pair outside the four directions."""
    for n in (sender, recipient):
        if not is_stage_container(stage, n):
            raise RelayError(404, "relay refused: from/to is not a container of the running stage")
    _s, s_op, s_role, s_unit = parse_container(sender)
    _r, r_op, r_role, r_unit = parse_container(recipient)
    if (s_role, r_role) not in ROUTES:
        raise RelayError(400, f"relay refused: {s_role} -> {r_role} is not one of the four directions")
    if s_op != r_op:
        raise RelayError(400, "relay refused: from and to are not the same operator")
    if s_role == "robot" and s_unit != r_unit:
        raise RelayError(400, "relay refused: a robot sends only to its paired agent")
    return s_role, r_role


def paired_agent(robot: str) -> str:
    if parse_container(robot)[2] != "robot":
        raise Refusal(f"relay refused: {robot[:64]!r} is not a robot")
    return robot[: -len("robot")] + "agent"


def paired_robot(agent: str) -> str:
    if parse_container(agent)[2] != "agent":
        raise Refusal(f"relay refused: {agent[:64]!r} is not an agent")
    return agent[: -len("agent")] + "robot"


class ChaosDrops:
    """Chaos controller hook in the aggregator (D147, D271). Link loss (D158): messages between the robot and its
    agent, both directions. Dock outage (D160): messages from agents to that dock."""

    def __init__(self):
        self._lock = threading.Lock()
        self._link_loss = set()
        self._dock_outage = set()

    def set_link_loss(self, robot: str, on: bool):
        paired_agent(robot)
        with self._lock:
            (self._link_loss.add if on else self._link_loss.discard)(robot)

    def set_dock_outage(self, dock: str, on: bool):
        if parse_container(dock)[2] != "dock":
            raise Refusal(f"chaos refused: {dock[:64]!r} is not a dock")
        with self._lock:
            (self._dock_outage.add if on else self._dock_outage.discard)(dock)

    def __call__(self, msg: dict):
        frm, to = msg["from"], msg["to"]
        with self._lock:
            for robot in self._link_loss:
                if {frm, to} == {robot, paired_agent(robot)}:
                    return "link_loss"
            if to in self._dock_outage and parse_container(frm)[2] == "agent":
                return "dock_outage"
        return None


def _stamp(t):
    """A stage-clock reading as a rounded float, or None (before T0, or no clock)."""
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        return None
    return round(float(t), 3)


def inbox_messages(res, container) -> list:
    """Messages of one GET /inbox result addressed to container, each with its relay seq and, when the relay
    stamped it at accept, accept_t_s (RULING 89B51589 s1). Never trusts what it reads."""
    out = []
    for item in (res.get("messages") if isinstance(res, dict) else None) or []:
        m = item.get("msg") if isinstance(item, dict) else None
        if isinstance(m, dict) and m.get("to") == container:
            d = dict(m, seq=item.get("seq"))
            t = _stamp(item.get("t_s"))
            if t is not None:
                d["accept_t_s"] = t
            out.append(d)
    return out


class RelayStore:
    def __init__(self, stage: int, drop_fn=None, queue_cap: int = QUEUE_CAP, on_event=None, state_fn=None,
                 accept_clock=None):
        stage_containers(stage)
        self.stage = stage
        self.drop_fn = drop_fn
        self.state_fn = state_fn
        # accept_clock() -> aggregator stage-clock seconds or None. Each
        # accepted item carries it as "t_s" (C1: a dropped message is never stamped; C2: set once, at accept).
        self.accept_clock = accept_clock
        self.queue_cap = queue_cap
        self.on_event = on_event
        self._lock = threading.Lock()
        self._queues = {}
        self._seq = 0
        self.counts = {"accepted": 0, "dropped": 0, "refused": 0, "secret_hits": 0, "delivered": 0}

    def _log(self, msg, status, seq=None, reason=None):
        """Q8 section 8: type, from, to, seq, status and drop/refusal reason only. Unchecked values are not logged."""
        if self.on_event is None:
            return
        m = msg if isinstance(msg, dict) else {}
        ok_name = lambda n: n if is_stage_container(self.stage, n) else None  # noqa: E731
        self.on_event("relay_msg", {"type": m.get("type") if m.get("type") in TYPES else None,
                                    "from": ok_name(m.get("from")), "to": ok_name(m.get("to")),
                                    "seq": seq, "status": status, "reason": reason})

    def _refuse(self, status, text, msg=None, secret=False):
        with self._lock:
            self.counts["refused"] += 1
            if secret:
                self.counts["secret_hits"] += 1
        self._log(msg, f"refused:{status}", reason="secret" if secret else text[:120])
        raise RelayError(status, text)

    def post(self, raw) -> dict:
        if not isinstance(raw, (bytes, bytearray)) or not raw:
            self._refuse(400, "relay refused: empty body")
        if len(raw) > MAX_MSG_BYTES:
            self._refuse(413, f"relay refused: body above {MAX_MSG_BYTES} bytes")
        try:
            text = bytes(raw).decode("utf-8")
            msg = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._refuse(400, "relay refused: malformed JSON")
        if contains_secret(text, ()):
            self._refuse(400, "relay refused: secret-shaped body (D279, K-F1)", msg, secret=True)
        if not isinstance(msg, dict) or set(msg) != MSG_FIELDS:
            self._refuse(400, "relay refused: fields must be exactly v, type, from, to, body", msg)
        if msg["v"] != VERSION or isinstance(msg["v"], bool):
            self._refuse(400, "relay refused: v must be 1", msg)
        if msg["type"] not in TYPES:
            self._refuse(400, "relay refused: unknown type", msg)
        if not isinstance(msg["body"], dict) or not msg["body"]:
            self._refuse(400, "relay refused: body must be a non-empty object", msg)
        try:
            check_pair(self.stage, msg["from"], msg["to"])
        except RelayError as exc:
            self._refuse(exc.status, str(exc), msg)
        reason = self.drop_fn(msg) if self.drop_fn else None
        if reason:
            with self._lock:
                self.counts["dropped"] += 1
            self._log(msg, "dropped", reason=reason)
            return {"status": "accepted", "dropped": True}
        stamp = _stamp(self.accept_clock() if self.accept_clock is not None else None)
        with self._lock:
            q = self._queues.setdefault(msg["to"], [])
            full = len(q) >= self.queue_cap
            if not full:
                self._seq += 1
                seq = self._seq
                item = {"seq": seq, "msg": msg}
                if stamp is not None:
                    item["t_s"] = stamp
                q.append(item)
                self.counts["accepted"] += 1
        if full:
            self._refuse(429, "relay refused: receiver queue full", msg)
        self._log(msg, "accepted", seq=seq)
        return {"status": "accepted", "seq": seq}

    def inbox(self, for_name) -> dict:
        if not is_stage_container(self.stage, for_name):
            raise RelayError(400, "relay refused: for is missing or not a container of the running stage")
        with self._lock:
            out = self._queues.pop(for_name, [])
            self.counts["delivered"] += len(out)
        res = {"for": for_name, "messages": out}
        if self.state_fn is not None:
            res["stage_clock"] = self.state_fn(for_name)
        return res


def _relay_handler(base_cls, relay: RelayStore):
    class RelayHandler(base_cls):
        def _relay_path(self):
            p = urllib.parse.urlsplit(self.path).path
            return p if p in (MSG_PATH, INBOX_PATH) else None

        def _refused(self, exc):
            self._send_json(getattr(exc, "status", 400), {"error": scrub(str(exc), ())})

        def do_POST(self):
            p = self._relay_path()
            if p is None:
                return super().do_POST()
            if p == INBOX_PATH:
                self._drain_body()
                return self._send_json(405, {"error": "method not allowed"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_MSG_BYTES:
                self.rfile.read(min(n, MAX_MSG_BYTES + 1))
                return self._refused(RelayError(413, f"relay refused: body above {MAX_MSG_BYTES} bytes"))
            body = self.rfile.read(n) if n > 0 else b""
            try:
                res = relay.post(body)
            except Refusal as exc:
                return self._refused(exc)
            self._send_json(202, res)

        def do_GET(self):
            p = self._relay_path()
            if p is None:
                return super().do_GET()
            if p == MSG_PATH:
                return self._send_json(405, {"error": "method not allowed"})
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            try:
                res = relay.inbox(q.get("for", [None])[0])
            except Refusal as exc:
                return self._refused(exc)
            self._send_json(200, res)

        def _drain_body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 0:
                self.rfile.read(min(n, MAX_MSG_BYTES + 1))

        def do_PUT(self):
            if self._relay_path() is None:
                return super().do_PUT()
            self._drain_body()
            self._send_json(405, {"error": "method not allowed"})

        def do_DELETE(self):
            if self._relay_path() is None:
                return super().do_DELETE()
            self._send_json(405, {"error": "method not allowed"})

    return RelayHandler


def build_relay_aggregator_server(stage: int, data_dir, host=None, port: int = AGGREGATOR_DEFAULT_PORT,
                                  quiet: bool = True, allow_loopback: bool = False, on_event=None):
    """The pinned aggregator server plus POST /msg and GET /inbox on the same socket."""
    stage_containers(stage)
    server = build_aggregator_server(stage, data_dir, host=host, port=port, quiet=quiet, allow_loopback=allow_loopback)
    server.chaos = ChaosDrops()
    server.relay = RelayStore(stage, drop_fn=server.chaos, on_event=on_event)
    server.RequestHandlerClass = _relay_handler(server.RequestHandlerClass, server.relay)
    return server


def relay_base_url(stage: int) -> str:
    return f"http://mtx-s{stage}-aggregator:{AGGREGATOR_DEFAULT_PORT}"


class RelayClient:
    """One container's sender and inbox reader. Never trusts what it reads. A 429 or a network fault is
    transient (RELAY_TRANSPORT_PREFIX): the caller retries next cycle."""

    def __init__(self, stage: int, container: str, base_url: str = None, timeout_s: float = 5.0, opener=None):
        if not is_stage_container(stage, container):
            raise Refusal(f"relay refused: {container[:64]!r} is not a container of stage {stage}")
        self.stage, self.container = stage, container
        self.base_url = (base_url or relay_base_url(stage)).rstrip("/")
        self.timeout_s = timeout_s
        self._opener = opener or _direct_opener()
        self.last_state = None   # "stage_clock" from the last good GET /inbox, or None

    def _open(self, req):
        try:
            with self._opener.open(req, timeout=self.timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                raise Refusal(f"{RELAY_TRANSPORT_PREFIX}: HTTP 429 queue full") from None
            raise Refusal(f"relay refused: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise Refusal(f"{RELAY_TRANSPORT_PREFIX}: {type(exc).__name__}") from None

    def send(self, to: str, msg_type: str, body: dict) -> dict:
        check_pair(self.stage, self.container, to)
        if msg_type not in TYPES:
            raise Refusal(f"relay refused: unknown type {msg_type!r}")
        data = json.dumps({"v": VERSION, "type": msg_type, "from": self.container, "to": to, "body": body},
                          sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(data) > MAX_MSG_BYTES:
            raise Refusal(f"relay refused: message above {MAX_MSG_BYTES} bytes")
        req = urllib.request.Request(self.base_url + MSG_PATH, data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        return self._open(req)

    def poll(self) -> list:
        q = urllib.parse.urlencode({"for": self.container})
        res = self._open(urllib.request.Request(f"{self.base_url}{INBOX_PATH}?{q}", method="GET"))
        st = res.get("stage_clock") if isinstance(res, dict) else None
        self.last_state = st if isinstance(st, dict) else None
        return inbox_messages(res, self.container)
