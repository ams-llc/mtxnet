"""Stage 1 ledger-path entrypoints for the service, agent, robot and aggregator images (F0D21673 Q1-Q9).

Wraps the pinned runners without editing them: Stages 2-3 fall through to the pinned main(); Stage 1 Phase A
robot writes <robot>.pub alongside the pinned keygen (public key only); Stage 1 Phase B
runs the same runtime with a ledger work_fn, which moves on to the S1.3 relay loop (fleet_s13) once
provisioning is done. The aggregator runs the Q1 ledger_accept ticker and the Q8 relay for stages in
STAGE_CONTAINERS. The robot runs the pinned loop with on_proof sending each proof to its paired agent over
the relay. Container code runs without the host-side checks.
S1.4: Stage 1 roles and robots read the aggregator's stage clock
from the relay inbox; the aggregator runs the clock, the chaos controller and the S1.4 monitor (fleet_s14).
"""
import datetime
import json
import os
import re
import sys
import threading
import uuid
from pathlib import Path

from . import fleet_agent_runner as _agent
from . import fleet_robot_runner as _robot
from . import fleet_service_runner as _service
from .errors import Refusal
from .fleet_aggregator_runner import AGGREGATOR_DEFAULT_PORT, build_aggregator_server
from .fleet_relay import (
    RELAY_TRANSPORT_PREFIX,
    STAGE_CONTAINERS,
    RelayClient,
    build_relay_aggregator_server,
    paired_agent,
)
from .fleet_s13 import CLOSED_PHASES, PubKeyFile, S13Role
from .fleet_s14 import attach_stage1, chaos_enabled_from_env
from .fleet_ledger_runner import (
    STAGE,
    GenesisHeld,
    standalone_genesis_key,
    LedgerAcceptTicker,
    LedgerSigner,
    StagePlan,
    TxFailed,
    XrpldRpc,
    role_of_name,
)
from .fleet_runtime_runner import (
    DEFAULT_ADDR_DIR,
    DEFAULT_ALL_ADDR_DIR,
    DEFAULT_HEALTH_PATH,
    DEFAULT_KEY_DIR,
    _is_dir_readonly,
    check_account_name,
    check_classic_address,
    check_write_set_path,
    phase_b_load_keys,
    write_health_file,
)
from .redact import contains_secret

_ROLE = {"orchestrator": "orch", "dock": "dock", "edge": "edge"}
DEFAULT_ROBOT_ADDR_DIR = "/run/mtxnet/robot-address"
TRANSIENT_PREFIX = "xrpld RPC transport error"
PROVISIONED = frozenset({"s1.3:ready", "s1.2:own_channels_done", "s1.1:done"})
_PUB_RE = re.compile(r"^ED[0-9A-F]{64}$")


def read_all_names(all_addr_dir) -> dict:
    """orch only: name -> classic address from the all-addresses mount (<container>/<name>.addr)."""
    out = {}
    for f in sorted(Path(all_addr_dir).rglob("*.addr")):
        name = f.stem
        role_of_name(name)
        if name in out:
            raise Refusal(f"duplicate .addr for {name}")
        out[name] = check_classic_address(f.read_text(encoding="utf-8").strip())
    return out


def robot_phase_a_write_pub(key_dir, addr_dir, container: str) -> Path:
    """Stage 1 Phase A robot: write <addr_dir>/<container>.pub (public key only)."""
    adir = check_write_set_path(addr_dir, "addr_dir")
    if not adir.is_dir():
        raise Refusal(f"Phase A refused: addr_dir ({adir}) must exist as a directory")
    name = check_account_name(container)
    pub_path = adir / f"{name}.pub"
    if pub_path.exists():
        raise Refusal(f"Phase A refused: pubkey already exists for {name}")
    key = _robot.robot_phase_b_load_proof_key(key_dir, addr_dir, name, require_readonly=False)
    pub = key.public_key.strip().upper()
    if not _PUB_RE.fullmatch(pub):
        raise Refusal(f"Phase A refused: invalid ed25519 public key for {name}")
    if contains_secret(pub, [key.seed, key.private_key]):
        raise Refusal("Phase A refused: secret detected in public key output")
    try:
        pub_path.write_text(pub + "\n", encoding="utf-8")
    except OSError as exc:
        raise Refusal(f"Phase A pubkey write failed for {name}: {exc}") from None
    return pub_path


B3_PEERS = (
    "mtx-s1-a-dock-01", "mtx-s1-a-edge-01",
    "mtx-s1-a-amr-01-robot", "mtx-s1-a-drone-01-robot", "mtx-s1-a-arm-01-robot",
    "mtx-s1-a-amr-01-agent", "mtx-s1-a-drone-01-agent", "mtx-s1-a-arm-01-agent",
)


def s11h_recorded(resolve=None, rt=None, fetch=None) -> bool:
    """True only when all 8 B3 peer names resolve and orch's known-accounts GET matches the body hash orch sent.

    Startup barrier: orch signs and submits
    nothing until all 8 B3 peer names resolve AND its known-accounts GET returns a body whose
    hash matches the body hash orch sent. The sent hash is the SHA-256 of the list text orch
    assembled and POSTed (fleet_service_runner.assemble_known_accounts_from_dir). The GET body
    hash is the verified SHA-256 returned by fetch_known_accounts. Either condition failing,
    or a GET error, means wait. No new mount, endpoint or relay type.
    """
    import socket
    lookup = resolve or socket.getaddrinfo
    for name in B3_PEERS:
        try:
            lookup(name, None)
        except OSError:
            return False
    if rt is None:
        return False
    from .fleet_client_runner import fetch_known_accounts
    from .fleet_service_runner import assemble_known_accounts_from_dir
    try:
        _text, sent = assemble_known_accounts_from_dir(rt.all_addr_dir, rt.stage)
        getter = fetch or fetch_known_accounts
        _accounts, got, _raw = getter(
            rt.aggregator_url, rt.stage, allow_loopback=getattr(rt, "allow_loopback", False)
        )
    except (Refusal, OSError):
        return False
    return isinstance(got, str) and isinstance(sent, str) and got.upper() == sent.upper()


def make_work_fn(rt, role: str, keys: dict, all_names: dict = None, rpc=None, genesis_provider=None,
                 s13_factory=None, s11h_check=None):
    """One plan step per loop cycle. Transport errors retry next cycle; a failed tx or any other
    refusal halts this container's plan (fail closed). GENESIS_HELD keeps cycling with no tx.
    Once the plan reports a PROVISIONED status, s13_factory(plan) builds the S1.3 role, stepped each
    cycle at sim hr = cycle / 60 (the pinned robot clock)."""
    state = {"plan": None, "halted": False, "status": None, "s13": None}

    def emit(event_type, payload, category="ledger", key=None):
        kw = {"category": category, "event_type": event_type, "payload": payload}
        if key is not None:
            kw.update(account=key.classic_address, secrets=(key.seed, key.private_key))
        rt.telemetry.emit(**kw)

    def work(_cycle):
        if state["halted"]:
            return
        if role == "orch":
            if s11h_check is None:
                check = lambda: s11h_recorded(rt=rt)
            else:
                check = s11h_check
            if not check():
                if state["status"] != "wait:s1.1-h":
                    state["status"] = "wait:s1.1-h"
                    emit("s1_plan_status", {"role": role, "status": "wait:s1.1-h"})
                return
        try:
            if state["plan"] is None:
                known = rt.gate.require_accounts()
                r = rpc or XrpldRpc(rt.xrpld_url)
                signer = LedgerSigner(r, known, on_tx=lambda k, rec: emit("tx_result", rec, key=k))
                state["plan"] = StagePlan(role, keys, r, signer, known, all_names=all_names,
                                          genesis_provider=genesis_provider or GenesisHeld())
            if state["s13"] is not None:
                status = state["s13"].step(_cycle / 60.0)
            else:
                status = state["plan"].step()
                if status in PROVISIONED and s13_factory is not None:
                    state["s13"] = s13_factory(state["plan"])
        except TxFailed as exc:
            state["halted"] = True
            emit("s1_tx_failed", {"role": role, "reason": str(exc)[:300]}, category="fault")
            return
        except Refusal as exc:
            msg = str(exc)
            if msg.startswith("GENESIS_HELD"):
                status = "held:genesis"
            elif msg.startswith(TRANSIENT_PREFIX) or msg.startswith(RELAY_TRANSPORT_PREFIX):
                status = "retry:transport"
            else:
                state["halted"] = True
                emit("s1_plan_refused", {"role": role, "reason": msg[:300]}, category="fault")
                return
        if status != state["status"]:
            state["status"] = status
            emit("s1_plan_status", {"role": role, "status": status})

    return work, state


def _common(e):
    return dict(
        stage=int(e.get("MTXNET_STAGE", "0") or 0),
        phase=(e.get("MTXNET_PHASE") or "B").strip().upper(),
        health_path=e.get("MTXNET_HEALTH_PATH") or DEFAULT_HEALTH_PATH,
        max_cycles=int(e["MTXNET_MAX_CYCLES"]) if e.get("MTXNET_MAX_CYCLES") else None,
        interval_s=float(e.get("MTXNET_LOOP_INTERVAL_S") or "1.0"),
    )


# FD-6 categories for S1.3/S1.4 events (D150). Anything else (s13_refused, link events) stays "fault".
S13_CATEGORY = {
    "claim_issued": "money", "claim_accepted": "money",
    "channel_settled": "channel", "channel_funded": "channel", "channel_closed": "channel", "s14_close_done": "channel",
    "revocation_submitted": "identity", "revocation_refused": "identity", "agent_stand_down": "identity",
    "negative_payment": "identity",
    "claim_resent": "money", "claim_resend_skipped": "money",                 # run 12 F-B (B5089174)
    "s14_close_drain": "channel", "s14_claim_after_close": "channel",       # run 12 F-A (CAUSE-run11 E7C87321)
}


def _s13_event_sink(rt):
    def on_event(event_type, payload):
        # Run 12 F-B: S13Role mints the claim_issued event_id ("_event_id") so claim_resent can name it.
        payload = dict(payload)
        eid = payload.pop("_event_id", None)
        rt.telemetry.emit(category=S13_CATEGORY.get(event_type, "fault"), event_type=event_type, payload=payload,
                          event_id=eid)
    return on_event


def service_main(env=None) -> int:
    e = os.environ if env is None else env
    c = _common(e)
    if c["stage"] != STAGE or c["phase"] != "B":
        return _service.main(env)
    try:
        role = (e.get("ROLE") or "").strip().lower()
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or f"mtx-{role}").strip()
        rt = _service.ServiceRuntime(
            stage=c["stage"], operator=(e.get("MTXNET_OPERATOR") or "A").strip(), container=container, role=role,
            xrpld_url=e.get("MTXNET_XRPLD_URL") or "", aggregator_url=e.get("MTXNET_AGGREGATOR_URL") or None,
            key_dir=e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR, addr_dir=e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR,
            all_addr_dir=e.get("MTXNET_ALL_ADDR_DIR") or DEFAULT_ALL_ADDR_DIR,
            telemetry_url=e.get("MTXNET_TELEMETRY_URL") or None, allow_loopback=e.get("MTXNET_ALLOW_LOOPBACK") == "1")
        if role == "orchestrator":
            rt.run_phase_b_assemble_and_post()
        keys = phase_b_load_keys(rt.key_dir, rt.addr_dir, rt.owned_account_names(), require_readonly=True)
        all_names = read_all_names(rt.all_addr_dir) if role == "orchestrator" else None
        genesis = None
        key_provider = None
        if role == "orchestrator":
            def genesis():
                return standalone_genesis_key(c["stage"], container)
            key_provider = PubKeyFile(rt.all_addr_dir, per_robot_subdir=True)
        relay = RelayClient(c["stage"], container, base_url=e.get("MTXNET_RELAY_URL") or None)
        s13_sink = _s13_event_sink(rt)
        work, _state = make_work_fn(
            rt, _ROLE[role], keys, all_names=all_names, genesis_provider=genesis,
            s13_factory=lambda plan: S13Role(
                _ROLE[role], container, plan, relay, key_provider=key_provider, stage=c["stage"], on_event=s13_sink,
                clock=lambda: relay.last_state,
            ),
        )
        stop = threading.Event()
        _service._install_stop_signals(stop)
        rt.run_loop(max_cycles=c["max_cycles"], interval_s=c["interval_s"], stop_event=stop,
                    health_path=c["health_path"], work_fn=work)
    except Refusal as exc:
        print(f"mtxnet-service refused: {exc}", file=sys.stderr)
        return 3
    return 0


def agent_main(env=None) -> int:
    e = os.environ if env is None else env
    c = _common(e)
    if c["stage"] != STAGE or c["phase"] != "B":
        return _agent.main(env)
    try:
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or "mtx-agent").strip()
        robot_addr_dir = check_write_set_path(
            e.get("MTXNET_ROBOT_ADDR_DIR") or DEFAULT_ROBOT_ADDR_DIR, "robot_addr_dir"
        )
        if not robot_addr_dir.is_dir():
            raise Refusal(f"Phase B refused: robot_addr_dir ({robot_addr_dir}) must exist")
        if os.name == "posix" and not _is_dir_readonly(robot_addr_dir):
            raise Refusal("Phase B refused: robot_addr_dir must be mounted read-only")
        rt = _agent.AgentRuntime(
            stage=c["stage"], operator=(e.get("MTXNET_OPERATOR") or "A").strip(), container=container,
            machine_class=(e.get("MACHINE_CLASS") or "").strip().lower(), xrpld_url=e.get("MTXNET_XRPLD_URL") or "",
            aggregator_url=e.get("MTXNET_AGGREGATOR_URL") or None, key_dir=e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR,
            addr_dir=e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR, telemetry_url=e.get("MTXNET_TELEMETRY_URL") or None,
            allow_loopback=e.get("MTXNET_ALLOW_LOOPBACK") == "1")
        keys = phase_b_load_keys(rt.key_dir, rt.addr_dir, [container], require_readonly=True)
        relay = RelayClient(c["stage"], container, base_url=e.get("MTXNET_RELAY_URL") or None)
        key_provider = PubKeyFile(robot_addr_dir, per_robot_subdir=False)
        s13_sink = _s13_event_sink(rt)
        work, _state = make_work_fn(
            rt, "agent", keys,
            s13_factory=lambda plan: S13Role(
                "agent", container, plan, relay, key_provider=key_provider, stage=c["stage"], on_event=s13_sink,
                clock=lambda: relay.last_state,
            ),
        )
        stop = threading.Event()
        _agent._install_stop_signals(stop)
        rt.run_loop(max_cycles=c["max_cycles"], interval_s=c["interval_s"], stop_event=stop,
                    health_path=c["health_path"], work_fn=work)
    except Refusal as exc:
        print(f"mtxnet-agent refused: {exc}", file=sys.stderr)
        return 3
    return 0


def ticker_event_sink(telemetry_store, stage: int, container: str = "mtx-s1-aggregator"):
    def on_event(event_type, payload):
        ev = {"event_id": str(uuid.uuid4()),
              "ts_real_utc": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
              "ts_sim_hr": 0.0, "stage": stage, "operator": "infra", "container": container,
              "machine_class": "aggregator", "account": None, "category": "ledger",
              "event_type": event_type, "payload": payload}
        try:
            telemetry_store.ingest(json.dumps(ev).encode("utf-8"))
        except Refusal as exc:
            print(f"aggregator ticker event refused: {exc}", file=sys.stderr)
    return on_event


def aggregator_main(env=None) -> int:
    e = os.environ if env is None else env
    stage = int(e.get("MTXNET_STAGE", "0") or 0)
    data_dir = e.get("MTXNET_TELEMETRY_DIR", "/data/telemetry")
    host = e.get("MTXNET_AGGREGATOR_BIND") or None
    port = int(e.get("MTXNET_AGGREGATOR_PORT", str(AGGREGATOR_DEFAULT_PORT)))
    try:
        if stage in STAGE_CONTAINERS:
            server = build_relay_aggregator_server(stage, data_dir, host=host, port=port, quiet=False)
            sink = ticker_event_sink(server.telemetry_store, stage, container=f"mtx-s{stage}-aggregator")
            server.relay.on_event = sink
        else:
            server = build_aggregator_server(stage, data_dir, host=host, port=port, quiet=False)
            sink = ticker_event_sink(server.telemetry_store, stage, container=f"mtx-s{stage}-aggregator")
        stop = threading.Event()
        if stage == STAGE and e.get("MTXNET_LEDGER_ACCEPT", "1") != "0":
            ticker = LedgerAcceptTicker(XrpldRpc(), on_event=sink)
            ticker.start(stop)
        if stage == STAGE and stage in STAGE_CONTAINERS:
            # S1.4 batch: stage clock, chaos controller and the S1.4 monitor (5E823420 Q1, Q2).
            monitor = attach_stage1(server, sink, XrpldRpc(), chaos_enabled=chaos_enabled_from_env(e))
            monitor.start(stop)
    except Refusal as exc:
        print(f"aggregator refused: {exc}", file=sys.stderr)
        return 3
    try:
        server.serve_forever()
    finally:
        stop.set()
    return 0


PROOF_RESEND_WINDOW = 4      # earlier proofs still eligible for resend (expiry: older ones are dropped)
PROOF_RESEND_PER_CYCLE = 4   # at most this many proof resends per robot cycle


def robot_phase_b_loop(rt, relay, max_cycles=None, interval_s: float = 1.0, stop_event=None,
                       health_path=DEFAULT_HEALTH_PATH, require_readonly: bool = False) -> int:
    """Stage 1 robot Phase B loop: same cycle as the pinned run_loop, plus bounded proof resend.

    Q11(1): no start message. The proof follows the cycle as before. Earlier proofs are resent
    within the resend window. A lost send is link loss (D147): counted, never fatal.
    """
    ev = stop_event or threading.Event()
    agent = paired_agent(rt.container)
    on_proof = robot_on_proof(rt.stage, rt.container, relay=relay)
    counts = {"proof_resent": 0, "proof_resend_lost": 0}
    completed = []
    robot_phase_b_loop.counts = counts
    cycles = 0
    write_health_file(health_path, rt.stage, "B", rt.container, status="ok", extra={"cycles": 0})
    while not ev.is_set():
        if max_cycles is not None and cycles >= int(max_cycles):
            break
        cycles += 1
        task_id = f"{rt.container}-tick-{cycles}"
        # Q10(2): resend recent completion proofs, byte-for-byte. The robot cannot observe payment
        # (no relay direction reaches it), so it resends on later cycles; the agent and orch refuse a
        # proof whose (robot, task_id) is already paid. Bound: only the last PROOF_RESEND_WINDOW earlier
        # proofs are resent, and at most PROOF_RESEND_PER_CYCLE of them per cycle, oldest first within
        # that window. A proof older than the window expires and is not resent again.
        window = completed[-PROOF_RESEND_WINDOW:] if PROOF_RESEND_WINDOW else []
        for prior in window[:PROOF_RESEND_PER_CYCLE]:  # window is 4, equal to the per-cycle cap
            try:
                relay.send(agent, "proof", prior)
                counts["proof_resent"] += 1
            except Refusal as exc:
                if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                    raise
                counts["proof_resend_lost"] += 1
        proof = rt.run_phase_b_cycle(
            task_id=task_id,
            ts_sim_hr=cycles / 60.0,
            require_readonly=require_readonly,
        )
        on_proof(proof)
        completed.append(proof)
        rt.telemetry.flush()
        write_health_file(health_path, rt.stage, "B", rt.container, status="ok", extra={"cycles": cycles})
        if max_cycles is not None and cycles >= int(max_cycles):
            break
        ev.wait(timeout=max(0.0, float(interval_s)))
    rt.telemetry.flush()
    return cycles

def robot_s13_loop(rt, relay, max_cycles=None, interval_s: float = 1.0, stop_event=None,
                   health_path=DEFAULT_HEALTH_PATH, require_readonly: bool = False) -> int:
    """Stage 1 robot Phase B loop with the aggregator's stage clock (5E823420 Q1, Q2; D158, D159).

    Tasks start only while the clock phase is "running"; before T0 and after the loop end the robot idles.
    Task ids count started tasks (completed or aborted), so every id has one terminal event (gate 5).
    Link loss: a dropped send (the relay answers dropped) is a safe stop: no new task; the last proofs are
    resent each cycle as probes and the robot resumes on the first one delivered. Sensor fault: while the
    clock says so, each task aborts with 0 drops and no proof.
    """
    ev = stop_event or threading.Event()
    agent = paired_agent(rt.container)
    counts = {"tasks": 0, "aborted": 0, "sent": 0, "dropped": 0, "lost": 0, "resent": 0}
    robot_s13_loop.counts = counts
    completed = []
    cycles = 0
    link_down = False
    fault_on = False
    stopped = False

    def emit(event_type, payload, category="fault"):
        rt.telemetry.emit(category=category, event_type=event_type, payload=payload)

    def send(proof):
        """True delivered, False dropped by chaos, None lost in transport."""
        try:
            r = relay.send(agent, "proof", proof)
        except Refusal as exc:
            if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                raise
            counts["lost"] += 1
            return None
        if isinstance(r, dict) and r.get("dropped"):
            counts["dropped"] += 1
            return False
        counts["sent"] += 1
        return True

    write_health_file(health_path, rt.stage, "B", rt.container, status="ok", extra={"cycles": 0})
    while not ev.is_set():
        if max_cycles is not None and cycles >= int(max_cycles):
            break
        cycles += 1
        try:
            relay.poll()
        except Refusal as exc:
            if not str(exc).startswith(RELAY_TRANSPORT_PREFIX):
                raise
            counts["lost"] += 1
        st = getattr(relay, "last_state", None) or {}
        phase = st.get("phase")
        if phase == "running":
            results = []
            for prior in completed[-PROOF_RESEND_WINDOW:][:PROOF_RESEND_PER_CYCLE]:
                results.append(send(prior))
                counts["resent"] += 1
            if link_down and any(r is True for r in results):
                link_down = False
                emit("safe_stop_end", {"reason": "link_restored"})
            elif not link_down and any(r is False for r in results):
                link_down = True
                emit("safe_stop", {"reason": "link_loss"})
            sensor = bool(st.get("sensor_fault"))
            if sensor != fault_on:
                fault_on = sensor
                emit("sensor_fault_detected" if sensor else "sensor_fault_cleared", {})
            if not link_down:
                counts["tasks"] += 1
                task_id = f"{rt.container}-tick-{counts['tasks']}"
                if fault_on:
                    counts["aborted"] += 1
                    emit("task_aborted", {"task_id": task_id, "reason": "sensor_fault", "drops_paid": 0},
                         category="task")
                else:
                    proof = rt.run_phase_b_cycle(task_id=task_id, ts_sim_hr=float(st.get("t_s") or 0) / 60.0,
                                                 require_readonly=require_readonly)
                    completed.append(proof)
                    completed = completed[-PROOF_RESEND_WINDOW:]
                    if send(proof) is False:
                        link_down = True
                        emit("safe_stop", {"reason": "link_loss"})
        elif phase in CLOSED_PHASES and not stopped:
            stopped = True
            emit("robot_stopped", {"tasks": counts["tasks"], "aborted": counts["aborted"], "phase": phase},
                 category="task")
        rt.telemetry.flush()
        write_health_file(health_path, rt.stage, "B", rt.container, status="ok",
                          extra={"cycles": cycles, "tasks": counts["tasks"]})
        if max_cycles is not None and cycles >= int(max_cycles):
            break
        ev.wait(timeout=max(0.0, float(interval_s)))
    rt.telemetry.flush()
    return cycles


def robot_on_proof(stage: int, container: str, relay=None, on_error=None):
    """Send each proof to the robot's paired agent. A lost send is link loss (D147): counted, never fatal."""
    client = relay or RelayClient(stage, container)
    agent = paired_agent(container)
    counts = {"sent": 0, "lost": 0}

    def on_proof(proof):
        try:
            client.send(agent, "proof", proof)
            counts["sent"] += 1
        except Refusal as exc:
            counts["lost"] += 1
            if on_error is not None:
                on_error(str(exc))
    on_proof.counts = counts
    return on_proof


def robot_main(env=None) -> int:
    e = os.environ if env is None else env
    c = _common(e)
    if c["stage"] != STAGE or c["phase"] not in ("A", "B"):
        return _robot.main(env)
    try:
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or "mtx-robot").strip()
        rt = _robot.RobotRuntime(
            stage=c["stage"], operator=(e.get("MTXNET_OPERATOR") or "A").strip(), container=container,
            machine_class=(e.get("MACHINE_CLASS") or "").strip().lower(),
            key_dir=e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR, addr_dir=e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR,
            telemetry_url=e.get("MTXNET_TELEMETRY_URL") or None, allow_loopback=e.get("MTXNET_ALLOW_LOOPBACK") == "1",
            env=e)
        if c["phase"] == "A":
            rt.run_phase_a()
            robot_phase_a_write_pub(rt.key_dir, rt.addr_dir, container)
            rt.telemetry.flush()
            write_health_file(c["health_path"], c["stage"], "A", container, status="ok")
            return 0
        relay = RelayClient(c["stage"], container, base_url=e.get("MTXNET_RELAY_URL") or None)
        stop = threading.Event()
        _robot._install_stop_signals(stop)
        robot_s13_loop(rt, relay, max_cycles=c["max_cycles"], interval_s=c["interval_s"], stop_event=stop,
                       health_path=c["health_path"], require_readonly=(os.name == "posix"))
    except Refusal as exc:
        print(f"mtxnet-robot refused: {exc}", file=sys.stderr)
        return 3
    return 0
