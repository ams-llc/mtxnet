"""Fleet agent container runtime.

Signing container: fetches and verifies known-accounts via KnownAccountsGate before any signing.
Container code runs without the host-side checks, which run on the host before the containers start.
"""
import os
import signal
import sys
import threading

from .config import FLEET_MAX_PAYMENT_DROPS, FLEET_STAGE_ENDPOINTS
from .errors import Refusal
from .fleet_client_runner import KnownAccountsGate, aggregator_url_for_stage
from .fleet_runtime_runner import (
    DEFAULT_ADDR_DIR,
    DEFAULT_HEALTH_PATH,
    DEFAULT_KEY_DIR,
    TelemetryClient,
    check_stage,
    phase_a_generate_keys,
    phase_b_load_keys,
    sign_and_submit_payment_tx,
    verify_completion_proof,
    write_health_file,
)
from .txguards import normalize_url

VALID_AGENT_CLASSES = ("amr", "drone", "arm")


def check_fleet_xrpld_url(url: str, stage: int) -> str:
    stage = check_stage(stage)
    if not isinstance(url, str) or not url.strip():
        raise Refusal("agent runtime refused: empty XRPLD URL")
    u = normalize_url(url)
    if u not in FLEET_STAGE_ENDPOINTS[stage]:
        raise Refusal(f"agent runtime refused: XRPLD URL {url!r} not allowed for stage {stage}")
    return u


class AgentRuntime:
    """Agent brain runtime: Phase A keygen, Phase B known-accounts fetch, proof verify, payment submit, loop."""

    def __init__(
        self,
        stage: int,
        operator: str,
        container: str,
        machine_class: str,
        xrpld_url: str,
        aggregator_url: str = None,
        key_dir=DEFAULT_KEY_DIR,
        addr_dir=DEFAULT_ADDR_DIR,
        telemetry_url: str = None,
        allow_loopback: bool = False,
    ):
        self.stage = check_stage(stage)
        if machine_class not in VALID_AGENT_CLASSES:
            raise Refusal(f"agent runtime refused: invalid machine_class {machine_class!r}")
        self.xrpld_url = check_fleet_xrpld_url(xrpld_url, self.stage)
        self.operator = operator
        self.container = container
        self.machine_class = machine_class
        self.aggregator_url = aggregator_url or aggregator_url_for_stage(self.stage)
        self.key_dir = key_dir
        self.addr_dir = addr_dir
        self.allow_loopback = allow_loopback
        self.gate = KnownAccountsGate(self.stage)
        self.telemetry = TelemetryClient(
            stage=self.stage,
            operator=self.operator,
            container=self.container,
            machine_class=self.machine_class,
            url=telemetry_url,
            allow_loopback=allow_loopback,
        )

    def run_phase_a(self) -> str:
        addrs = phase_a_generate_keys(self.key_dir, self.addr_dir, [self.container], self.stage)
        addr = addrs[self.container]
        self.telemetry.emit(
            category="identity",
            event_type="phase_a_key_generated",
            payload={"account_name": self.container, "classic_address": addr},
            account=addr,
        )
        return addr

    def load_known_accounts(self):
        accounts, digest = self.gate.load(self.aggregator_url, allow_loopback=self.allow_loopback)
        self.telemetry.emit(
            category="identity",
            event_type="known_accounts_loaded",
            payload={"count": len(accounts), "sha256": digest},
        )
        return accounts, digest

    def verify_proof_and_prepare_claim(
        self,
        proof: dict,
        robot_public_key: str,
        destination: str,
        amount_drops: int,
        ts_sim_hr: float = 0.0,
        require_readonly: bool = False,
    ) -> dict:
        accounts = self.gate.require_accounts()
        if destination not in accounts:
            raise Refusal(f"claim refused: destination {destination!r} not in verified known-accounts list")
        if isinstance(amount_drops, bool) or not isinstance(amount_drops, int) or amount_drops <= 0 or amount_drops > FLEET_MAX_PAYMENT_DROPS:
            raise Refusal(f"claim refused: amount_drops {amount_drops!r} outside 1..{FLEET_MAX_PAYMENT_DROPS}")
        verified_payload = verify_completion_proof(proof, robot_public_key)
        loaded = phase_b_load_keys(self.key_dir, self.addr_dir, [self.container], require_readonly=require_readonly)
        key = loaded[self.container]
        claim = {
            "payer": key.classic_address,
            "destination": destination,
            "amount_drops": amount_drops,
            "task_id": verified_payload.get("task_id"),
            "stage": self.stage,
            "known_accounts_sha256": self.gate.sha256,
        }
        self.telemetry.emit(
            category="money",
            event_type="claim_prepared",
            payload={"destination": destination, "amount_drops": amount_drops, "task_id": claim["task_id"]},
            account=key.classic_address,
            ts_sim_hr=ts_sim_hr,
            secrets=(key.seed, key.private_key),
        )
        return claim

    def sign_and_submit_payment(
        self,
        proof: dict,
        robot_public_key: str,
        destination: str,
        amount_drops: int,
        fee_drops: int = 12,
        sequence: int = 1,
        last_ledger_sequence=None,
        rpc_submit=None,
        ts_sim_hr: float = 0.0,
        require_readonly: bool = False,
    ) -> dict:
        """Verify robot completion proof, then sign and submit a guarded standalone/testnet Payment."""
        claim = self.verify_proof_and_prepare_claim(
            proof=proof,
            robot_public_key=robot_public_key,
            destination=destination,
            amount_drops=amount_drops,
            ts_sim_hr=ts_sim_hr,
            require_readonly=require_readonly,
        )
        accounts = self.gate.require_accounts()
        loaded = phase_b_load_keys(self.key_dir, self.addr_dir, [self.container], require_readonly=require_readonly)
        key = loaded[self.container]
        res = sign_and_submit_payment_tx(
            loaded_key=key,
            destination=destination,
            amount_drops=amount_drops,
            known_accounts=accounts,
            stage=self.stage,
            xrpld_url=self.xrpld_url,
            fee_drops=fee_drops,
            sequence=sequence,
            last_ledger_sequence=last_ledger_sequence,
            rpc_submit=rpc_submit,
        )
        res["task_id"] = claim["task_id"]
        self.telemetry.emit(
            category="money",
            event_type="payment_submitted",
            payload={
                "destination": destination,
                "amount_drops": amount_drops,
                "fee_drops": fee_drops,
                "tx_hash": res["tx_hash"],
                "engine_result": res["engine_result"],
                "task_id": claim["task_id"],
            },
            account=key.classic_address,
            ts_sim_hr=ts_sim_hr,
            secrets=(key.seed, key.private_key),
        )
        return res

    def run_loop(
        self,
        max_cycles=None,
        interval_s: float = 1.0,
        stop_event=None,
        health_path=DEFAULT_HEALTH_PATH,
        work_fn=None,
    ) -> int:
        """Long-running Phase B agent loop (D123): load known-accounts, heartbeat, work, flush telemetry."""
        if not self.gate.loaded:
            self.load_known_accounts()
        ev = stop_event or threading.Event()
        cycles = 0
        write_health_file(health_path, self.stage, "B", self.container, status="ok", extra={"cycles": 0})
        while not ev.is_set():
            if max_cycles is not None and cycles >= int(max_cycles):
                break
            cycles += 1
            if work_fn is not None:
                work_fn(cycles)
            self.telemetry.flush()
            write_health_file(health_path, self.stage, "B", self.container, status="ok", extra={"cycles": cycles})
            if max_cycles is not None and cycles >= int(max_cycles):
                break
            ev.wait(timeout=max(0.0, float(interval_s)))
        self.telemetry.flush()
        return cycles


def _install_stop_signals(stop_event: threading.Event):
    def _handle(_signum, _frame):
        stop_event.set()
    for sig_name in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle)
            except (ValueError, OSError):
                pass


def main(env=None) -> int:
    e = os.environ if env is None else env
    try:
        stage = int(e.get("MTXNET_STAGE", "0") or 0)
        phase = (e.get("MTXNET_PHASE") or "B").strip().upper()
        operator = (e.get("MTXNET_OPERATOR") or "A").strip()
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or "mtx-agent").strip()
        mclass = (e.get("MACHINE_CLASS") or "").strip().lower()
        xrpld_url = e.get("MTXNET_XRPLD_URL") or ""
        agg_url = e.get("MTXNET_AGGREGATOR_URL") or None
        key_dir = e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR
        addr_dir = e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR
        tel_url = e.get("MTXNET_TELEMETRY_URL") or None
        health_path = e.get("MTXNET_HEALTH_PATH") or DEFAULT_HEALTH_PATH
        allow_lb = e.get("MTXNET_ALLOW_LOOPBACK") == "1"
        max_cycles_raw = e.get("MTXNET_MAX_CYCLES")
        max_cycles = int(max_cycles_raw) if max_cycles_raw else None
        interval_s = float(e.get("MTXNET_LOOP_INTERVAL_S") or "1.0")
        rt = AgentRuntime(
            stage=stage,
            operator=operator,
            container=container,
            machine_class=mclass,
            xrpld_url=xrpld_url,
            aggregator_url=agg_url,
            key_dir=key_dir,
            addr_dir=addr_dir,
            telemetry_url=tel_url,
            allow_loopback=allow_lb,
        )
        if phase == "A":
            rt.run_phase_a()
            rt.telemetry.flush()
            write_health_file(health_path, stage, "A", container, status="ok")
        elif phase == "B":
            stop_ev = threading.Event()
            _install_stop_signals(stop_ev)
            rt.run_loop(
                max_cycles=max_cycles,
                interval_s=interval_s,
                stop_event=stop_ev,
                health_path=health_path,
            )
        else:
            raise Refusal(f"unknown MTXNET_PHASE {phase!r}")
    except Refusal as exc:
        print(f"mtxnet-agent refused: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
