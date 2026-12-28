"""Fleet service container runtime: ROLE=dock|edge|orchestrator.

Container code runs without the host-side checks, which run on the host before the containers start.
"""
import hashlib
import os
import signal
import sys
import threading

from .config import FLEET_STAGE_ENDPOINTS, GENESIS_ADDRESS
from .errors import Refusal
from .fleet_client_runner import KnownAccountsGate, aggregator_url_for_stage, post_known_accounts
from .fleet_runtime_runner import (
    DEFAULT_ADDR_DIR,
    DEFAULT_ALL_ADDR_DIR,
    DEFAULT_HEALTH_PATH,
    DEFAULT_KEY_DIR,
    TelemetryClient,
    check_classic_address,
    check_stage,
    check_write_set_path,
    phase_a_generate_keys,
    phase_b_load_keys,
    sign_and_submit_payment_tx,
    write_health_file,
)
from .txguards import check_fleet_known_accounts, normalize_url

VALID_SERVICE_ROLES = ("dock", "edge", "orchestrator")
_ROLE_TO_CLASS = {"dock": "dock", "edge": "edge", "orchestrator": "orch"}


def orchestrator_owned_accounts(stage: int, operator: str, container: str) -> list:
    """Accounts owned by the orchestrator container per FD-5a L135-L137."""
    stage = check_stage(stage)
    if operator == "A":
        if stage == 1:
            return [container, "ISS_MFG", "ISS_OP_A", "ISS_CERT"]
        return [container, "TREASURY", "ISS_MFG", "ISS_OP_A", "ISS_CERT"]
    if operator == "B" and stage == 3:
        return [container, "ISS_OP_B"]
    raise Refusal(f"unsupported orchestrator operator={operator!r} for stage={stage}")


def assemble_known_accounts_from_dir(all_addr_dir, stage: int):
    """Orchestrator Phase B assembly (FD-5a L142): read read-only *.addr files, sort, validate stage count."""
    stage = check_stage(stage)
    root = check_write_set_path(all_addr_dir, "all_addr_dir")
    if not root.is_dir():
        raise Refusal(f"known-accounts assembly refused: {root} is not a directory")
    addrs = []
    for p in sorted(root.rglob("*.addr")):
        if not p.is_file():
            continue
        text = p.read_text(encoding="utf-8").strip()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) != 1:
            raise Refusal(f"known-accounts assembly refused: {p} must contain exactly 1 address line")
        addrs.append(check_classic_address(lines[0]))
    if stage == 1:
        addrs.append(GENESIS_ADDRESS)
    if len(set(addrs)) != len(addrs):
        raise Refusal("known-accounts assembly refused: duplicate address across address files")
    sorted_lines = sorted(addrs)
    list_text = "\n".join(sorted_lines) + "\n"
    digest = hashlib.sha256(list_text.encode("utf-8")).hexdigest().upper()
    _accounts, verified = check_fleet_known_accounts(list_text, digest, stage)
    return list_text, verified


class ServiceRuntime:
    """Service container runtime for ROLE=dock|edge|orchestrator."""

    def __init__(
        self,
        stage: int,
        operator: str,
        container: str,
        role: str,
        xrpld_url: str,
        aggregator_url: str = None,
        key_dir=DEFAULT_KEY_DIR,
        addr_dir=DEFAULT_ADDR_DIR,
        all_addr_dir=DEFAULT_ALL_ADDR_DIR,
        telemetry_url: str = None,
        allow_loopback: bool = False,
    ):
        self.stage = check_stage(stage)
        if role not in VALID_SERVICE_ROLES:
            raise Refusal(f"service runtime refused: invalid ROLE {role!r}")
        u = normalize_url(xrpld_url) if isinstance(xrpld_url, str) and xrpld_url.strip() else ""
        if u not in FLEET_STAGE_ENDPOINTS[self.stage]:
            raise Refusal(f"service runtime refused: XRPLD URL {xrpld_url!r} not allowed for stage {self.stage}")
        self.operator = operator
        self.container = container
        self.role = role
        self.xrpld_url = u
        self.aggregator_url = aggregator_url or aggregator_url_for_stage(self.stage)
        self.key_dir = key_dir
        self.addr_dir = addr_dir
        self.all_addr_dir = all_addr_dir
        self.allow_loopback = allow_loopback
        self.gate = KnownAccountsGate(self.stage)
        self.telemetry = TelemetryClient(
            stage=self.stage,
            operator=self.operator,
            container=self.container,
            machine_class=_ROLE_TO_CLASS[self.role],
            url=telemetry_url,
            allow_loopback=allow_loopback,
        )

    def owned_account_names(self) -> list:
        if self.role == "orchestrator":
            return orchestrator_owned_accounts(self.stage, self.operator, self.container)
        return [self.container]

    def run_phase_a(self) -> dict:
        names = self.owned_account_names()
        addrs = phase_a_generate_keys(self.key_dir, self.addr_dir, names, self.stage)
        for name, addr in addrs.items():
            self.telemetry.emit(
                category="identity",
                event_type="phase_a_key_generated",
                payload={"account_name": name, "classic_address": addr, "role": self.role},
                account=addr,
            )
        return addrs

    def run_phase_b_assemble_and_post(self) -> str:
        if self.role != "orchestrator":
            raise Refusal(f"only ROLE=orchestrator may POST known-accounts, not {self.role!r}")
        list_text, local_sha = assemble_known_accounts_from_dir(self.all_addr_dir, self.stage)
        _accounts, posted_sha = post_known_accounts(self.aggregator_url, list_text, self.stage, allow_loopback=self.allow_loopback)
        if posted_sha != local_sha:
            raise Refusal(f"known-accounts POST hash mismatch: local {local_sha} != aggregator {posted_sha}")
        self.telemetry.emit(
            category="identity",
            event_type="known_accounts_posted",
            payload={"sha256": posted_sha, "count": len(list_text.splitlines())},
        )
        return posted_sha

    def load_known_accounts(self):
        accounts, digest = self.gate.load(self.aggregator_url, allow_loopback=self.allow_loopback)
        self.telemetry.emit(
            category="identity",
            event_type="known_accounts_loaded",
            payload={"count": len(accounts), "sha256": digest, "role": self.role},
        )
        return accounts, digest

    def handle_service_work(self, request_id: str, units: float, ts_sim_hr: float = 0.0, require_readonly: bool = False) -> dict:
        self.gate.require_accounts()
        loaded = phase_b_load_keys(self.key_dir, self.addr_dir, self.owned_account_names(), require_readonly=require_readonly)
        key = loaded[self.container]
        cat = "energy" if self.role == "dock" else ("resource" if self.role == "edge" else "task")
        rec = {"request_id": request_id, "role": self.role, "units": float(units), "account": key.classic_address}
        self.telemetry.emit(
            category=cat,
            event_type=f"{self.role}_work_completed",
            payload=rec,
            account=key.classic_address,
            ts_sim_hr=ts_sim_hr,
            secrets=(key.seed, key.private_key),
        )
        return rec

    def sign_and_submit_payment(
        self,
        destination: str,
        amount_drops: int,
        fee_drops: int = 12,
        sequence: int = 1,
        last_ledger_sequence=None,
        rpc_submit=None,
        ts_sim_hr: float = 0.0,
        require_readonly: bool = False,
    ) -> dict:
        """Sign and submit a guarded standalone/testnet Payment from this service account."""
        accounts = self.gate.require_accounts()
        loaded = phase_b_load_keys(self.key_dir, self.addr_dir, self.owned_account_names(), require_readonly=require_readonly)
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
        self.telemetry.emit(
            category="money",
            event_type="payment_submitted",
            payload={
                "role": self.role,
                "destination": destination,
                "amount_drops": amount_drops,
                "fee_drops": fee_drops,
                "tx_hash": res["tx_hash"],
                "engine_result": res["engine_result"],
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
        """Long-running Phase B service loop (D123): load known-accounts, heartbeat, work, flush telemetry."""
        if not self.gate.loaded:
            self.load_known_accounts()
        ev = stop_event or threading.Event()
        cycles = 0
        write_health_file(health_path, self.stage, "B", self.container, status="ok", extra={"role": self.role, "cycles": 0})
        while not ev.is_set():
            if max_cycles is not None and cycles >= int(max_cycles):
                break
            cycles += 1
            if work_fn is not None:
                work_fn(cycles)
            self.telemetry.flush()
            write_health_file(health_path, self.stage, "B", self.container, status="ok", extra={"role": self.role, "cycles": cycles})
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
        role = (e.get("ROLE") or "").strip().lower()
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or f"mtx-{role}").strip()
        xrpld_url = e.get("MTXNET_XRPLD_URL") or ""
        agg_url = e.get("MTXNET_AGGREGATOR_URL") or None
        key_dir = e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR
        addr_dir = e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR
        all_addr_dir = e.get("MTXNET_ALL_ADDR_DIR") or DEFAULT_ALL_ADDR_DIR
        tel_url = e.get("MTXNET_TELEMETRY_URL") or None
        health_path = e.get("MTXNET_HEALTH_PATH") or DEFAULT_HEALTH_PATH
        allow_lb = e.get("MTXNET_ALLOW_LOOPBACK") == "1"
        max_cycles_raw = e.get("MTXNET_MAX_CYCLES")
        max_cycles = int(max_cycles_raw) if max_cycles_raw else None
        interval_s = float(e.get("MTXNET_LOOP_INTERVAL_S") or "1.0")
        rt = ServiceRuntime(
            stage=stage,
            operator=operator,
            container=container,
            role=role,
            xrpld_url=xrpld_url,
            aggregator_url=agg_url,
            key_dir=key_dir,
            addr_dir=addr_dir,
            all_addr_dir=all_addr_dir,
            telemetry_url=tel_url,
            allow_loopback=allow_lb,
        )
        if phase == "A":
            rt.run_phase_a()
            rt.telemetry.flush()
            write_health_file(health_path, stage, "A", container, status="ok", extra={"role": role})
        elif phase == "B":
            if role == "orchestrator":
                rt.run_phase_b_assemble_and_post()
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
        print(f"mtxnet-service refused: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
