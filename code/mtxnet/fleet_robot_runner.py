"""Fleet robot container runtime.

Robots make no XRPL RPC or faucet calls. Container code runs without the host-side checks.
Phase A robot bodies write no .addr: the robot key is only the off-ledger completion-proof key.
It is never funded, never signs a ledger tx, and never appears in
known-accounts. The paired agent .addr is the robot account.
"""
import json
import os
import signal
import sys
import threading

from .errors import Refusal
from xrpl.constants import CryptoAlgorithm
from xrpl.wallet import Wallet

from .fleet_runtime_runner import (
    DEFAULT_ADDR_DIR,
    DEFAULT_HEALTH_PATH,
    DEFAULT_KEY_DIR,
    LoadedKey,
    TelemetryClient,
    check_account_name,
    check_classic_address,
    check_stage,
    check_write_set_path,
    sign_completion_proof,
    write_health_file,
    _is_dir_readonly,
)
from .redact import contains_secret


def robot_phase_a_generate_proof_key(key_dir, container: str, stage: int) -> str:
    """Phase A robot body: write the off-ledger completion-proof key to key_dir only. No .addr is written."""
    stage = check_stage(stage)
    kdir = check_write_set_path(key_dir, "key_dir")
    if not kdir.is_dir():
        raise Refusal(f"Phase A refused: key_dir ({kdir}) must exist as a directory")
    name = check_account_name(container)
    kp = kdir / f"{name}.key.json"
    if kp.exists():
        raise Refusal(f"Phase A refused: key already exists for {name}")
    wallet = Wallet.create(CryptoAlgorithm.ED25519)
    addr = check_classic_address(wallet.classic_address)
    if contains_secret(addr, [wallet.seed, wallet.private_key]):
        raise Refusal("Phase A refused: secret detected in public address output")
    key_payload = {
        "account": name,
        "classic_address": addr,
        "public_key": wallet.public_key,
        "private_key": wallet.private_key,
        "seed": wallet.seed,
        "algorithm": "ed25519",
        "stage": stage,
    }
    try:
        kp.write_text(json.dumps(key_payload, sort_keys=True) + "\n", encoding="utf-8")
        if os.name == "posix":
            os.chmod(kp, 0o600)
    except OSError as exc:
        raise Refusal(f"Phase A write failed for {name}: {exc}") from None
    return addr


def robot_phase_b_load_proof_key(key_dir, addr_dir, container: str, require_readonly: bool = False) -> LoadedKey:
    """Phase B robot body: load its own proof key from key_dir. Robot bodies have no .addr to verify against."""
    kdir = check_write_set_path(key_dir, "key_dir")
    adir = check_write_set_path(addr_dir, "addr_dir")
    if not kdir.is_dir():
        raise Refusal(f"Phase B refused: key_dir ({kdir}) must exist")
    if require_readonly:
        if not _is_dir_readonly(kdir):
            raise Refusal("Phase B refused: key_dir must be mounted read-only (FD-5a L141)")
        if adir.is_dir() and not _is_dir_readonly(adir):
            raise Refusal("Phase B refused: addr_dir must be mounted read-only (FD-5a L141)")
    name = check_account_name(container)
    kp = kdir / f"{name}.key.json"
    if not kp.is_file():
        raise Refusal(f"Phase B refused: missing key file for {name}")
    try:
        raw = json.loads(kp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Refusal(f"Phase B refused: unreadable key file for {name}: {exc}") from None
    addr_key = check_classic_address(raw.get("classic_address", ""))
    pub = raw.get("public_key", "")
    priv = raw.get("private_key", "")
    seed = raw.get("seed", "")
    if not (pub and priv and seed):
        raise Refusal(f"Phase B refused: incomplete key material for {name}")
    return LoadedKey(
        account=name,
        classic_address=addr_key,
        public_key=pub,
        private_key=priv,
        seed=seed,
    )


VALID_ROBOT_CLASSES = ("amr", "drone", "arm")


class RobotRuntime:
    """Synthetic robot body runtime: Phase A keygen, Phase B long-running work loop with signed proofs."""

    def __init__(
        self,
        stage: int,
        operator: str,
        container: str,
        machine_class: str,
        key_dir=DEFAULT_KEY_DIR,
        addr_dir=DEFAULT_ADDR_DIR,
        telemetry_url: str = None,
        allow_loopback: bool = False,
        env=None,
    ):
        self.stage = check_stage(stage)
        if machine_class not in VALID_ROBOT_CLASSES:
            raise Refusal(f"robot runtime refused: invalid machine_class {machine_class!r}")
        env_map = os.environ if env is None else env
        if env_map.get("MTXNET_XRPLD_URL"):
            raise Refusal("robot runtime refused: robots make no XRPL RPC or faucet calls (FD-5a L131)")
        self.operator = operator
        self.container = container
        self.machine_class = machine_class
        self.key_dir = key_dir
        self.addr_dir = addr_dir
        self.telemetry = TelemetryClient(
            stage=self.stage,
            operator=self.operator,
            container=self.container,
            machine_class=self.machine_class,
            url=telemetry_url,
            allow_loopback=allow_loopback,
        )
        self.soc = 1.0
        self.wear = 0.0
        self.tasks_completed = 0

    def run_phase_a(self) -> str:
        addr = robot_phase_a_generate_proof_key(self.key_dir, self.container, self.stage)
        self.telemetry.emit(
            category="identity",
            event_type="phase_a_key_generated",
            payload={"account_name": self.container, "classic_address": addr},
            account=addr,
        )
        return addr

    def run_phase_b_cycle(
        self,
        task_id: str,
        ts_sim_hr: float = 0.0,
        energy_kwh: float = 0.1,
        wear_delta: float = 0.0005,
        require_readonly: bool = False,
    ) -> dict:
        if not isinstance(task_id, str) or not task_id.strip():
            raise Refusal("robot cycle refused: empty task_id")
        key = robot_phase_b_load_proof_key(self.key_dir, self.addr_dir, self.container, require_readonly=require_readonly)
        self.soc = max(0.0, self.soc - float(energy_kwh) * 0.1)
        self.wear += float(wear_delta)
        self.tasks_completed += 1
        proof_payload = {
            "container": self.container,
            "machine_class": self.machine_class,
            "stage": self.stage,
            "task_id": task_id.strip(),
            "ts_sim_hr": float(ts_sim_hr),
            "energy_kwh": float(energy_kwh),
            "wear": round(self.wear, 6),
        }
        proof = sign_completion_proof(key, proof_payload)
        secrets = (key.seed, key.private_key)
        self.telemetry.emit(
            category="energy",
            event_type="task_energy",
            payload={"task_id": task_id.strip(), "energy_kwh": float(energy_kwh), "soc": round(self.soc, 4)},
            account=key.classic_address,
            ts_sim_hr=ts_sim_hr,
            secrets=secrets,
        )
        self.telemetry.emit(
            category="task",
            event_type="task_completed",
            payload={"task_id": task_id.strip(), "tasks_completed": self.tasks_completed},
            account=key.classic_address,
            ts_sim_hr=ts_sim_hr,
            secrets=secrets,
        )
        return proof

    def run_loop(
        self,
        max_cycles=None,
        interval_s: float = 1.0,
        stop_event=None,
        health_path=DEFAULT_HEALTH_PATH,
        require_readonly: bool = False,
        on_proof=None,
    ) -> int:
        """Long-running Phase B robot loop (D123): heartbeat, cycle, flush telemetry, clean stop."""
        ev = stop_event or threading.Event()
        cycles = 0
        write_health_file(health_path, self.stage, "B", self.container, status="ok", extra={"cycles": 0})
        while not ev.is_set():
            if max_cycles is not None and cycles >= int(max_cycles):
                break
            cycles += 1
            proof = self.run_phase_b_cycle(
                task_id=f"{self.container}-tick-{cycles}",
                ts_sim_hr=cycles / 60.0,
                require_readonly=require_readonly,
            )
            if on_proof is not None:
                on_proof(proof)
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
        container = (e.get("MTXNET_CONTAINER_NAME") or e.get("HOSTNAME") or "mtx-robot").strip()
        mclass = (e.get("MACHINE_CLASS") or "").strip().lower()
        key_dir = e.get("MTXNET_KEY_DIR") or DEFAULT_KEY_DIR
        addr_dir = e.get("MTXNET_ADDR_DIR") or DEFAULT_ADDR_DIR
        tel_url = e.get("MTXNET_TELEMETRY_URL") or None
        health_path = e.get("MTXNET_HEALTH_PATH") or DEFAULT_HEALTH_PATH
        allow_lb = e.get("MTXNET_ALLOW_LOOPBACK") == "1"
        max_cycles_raw = e.get("MTXNET_MAX_CYCLES")
        max_cycles = int(max_cycles_raw) if max_cycles_raw else None
        interval_s = float(e.get("MTXNET_LOOP_INTERVAL_S") or "1.0")
        rt = RobotRuntime(
            stage=stage,
            operator=operator,
            container=container,
            machine_class=mclass,
            key_dir=key_dir,
            addr_dir=addr_dir,
            telemetry_url=tel_url,
            allow_loopback=allow_lb,
            env=e,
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
                require_readonly=(os.name == "posix"),
            )
        else:
            raise Refusal(f"unknown MTXNET_PHASE {phase!r}")
    except Refusal as exc:
        print(f"mtxnet-robot refused: {exc}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
