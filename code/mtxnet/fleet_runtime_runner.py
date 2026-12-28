"""Shared container runtime helpers for the fleet.

Container code runs without the host-side checks, which run on the host before the containers start.
Never imports host check code or opens real keys, node signers, or .env files.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request

from xrpl.constants import CryptoAlgorithm
from xrpl.core import keypairs
from xrpl.wallet import Wallet

from . import config as _config
from .config import FLEET_STAGE_ACCOUNT_COUNTS
from .errors import Refusal
from .redact import contains_secret, scrub

DEFAULT_KEY_DIR = "/run/mtxnet/keys"
DEFAULT_ADDR_DIR = "/run/mtxnet/addresses"
DEFAULT_ALL_ADDR_DIR = "/run/mtxnet/all-addresses"
AGGREGATOR_PORT = 8090
TELEMETRY_PATH = "/telemetry"
TELEMETRY_BUFFER_MAX_S = 60.0
DEFAULT_TIMEOUT_S = 5.0

VALID_STAGES = (1, 2, 3)
VALID_OPERATORS = ("A", "B", "infra")
VALID_CLASSES = ("amr", "drone", "arm", "dock", "edge", "orch", "issuer", "treasury", "aggregator")
VALID_CATEGORIES = ("identity", "task", "resource", "energy", "money", "channel", "ledger", "fault")

_CLASSIC_ADDR = re.compile(r"^r[1-9A-HJ-NP-Za-km-z]{24,34}$")
_SAFE_ACCOUNT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# The site's own host key folders are site settings (site_config.py); without them only .env paths and
# signers folders are refused here.
_PROTECTED_SUBSTRINGS = ("/.env",) + tuple(getattr(_config, "PROTECTED_HOST_PATHS", ()))
_PROTECTED_DIR_NAMES = frozenset({"signers"})


@dataclass(frozen=True)
class LoadedKey:
    account: str
    classic_address: str
    public_key: str
    private_key: str
    seed: str

    def __repr__(self) -> str:
        return f"LoadedKey(account={self.account!r}, classic_address={self.classic_address!r}, seed='[REDACTED]')"


def _direct_opener():
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def check_stage(stage) -> int:
    if isinstance(stage, bool) or not isinstance(stage, int) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"unknown fleet stage {stage!r}")
    return stage


def check_write_set_path(path, label: str = "path") -> Path:
    """Refuse host secret paths or .env files (FD-5a L128)."""
    if not path:
        raise Refusal(f"{label} refused: empty path")
    p = Path(path)
    norm = str(p).replace("\\", "/").lower()
    for bad in _PROTECTED_SUBSTRINGS:
        if bad in norm:
            raise Refusal(f"{label} refused: protected host path {p}")
    if any(part in _PROTECTED_DIR_NAMES for part in norm.split("/")):
        raise Refusal(f"{label} refused: protected host path {p}")
    if p.name.lower() == ".env" or p.name.lower().startswith(".env."):
        raise Refusal(f"{label} refused: .env path {p}")
    return p


def check_account_name(name: str) -> str:
    if not isinstance(name, str) or not _SAFE_ACCOUNT_NAME.fullmatch(name):
        raise Refusal(f"invalid account name {name!r}")
    return name


def check_classic_address(addr: str) -> str:
    if not isinstance(addr, str) or not _CLASSIC_ADDR.fullmatch(addr.strip()):
        raise Refusal(f"invalid XRPL classic address {addr!r}")
    return addr.strip()


def phase_a_generate_keys(key_dir, addr_dir, account_names, stage: int) -> dict:
    """Phase A (FD-5a L140): generate keys in-container; write only public classic addresses to addr_dir.

    Refuses to overwrite existing key or address files. Never signs or submits any transaction.
    Returns {account_name: classic_address}.
    """
    stage = check_stage(stage)
    kdir = check_write_set_path(key_dir, "key_dir")
    adir = check_write_set_path(addr_dir, "addr_dir")
    if not kdir.is_dir() or not adir.is_dir():
        raise Refusal(f"Phase A refused: key_dir ({kdir}) and addr_dir ({adir}) must exist as directories")
    names = [check_account_name(n) for n in account_names]
    if not names or len(set(names)) != len(names):
        raise Refusal("Phase A refused: account_names must be non-empty and unique")
    for n in names:
        if (kdir / f"{n}.key.json").exists() or (adir / f"{n}.addr").exists():
            raise Refusal(f"Phase A refused: key or address already exists for {n}")

    out = {}
    for n in names:
        wallet = Wallet.create(CryptoAlgorithm.ED25519)
        addr = check_classic_address(wallet.classic_address)
        if contains_secret(addr, [wallet.seed, wallet.private_key]):
            raise Refusal("Phase A refused: secret detected in public address output")
        key_payload = {
            "account": n,
            "classic_address": addr,
            "public_key": wallet.public_key,
            "private_key": wallet.private_key,
            "seed": wallet.seed,
            "algorithm": "ed25519",
            "stage": stage,
        }
        kp = kdir / f"{n}.key.json"
        ap = adir / f"{n}.addr"
        try:
            kp.write_text(json.dumps(key_payload, sort_keys=True) + "\n", encoding="utf-8")
            if os.name == "posix":
                os.chmod(kp, 0o600)
            ap.write_text(addr + "\n", encoding="utf-8")
        except OSError as exc:
            raise Refusal(f"Phase A write failed for {n}: {exc}") from None
        out[n] = addr
    return out


def _is_dir_readonly(path: Path) -> bool:
    mode = path.stat().st_mode
    if os.name == "posix":
        return not os.access(path, os.W_OK)
    return (mode & stat.S_IWRITE) == 0


def phase_b_load_keys(key_dir, addr_dir, account_names, require_readonly: bool = False) -> dict:
    """Phase B (FD-5a L141): load container's own keys read-only and verify against public .addr files."""
    kdir = check_write_set_path(key_dir, "key_dir")
    adir = check_write_set_path(addr_dir, "addr_dir")
    if not kdir.is_dir() or not adir.is_dir():
        raise Refusal(f"Phase B refused: key_dir ({kdir}) and addr_dir ({adir}) must exist")
    if require_readonly and not (_is_dir_readonly(kdir) and _is_dir_readonly(adir)):
        raise Refusal("Phase B refused: key_dir and addr_dir must be mounted read-only (FD-5a L141)")
    names = [check_account_name(n) for n in account_names]
    loaded = {}
    for n in names:
        kp = kdir / f"{n}.key.json"
        ap = adir / f"{n}.addr"
        if not kp.is_file() or not ap.is_file():
            raise Refusal(f"Phase B refused: missing key or address file for {n}")
        try:
            raw = json.loads(kp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise Refusal(f"Phase B refused: unreadable key file for {n}: {exc}") from None
        addr_file = check_classic_address(ap.read_text(encoding="utf-8").strip())
        addr_key = check_classic_address(raw.get("classic_address", ""))
        if addr_file != addr_key:
            raise Refusal(f"Phase B refused: address mismatch for {n} ({addr_file} != {addr_key})")
        pub = raw.get("public_key", "")
        priv = raw.get("private_key", "")
        seed = raw.get("seed", "")
        if not (pub and priv and seed):
            raise Refusal(f"Phase B refused: incomplete key material for {n}")
        loaded[n] = LoadedKey(
            account=n,
            classic_address=addr_key,
            public_key=pub,
            private_key=priv,
            seed=seed,
        )
    return loaded


def sign_completion_proof(loaded_key: LoadedKey, payload: dict) -> dict:
    """Robot-signed completion proof."""
    if not isinstance(payload, dict) or not payload:
        raise Refusal("completion proof refused: payload must be a non-empty dict")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if contains_secret(canonical.decode("utf-8"), [loaded_key.seed, loaded_key.private_key]):
        raise Refusal("completion proof refused: secret material detected in payload")
    sig = keypairs.sign(canonical, loaded_key.private_key)
    return {
        "signer_account": loaded_key.classic_address,
        "public_key": loaded_key.public_key,
        "payload": payload,
        "signature": sig,
    }


def verify_completion_proof(proof: dict, expected_public_key: str) -> dict:
    """Verify a robot-signed completion proof before payment."""
    if not isinstance(proof, dict):
        raise Refusal("completion proof refused: must be a dict")
    pub = proof.get("public_key", "")
    sig = proof.get("signature", "")
    payload = proof.get("payload")
    if not pub or pub != expected_public_key:
        raise Refusal("completion proof refused: public key mismatch")
    if not isinstance(sig, str) or not sig or not isinstance(payload, dict):
        raise Refusal("completion proof refused: missing signature or payload")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    try:
        ok = keypairs.is_valid_message(canonical, bytes.fromhex(sig), pub)
    except Exception as exc:
        raise Refusal(f"completion proof refused: signature check error: {exc}") from None
    if not ok:
        raise Refusal("completion proof refused: invalid signature")
    return payload


def telemetry_url_for_stage(stage: int) -> str:
    stage = check_stage(stage)
    return f"http://mtx-s{stage}-aggregator:{AGGREGATOR_PORT}{TELEMETRY_PATH}"


def check_telemetry_url(url: str, stage: int, allow_loopback: bool = False) -> str:
    stage = check_stage(stage)
    if not isinstance(url, str) or not url.strip():
        raise Refusal("telemetry URL refused: empty")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "http" or parsed.path != TELEMETRY_PATH or parsed.query or parsed.fragment:
        raise Refusal(f"telemetry URL refused: must be http://<host>:<port>{TELEMETRY_PATH}, got {url!r}")
    host = (parsed.hostname or "").lower()
    if host == f"mtx-s{stage}-aggregator" and parsed.port == AGGREGATOR_PORT:
        return url.strip()
    if allow_loopback and host in ("127.0.0.1", "localhost") and parsed.port is not None:
        return url.strip()
    raise Refusal(f"telemetry URL refused for stage {stage}: {url!r}")


def _scrub_obj(val, secrets):
    if isinstance(val, str):
        return scrub(val, secrets)
    if isinstance(val, dict):
        return {k: _scrub_obj(v, secrets) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_obj(v, secrets) for v in val]
    return val


class TelemetryClient:
    """FD-6 L150-L151 structured JSON event client with 60 s local buffer on transient aggregator hiccup."""

    def __init__(
        self,
        stage: int,
        operator: str,
        container: str,
        machine_class: str,
        url: str = None,
        allow_loopback: bool = False,
        timeout: float = DEFAULT_TIMEOUT_S,
        buffer_max_s: float = TELEMETRY_BUFFER_MAX_S,
        clock=None,
    ):
        self.stage = check_stage(stage)
        if operator not in VALID_OPERATORS:
            raise Refusal(f"telemetry refused: invalid operator {operator!r}")
        if not isinstance(container, str) or not container.strip():
            raise Refusal("telemetry refused: empty container name")
        if machine_class not in VALID_CLASSES:
            raise Refusal(f"telemetry refused: invalid machine_class {machine_class!r}")
        self.operator = operator
        self.container = container.strip()
        self.machine_class = machine_class
        self.url = check_telemetry_url(url or telemetry_url_for_stage(self.stage), self.stage, allow_loopback=allow_loopback)
        self.timeout = timeout
        self.buffer_max_s = float(buffer_max_s)
        self._clock = clock or time.monotonic
        self._buffer = []  # list of (monotonic_ts, bytes)

    @property
    def buffered_count(self) -> int:
        return len(self._buffer)

    def build_event(
        self,
        category: str,
        event_type: str,
        payload: dict,
        account=None,
        ts_sim_hr: float = 0.0,
        secrets=(),
        event_id=None,
    ) -> dict:
        if category not in VALID_CATEGORIES:
            raise Refusal(f"telemetry refused: invalid category {category!r}")
        if not isinstance(event_type, str) or not event_type.strip():
            raise Refusal("telemetry refused: empty event_type")
        if not isinstance(payload, dict):
            raise Refusal("telemetry refused: payload must be a dict")
        if account is not None:
            account = check_classic_address(account)
        event = {
            "ts_real_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "ts_sim_hr": float(ts_sim_hr),
            "stage": self.stage,
            "operator": self.operator,
            "container": self.container,
            "machine_class": self.machine_class,
            "account": account,
            "category": category,
            "event_type": event_type.strip(),
            "payload": _scrub_obj(payload, secrets),
            "event_id": _check_event_id(event_id) if event_id is not None else str(uuid.uuid4()),
        }
        raw_text = json.dumps(event, sort_keys=True)
        if contains_secret(raw_text, secrets):
            raise Refusal("telemetry refused: secret material remained after scrub")
        return event

    def _post_raw(self, raw: bytes) -> bool:
        req = urllib.request.Request(
            self.url,
            data=raw,
            method="POST",
            headers={"Content-Type": "application/json; charset=utf-8"},
        )
        try:
            with _direct_opener().open(req, timeout=self.timeout) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.HTTPError, urllib.error.URLError, OSError):
            return False

    def _prune_expired(self):
        now = self._clock()
        cutoff = now - self.buffer_max_s
        self._buffer = [(ts, b) for ts, b in self._buffer if ts >= cutoff]

    def flush(self) -> int:
        self._prune_expired()
        sent = 0
        while self._buffer:
            ts, raw = self._buffer[0]
            if self._post_raw(raw):
                self._buffer.pop(0)
                sent += 1
            else:
                break
        return sent

    def emit(
        self,
        category: str,
        event_type: str,
        payload: dict,
        account=None,
        ts_sim_hr: float = 0.0,
        secrets=(),
        event_id=None,
    ) -> bool:
        event = self.build_event(category, event_type, payload, account=account, ts_sim_hr=ts_sim_hr, secrets=secrets,
                                 event_id=event_id)
        raw = json.dumps(event, sort_keys=True).encode("utf-8")
        self._prune_expired()
        if self._buffer:
            self.flush()
        if not self._buffer and self._post_raw(raw):
            return True
        self._buffer.append((self._clock(), raw))
        return False

def _check_event_id(event_id) -> str:
    """Run 12 F-B: a caller-minted event_id (S13Role claim_issued) must be a canonical uuid4 string."""
    try:
        ok = isinstance(event_id, str) and str(uuid.UUID(event_id, version=4)) == event_id
    except ValueError:
        ok = False
    if not ok:
        raise Refusal("telemetry refused: event_id must be a canonical uuid4 string")
    return event_id


DEFAULT_HEALTH_PATH = os.path.join(tempfile.gettempdir(), "mtxnet-health.json")
FLEET_FEE_CEILING_DROPS = 1000


def write_health_file(path, stage: int, phase: str, container: str, status: str = "ok", extra=None) -> Path:
    """Write container health heartbeat JSON to tmpfs."""
    p = check_write_set_path(path, "health_path")
    payload = {
        "status": str(status),
        "stage": check_stage(stage),
        "phase": str(phase),
        "container": str(container),
        "ts_epoch": time.time(),
        "ts_real_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if isinstance(extra, dict):
        payload.update(extra)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent / f".{p.name}.tmp.{os.getpid()}"
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, p)
    return p


def check_health_file(path=DEFAULT_HEALTH_PATH, max_age_s: float = 30.0) -> dict:
    """Verify container health heartbeat exists, has status='ok' and is fresh (D123)."""
    p = Path(path)
    if not p.is_file():
        raise Refusal(f"healthcheck failed: missing {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise Refusal(f"healthcheck failed: unreadable {p}: {exc}") from None
    if data.get("status") != "ok":
        raise Refusal(f"healthcheck failed: status={data.get('status')!r}")
    ts = data.get("ts_epoch")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        raise Refusal("healthcheck failed: missing ts_epoch")
    age = time.time() - float(ts)
    if age > float(max_age_s):
        raise Refusal(f"healthcheck failed: stale heartbeat ({age:.1f}s > {max_age_s}s)")
    return data


def healthcheck_cli(path=None, max_age_s: float = 30.0) -> int:
    """CLI entrypoint for Docker Compose healthcheck (returns 0 healthy, 1 unhealthy)."""
    target = path or os.environ.get("MTXNET_HEALTH_PATH") or DEFAULT_HEALTH_PATH
    try:
        check_health_file(target, max_age_s=max_age_s)
    except Refusal:
        return 1
    return 0


def _default_json_rpc_submit(xrpld_url: str, tx_blob: str, tx_hash: str, timeout: float = DEFAULT_TIMEOUT_S) -> dict:
    body = json.dumps({"method": "submit", "params": [{"tx_blob": tx_blob}]}).encode("utf-8")
    req = urllib.request.Request(
        xrpld_url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    opener = _direct_opener() if xrpld_url.startswith("http://mtx-s1-xrpld:") else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
        raise Refusal(f"XRPL RPC submit failed: {exc}") from None
    res = data.get("result", {})
    return {
        "engine_result": res.get("engine_result") or res.get("error") or "unknown",
        "tx_hash": (res.get("tx_json") or {}).get("hash") or tx_hash,
    }


def sign_and_submit_payment_tx(
    loaded_key: LoadedKey,
    destination: str,
    amount_drops: int,
    known_accounts,
    stage: int,
    xrpld_url: str,
    fee_drops: int = 12,
    sequence: int = 1,
    last_ledger_sequence=None,
    rpc_submit=None,
) -> dict:
    """Guard, sign (ED25519) and submit a standalone/testnet XRPL Payment within the run's caps."""
    from xrpl.core.binarycodec import encode as encode_tx
    from xrpl.models.transactions import Payment
    from xrpl.transaction import sign as xrpl_sign
    from .config import FLEET_MAX_PAYMENT_DROPS, FLEET_STAGE_ENDPOINTS
    from .txguards import TxRules, check_tx, normalize_url

    stage = check_stage(stage)
    u = normalize_url(xrpld_url) if isinstance(xrpld_url, str) and xrpld_url.strip() else ""
    if u not in FLEET_STAGE_ENDPOINTS[stage]:
        raise Refusal(f"payment refused: XRPLD URL {xrpld_url!r} not allowed for stage {stage}")
    if isinstance(amount_drops, bool) or not isinstance(amount_drops, int) or not (1 <= amount_drops <= FLEET_MAX_PAYMENT_DROPS):
        raise Refusal(f"payment refused: amount_drops {amount_drops!r} outside 1..{FLEET_MAX_PAYMENT_DROPS}")
    if isinstance(fee_drops, bool) or not isinstance(fee_drops, int) or not (1 <= fee_drops <= FLEET_FEE_CEILING_DROPS):
        raise Refusal(f"payment refused: fee_drops {fee_drops!r} outside 1..{FLEET_FEE_CEILING_DROPS}")
    dest = check_classic_address(destination)
    guard_fields = {
        "account": loaded_key.classic_address,
        "destination": dest,
        "amount": str(amount_drops),
    }
    check_tx(
        "Payment",
        guard_fields,
        allowed_types=frozenset({"Payment"}),
        known_addresses=known_accounts,
        rules=TxRules(max_payment_drops=FLEET_MAX_PAYMENT_DROPS, fleet_mode=True),
    )
    wallet = Wallet.from_seed(loaded_key.seed, algorithm=CryptoAlgorithm.ED25519)
    if wallet.classic_address != loaded_key.classic_address:
        raise Refusal("payment refused: loaded key seed does not match classic_address")
    tx_kwargs = {
        "account": loaded_key.classic_address,
        "destination": dest,
        "amount": str(amount_drops),
        "fee": str(fee_drops),
        "sequence": int(sequence),
    }
    if last_ledger_sequence is not None:
        tx_kwargs["last_ledger_sequence"] = int(last_ledger_sequence)
    tx = Payment(**tx_kwargs)
    signed = xrpl_sign(tx, wallet)
    tx_blob = encode_tx(signed.to_xrpl())
    tx_hash = signed.get_hash()
    submit_fn = rpc_submit or _default_json_rpc_submit
    sub_res = submit_fn(u, tx_blob, tx_hash)
    return {
        "account": loaded_key.classic_address,
        "destination": dest,
        "amount_drops": amount_drops,
        "fee_drops": fee_drops,
        "tx_hash": sub_res.get("tx_hash") or tx_hash,
        "tx_blob": tx_blob,
        "engine_result": sub_res.get("engine_result") or "unknown",
        "stage": stage,
    }
