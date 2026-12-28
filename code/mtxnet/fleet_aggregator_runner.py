"""Fleet known-accounts and telemetry HTTP aggregator.

Serves POST/GET /known-accounts, POST /telemetry, GET /telemetry/stats and GET /health on port 8090
over the internal mtxnet-fleet-net bridge (no host-published ports). Container code runs ungated
(the host-side checks run on the host before the containers start). Never writes the host run log.
"""
import hashlib
import ipaddress
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import config as _config
from .config import FLEET_STAGE_ACCOUNT_COUNTS
from .errors import Refusal
from .redact import contains_secret, scrub
from .txguards import check_fleet_known_accounts

# Fixed address of mtx-s<n>-aggregator on the internal fleet network, set in the Compose file. It is a
# site setting; with none configured the aggregator refuses to bind. Wildcard binds are refused.
AGGREGATOR_STAGE_BIND = dict(getattr(_config, "AGGREGATOR_STAGE_BIND", {}))
AGGREGATOR_DEFAULT_PORT = 8090
LOOPBACK_HOSTS = frozenset({"127.0.0.1"})
KNOWN_ACCOUNTS_PATH = "/known-accounts"
TELEMETRY_PATH = "/telemetry"
TELEMETRY_STATS_PATH = "/telemetry/stats"
HEALTH_PATH = "/health"
SHA256_HEADER = "X-MTXNET-Known-Accounts-SHA256"
MAX_BODY_BYTES = 65536
KNOWN_ACCOUNTS_FILENAME = "known-accounts.txt"
KNOWN_ACCOUNTS_SHA_FILENAME = "known-accounts.sha256"
EVENTS_FILENAME = "events.jsonl"

VALID_OPERATORS = frozenset({"A", "B", "infra"})
VALID_CLASSES = frozenset({"amr", "drone", "arm", "dock", "edge", "orch", "issuer", "treasury", "aggregator"})
VALID_CATEGORIES = frozenset({"identity", "task", "resource", "energy", "money", "channel", "ledger", "fault"})
_CLASSIC_ADDR_RE = re.compile(r"^r[1-9A-HJ-NP-Za-km-z]{24,34}$")


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _scrub_obj(val):
    if isinstance(val, str):
        return scrub(val, ())
    if isinstance(val, dict):
        return {k: _scrub_obj(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_obj(v) for v in val]
    return val


class KnownAccountsStore:
    """Write-once, stage-validated store for known-accounts.txt and known-accounts.sha256."""

    def __init__(self, data_dir, stage: int):
        if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
            raise Refusal(f"aggregator refused: unknown fleet stage {stage!r}")
        self.data_dir = Path(data_dir)
        self.stage = stage
        self._lock = threading.Lock()

    @property
    def list_path(self) -> Path:
        return self.data_dir / KNOWN_ACCOUNTS_FILENAME

    @property
    def sha_path(self) -> Path:
        return self.data_dir / KNOWN_ACCOUNTS_SHA_FILENAME

    def post_list(self, raw_bytes: bytes):
        if not isinstance(raw_bytes, (bytes, bytearray)):
            raise Refusal("known-accounts POST body must be bytes")
        raw = bytes(raw_bytes)
        if len(raw) == 0:
            raise Refusal("known-accounts POST body is empty")
        if len(raw) > MAX_BODY_BYTES:
            raise Refusal(f"known-accounts POST body exceeds {MAX_BODY_BYTES} bytes")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Refusal("known-accounts POST body is not valid UTF-8") from None
        if contains_secret(text, ()):
            raise Refusal("known-accounts POST body contains secret-shaped material")
        lines = text.splitlines()
        if lines != sorted(lines):
            raise Refusal("known-accounts list must be sorted (FD-5a L142)")
        digest = hashlib.sha256(raw).hexdigest().upper()
        accounts, verified = check_fleet_known_accounts(raw, digest, self.stage)
        with self._lock:
            if self.list_path.exists() or self.sha_path.exists():
                raise FileExistsError("known-accounts list already recorded for this stage")
            self.data_dir.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(self.list_path, raw)
            _atomic_write_bytes(self.sha_path, (verified + "\n").encode("utf-8"))
        return verified, len(accounts)

    def get_list(self):
        with self._lock:
            if not self.list_path.is_file() or not self.sha_path.is_file():
                raise FileNotFoundError("known-accounts list has not been recorded")
            raw = self.list_path.read_bytes()
            sha_text = self.sha_path.read_text(encoding="utf-8").strip()
        _accounts, verified = check_fleet_known_accounts(raw, sha_text, self.stage)
        return raw, verified


class TelemetryStore:
    """Append-only FD-6 JSONL telemetry store with secret scanning, idempotent event_id and completeness stats."""

    def __init__(self, data_dir, stage: int):
        if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
            raise Refusal(f"telemetry store refused: unknown fleet stage {stage!r}")
        self.data_dir = Path(data_dir)
        self.stage = stage
        self._lock = threading.Lock()
        self.accepted_count = 0
        self.rejected_count = 0
        self.duplicates_count = 0
        self.secret_leak_count = 0
        self._by_category = {}
        self._by_container = {}
        self._seen_ids = set()

    @property
    def events_path(self) -> Path:
        return self.data_dir / EVENTS_FILENAME

    def _validate_event(self, obj) -> dict:
        if not isinstance(obj, dict):
            raise Refusal("telemetry event must be a JSON object")
        ts_real = obj.get("ts_real_utc")
        if not isinstance(ts_real, str) or not ts_real.strip():
            raise Refusal("telemetry event missing valid ts_real_utc")
        ts_sim = obj.get("ts_sim_hr")
        if isinstance(ts_sim, bool) or not isinstance(ts_sim, (int, float)):
            raise Refusal("telemetry event missing numeric ts_sim_hr")
        stage = obj.get("stage")
        if isinstance(stage, bool) or stage != self.stage:
            raise Refusal(f"telemetry event stage {stage!r} != aggregator stage {self.stage}")
        operator = obj.get("operator")
        if operator not in VALID_OPERATORS:
            raise Refusal(f"telemetry event invalid operator {operator!r}")
        container = obj.get("container")
        if not isinstance(container, str) or not container.strip():
            raise Refusal("telemetry event missing container")
        mclass = obj.get("machine_class")
        if mclass not in VALID_CLASSES:
            raise Refusal(f"telemetry event invalid machine_class {mclass!r}")
        account = obj.get("account")
        if account is not None:
            if not isinstance(account, str) or not _CLASSIC_ADDR_RE.fullmatch(account.strip()):
                raise Refusal(f"telemetry event invalid account {account!r}")
            account = account.strip()
        category = obj.get("category")
        if category not in VALID_CATEGORIES:
            raise Refusal(f"telemetry event invalid category {category!r}")
        event_type = obj.get("event_type")
        if not isinstance(event_type, str) or not event_type.strip():
            raise Refusal("telemetry event missing event_type")
        payload = obj.get("payload")
        if not isinstance(payload, dict):
            raise Refusal("telemetry event payload must be an object")
        out = {
            "ts_real_utc": ts_real.strip(),
            "ts_sim_hr": float(ts_sim),
            "stage": self.stage,
            "operator": operator,
            "container": container.strip(),
            "machine_class": mclass,
            "account": account,
            "category": category,
            "event_type": event_type.strip(),
            "payload": _scrub_obj(payload),
        }
        event_id = obj.get("event_id")
        if event_id is not None:
            if not isinstance(event_id, str) or not event_id.strip():
                raise Refusal("telemetry event_id must be a non-empty string when present")
            out["event_id"] = event_id.strip()
        return out

    def ingest(self, raw_bytes: bytes) -> dict:
        if not isinstance(raw_bytes, (bytes, bytearray)):
            with self._lock:
                self.rejected_count += 1
            raise Refusal("telemetry POST body must be bytes")
        raw = bytes(raw_bytes)
        if len(raw) == 0 or len(raw) > MAX_BODY_BYTES:
            with self._lock:
                self.rejected_count += 1
            raise Refusal(f"telemetry POST body size {len(raw)} out of range 1..{MAX_BODY_BYTES}")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            with self._lock:
                self.rejected_count += 1
            raise Refusal("telemetry POST body is not valid UTF-8") from None
        if contains_secret(text, ()):
            with self._lock:
                self.rejected_count += 1
                self.secret_leak_count += 1
            raise Refusal("telemetry POST body contains secret-shaped material (K-F1)")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            with self._lock:
                self.rejected_count += 1
            raise Refusal(f"telemetry POST body is not valid JSON: {exc}") from None
        try:
            event = self._validate_event(obj)
        except Refusal:
            with self._lock:
                self.rejected_count += 1
            raise
        with self._lock:
            eid = event.get("event_id")
            if eid and eid in self._seen_ids:
                self.duplicates_count += 1
                return {"status": "duplicate", "event_id": eid, "accepted": self.accepted_count}
            seq = self.accepted_count + 1
            event["seq"] = seq
            line = json.dumps(event, sort_keys=True)
            if contains_secret(line, ()):
                self.rejected_count += 1
                self.secret_leak_count += 1
                raise Refusal("telemetry event contained secret-shaped material after scrub (K-F1)")
            self.data_dir.mkdir(parents=True, exist_ok=True)
            with open(self.events_path, "ab") as fh:
                fh.write((line + "\n").encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            self.accepted_count = seq
            if eid:
                self._seen_ids.add(eid)
            cat = event["category"]
            cnt = event["container"]
            self._by_category[cat] = self._by_category.get(cat, 0) + 1
            self._by_container[cnt] = self._by_container.get(cnt, 0) + 1
            return {"status": "accepted", "seq": seq, "accepted": self.accepted_count}

    def stats(self) -> dict:
        with self._lock:
            if self.events_path.is_file():
                raw = self.events_path.read_bytes()
                events_sha = hashlib.sha256(raw).hexdigest().upper()
                events_lines = len(raw.splitlines())
            else:
                events_sha = None
                events_lines = 0
            return {
                "stage": self.stage,
                "accepted": self.accepted_count,
                "rejected": self.rejected_count,
                "duplicates": self.duplicates_count,
                "secret_leak_count": self.secret_leak_count,
                "events_lines": events_lines,
                "events_sha256": events_sha,
                "complete": events_lines == self.accepted_count,
                "by_category": dict(self._by_category),
                "by_container": dict(self._by_container),
            }


def _make_handler(store: KnownAccountsStore, telemetry_store: TelemetryStore, quiet: bool):
    class AggregatorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            if not quiet:
                super().log_message(format, *args)

        def _send_json(self, status: int, payload: dict, extra_headers=None):
            body = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self):
            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                self._send_json(400, {"error": "Content-Length required"})
                return None
            try:
                length = int(cl_raw)
            except ValueError:
                self._send_json(400, {"error": "invalid Content-Length"})
                return None
            if length < 0:
                self._send_json(400, {"error": "invalid Content-Length"})
                return None
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"error": f"payload exceeds {MAX_BODY_BYTES} bytes"})
                return None
            return self.rfile.read(length)

        def do_POST(self):
            if self.path == KNOWN_ACCOUNTS_PATH:
                body = self._read_body()
                if body is None:
                    return
                try:
                    digest, count = store.post_list(body)
                except FileExistsError as exc:
                    self._send_json(409, {"error": scrub(str(exc), ())})
                    return
                except Refusal as exc:
                    self._send_json(400, {"error": scrub(str(exc), ())})
                    return
                self._send_json(
                    200,
                    {"sha256": digest, "count": count, "stage": store.stage},
                    extra_headers={SHA256_HEADER: digest},
                )
                return
            if self.path == TELEMETRY_PATH:
                body = self._read_body()
                if body is None:
                    return
                try:
                    res = telemetry_store.ingest(body)
                except Refusal as exc:
                    self._send_json(400, {"error": scrub(str(exc), ())})
                    return
                self._send_json(200, res)
                return
            self._send_json(404, {"error": "not found"})

        def do_GET(self):
            if self.path == HEALTH_PATH:
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "stage": store.stage,
                        "known_accounts_recorded": store.list_path.is_file(),
                        "telemetry_accepted": telemetry_store.accepted_count,
                    },
                )
                return
            if self.path == TELEMETRY_STATS_PATH:
                self._send_json(200, telemetry_store.stats())
                return
            if self.path == KNOWN_ACCOUNTS_PATH:
                try:
                    raw, digest = store.get_list()
                except FileNotFoundError:
                    self._send_json(404, {"error": "known-accounts list not yet recorded"})
                    return
                except Refusal as exc:
                    self._send_json(500, {"error": scrub(str(exc), ())})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header(SHA256_HEADER, digest)
                self.end_headers()
                self.wfile.write(raw)
                return
            self._send_json(404, {"error": "not found"})

        def do_PUT(self):
            self._send_json(405, {"error": "method not allowed"})

        def do_DELETE(self):
            self._send_json(405, {"error": "method not allowed"})

    return AggregatorHandler


def _check_stage(stage) -> int:
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"aggregator refused: unknown fleet stage {stage!r}")
    return stage


def aggregator_bind_for_stage(stage: int) -> str:
    _check_stage(stage)
    if stage not in AGGREGATOR_STAGE_BIND:
        raise Refusal(f"aggregator refused: no fixed address is configured for stage {stage}")
    return AGGREGATOR_STAGE_BIND[stage]


def check_bind_host(host, stage: int, allow_loopback: bool = False) -> str:
    """Bind only to the stage aggregator's fixed mtxnet-fleet-net address (loopback only for tests)."""
    _check_stage(stage)
    if not isinstance(host, str) or not host.strip():
        raise Refusal("aggregator bind refused: empty host")
    h = host.strip()
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        raise Refusal(f"aggregator bind refused: {host!r} is not an IP address") from None
    if ip.is_unspecified:
        raise Refusal(f"aggregator bind refused: wildcard address {host!r} (bind the stage address only)")
    if allow_loopback and h in LOOPBACK_HOSTS:
        return h
    want = aggregator_bind_for_stage(stage)
    if h == want:
        return h
    raise Refusal(f"aggregator bind refused: {host!r} is not the stage {stage} aggregator address {want}")


def build_aggregator_server(
    stage: int,
    data_dir,
    host=None,
    port: int = AGGREGATOR_DEFAULT_PORT,
    quiet: bool = True,
    allow_loopback: bool = False,
) -> ThreadingHTTPServer:
    """Bind the internal HTTP aggregator server (container code; host-side checks run on the host)."""
    if host is None:
        host = aggregator_bind_for_stage(stage)
    host = check_bind_host(host, stage, allow_loopback=allow_loopback)
    store = KnownAccountsStore(data_dir, stage)
    telemetry_store = TelemetryStore(data_dir, stage)
    handler = _make_handler(store, telemetry_store, quiet=quiet)
    server = ThreadingHTTPServer((host, port), handler)
    server.store = store
    server.telemetry_store = telemetry_store
    return server
