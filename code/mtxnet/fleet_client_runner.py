"""Fleet container HTTP client for known-accounts POST/GET.

Container code runs without the host-side checks, which run on the host before the containers start.
Bypasses any HTTPS_PROXY and passes the fetched GET
body and its returned SHA-256 directly into txguards.check_fleet_known_accounts.
"""
import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request

from .config import FLEET_STAGE_ACCOUNT_COUNTS
from .errors import Refusal
from .txguards import check_fleet_known_accounts

AGGREGATOR_PORT = 8090
KNOWN_ACCOUNTS_PATH = "/known-accounts"
SHA256_HEADER = "X-MTXNET-Known-Accounts-SHA256"
DEFAULT_TIMEOUT_S = 10.0


def aggregator_url_for_stage(stage: int) -> str:
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"client refused: unknown fleet stage {stage!r}")
    return f"http://mtx-s{stage}-aggregator:{AGGREGATOR_PORT}{KNOWN_ACCOUNTS_PATH}"


def check_aggregator_url(url: str, stage: int, allow_loopback: bool = False) -> str:
    if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
        raise Refusal(f"client refused: unknown fleet stage {stage!r}")
    if not isinstance(url, str) or not url.strip():
        raise Refusal("client refused: empty aggregator URL")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme != "http":
        raise Refusal(f"client refused: aggregator URL must use http, got {parsed.scheme!r}")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise Refusal("client refused: aggregator URL must not carry credentials, query, or fragment")
    if parsed.path != KNOWN_ACCOUNTS_PATH:
        raise Refusal(f"client refused: aggregator path must be {KNOWN_ACCOUNTS_PATH!r}, got {parsed.path!r}")
    host = (parsed.hostname or "").lower()
    port = parsed.port
    expected_host = f"mtx-s{stage}-aggregator"
    if host == expected_host and port == AGGREGATOR_PORT:
        return url.strip()
    if allow_loopback and host in ("127.0.0.1", "localhost") and port is not None and 1 <= port <= 65535:
        return url.strip()
    raise Refusal(f"client refused: aggregator URL {url!r} is outside stage {stage} internal endpoint")


def _direct_opener():
    # Internal mtxnet-fleet-net traffic must never go through Stages 2-3 HTTPS_PROXY.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post_known_accounts(
    url: str,
    list_text,
    stage: int,
    timeout: float = DEFAULT_TIMEOUT_S,
    allow_loopback: bool = False,
):
    """Stage orchestrator POST: send assembled list and require returned SHA-256 to match local hash."""
    target = check_aggregator_url(url, stage, allow_loopback=allow_loopback)
    if isinstance(list_text, str):
        raw = list_text.encode("utf-8")
    elif isinstance(list_text, (bytes, bytearray)):
        raw = bytes(list_text)
    else:
        raise Refusal(f"known-accounts list must be str or bytes, got {type(list_text).__name__}")
    local_sha = hashlib.sha256(raw).hexdigest().upper()
    accounts, verified_local = check_fleet_known_accounts(raw, local_sha, stage)
    req = urllib.request.Request(
        target,
        data=raw,
        method="POST",
        headers={"Content-Type": "text/plain; charset=utf-8"},
    )
    try:
        with _direct_opener().open(req, timeout=timeout) as resp:
            status = resp.status
            resp_body = resp.read()
            hdr_sha = (resp.headers.get(SHA256_HEADER) or "").strip().upper()
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        raise Refusal(f"known-accounts POST failed: {exc}") from None
    if status != 200:
        raise Refusal(f"known-accounts POST returned HTTP {status}")
    try:
        payload = json.loads(resp_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise Refusal("known-accounts POST response is not valid JSON") from None
    body_sha = str(payload.get("sha256", "")).strip().upper()
    if body_sha != verified_local or hdr_sha != verified_local:
        raise Refusal(
            f"known-accounts POST SHA-256 mismatch: local={verified_local}, "
            f"body={body_sha or 'missing'}, header={hdr_sha or 'missing'}"
        )
    return accounts, verified_local


def fetch_known_accounts(
    url: str,
    stage: int,
    timeout: float = DEFAULT_TIMEOUT_S,
    allow_loopback: bool = False,
):
    """Signing-container GET: fetch list body + SHA-256 and validate via txguards.check_fleet_known_accounts."""
    target = check_aggregator_url(url, stage, allow_loopback=allow_loopback)
    req = urllib.request.Request(target, method="GET")
    try:
        with _direct_opener().open(req, timeout=timeout) as resp:
            status = resp.status
            raw = resp.read()
            hdr_sha = (resp.headers.get(SHA256_HEADER) or "").strip()
    except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
        raise Refusal(f"known-accounts GET failed: {exc}") from None
    if status != 200:
        raise Refusal(f"known-accounts GET returned HTTP {status}")
    if not hdr_sha:
        raise Refusal(f"known-accounts GET response missing {SHA256_HEADER} header")
    accounts, verified = check_fleet_known_accounts(raw, hdr_sha, stage)
    return accounts, verified, raw


class KnownAccountsGate:
    """Fail-closed holder for a signing container (FD-5a L144): refuses signing until GET succeeds."""

    def __init__(self, stage: int):
        if isinstance(stage, bool) or stage not in FLEET_STAGE_ACCOUNT_COUNTS:
            raise Refusal(f"KnownAccountsGate refused: unknown fleet stage {stage!r}")
        self.stage = stage
        self._accounts = None
        self._sha256 = None

    @property
    def loaded(self) -> bool:
        return self._accounts is not None

    @property
    def sha256(self):
        return self._sha256

    def load(self, url: str, timeout: float = DEFAULT_TIMEOUT_S, allow_loopback: bool = False):
        accounts, digest, _raw = fetch_known_accounts(
            url, self.stage, timeout=timeout, allow_loopback=allow_loopback,
        )
        self._accounts = accounts
        self._sha256 = digest
        return accounts, digest

    def require_accounts(self) -> frozenset:
        if self._accounts is None:
            raise Refusal("signing refused: known-accounts list not yet fetched and verified")
        return self._accounts
