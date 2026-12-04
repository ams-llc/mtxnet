"""Fleet claim key — separate from the fleet master (design L66; research Keys).

PublicKey on PaymentChannelCreate = this claim key's public key (PayChannelCreate docs).
Local sign/verify only; no RPC, no seed logging. Unit tests use tempfile seeds.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from mtxnet.errors import Refusal
from mtxnet.fleet_manager.constants import CLAIM_KEY_ENV

try:
    from xrpl.core.binarycodec import encode_for_signing_claim
    from xrpl.core.keypairs import derive_keypair, generate_seed, is_valid_message, sign
except ImportError as e:  # pragma: no cover
    raise ImportError("fleet_manager.claim_key needs xrpl-py (encode_for_signing_claim / keypairs)") from e


@dataclass(frozen=True)
class ClaimKey:
    """In-memory claim key. Never serialize private material into logs or JSON."""
    public_key: str
    _private_key: str
    seed: str  # kept for round-trip tests only; callers should not print it

    def __repr__(self) -> str:
        return f"ClaimKey(public_key={self.public_key!r})"


def generate_claim_key() -> ClaimKey:
    seed = generate_seed()
    pub, priv = derive_keypair(seed)
    return ClaimKey(public_key=pub, _private_key=priv, seed=seed)


def claim_key_from_seed(seed: str) -> ClaimKey:
    if not isinstance(seed, str) or not seed.strip():
        raise Refusal("claim key seed must be a non-empty string")
    pub, priv = derive_keypair(seed.strip())
    return ClaimKey(public_key=pub, _private_key=priv, seed=seed.strip())


_FORBIDDEN_PARTS = frozenset({"signers", "keys", ".env"})


def _refuse_key_path(path: str | Path, op: str, root: str | Path | None = None) -> Path:
    """One path rule for load_claim_key, save_claim_key and store.py (design live rw3, fleet_manager additions).

    Refuses any part (case-insensitive) named signers, keys or .env, and, when root is given, a path that is
    not under root (testnet\\fleetmgr\\ for the live testnet run, node\\fleetmgr\\ for the live node run). Texts name the file only."""
    p = Path(path)
    bad = sorted({x for x in p.parts if x.lower() in _FORBIDDEN_PARTS})
    if bad:
        raise Refusal(f"refusing to {op} {p.name}: a path part is {', '.join(bad)} (live keys\\, signers\\ or .env)")
    if root is not None:
        try:
            p.resolve().relative_to(Path(root).resolve())
        except ValueError:
            raise Refusal(f"refusing to {op} {p.name}: not under the fleet manager root {Path(root).name}") from None
        if any(x.lower() in _FORBIDDEN_PARTS for x in Path(root).parts):
            raise Refusal(f"refusing to {op} {p.name}: the root itself is under keys\\, signers\\ or .env")
    return p


def load_claim_key(path: str | Path | None = None, root: str | Path | None = None) -> ClaimKey:
    """Load from file (MTXNET_FLEETMGR_CLAIM=<seed> or raw seed line) or CLAIM_KEY_ENV.

    Refuse missing/empty. Tests must pass a temp path — never the live testnet\\fleetmgr\\claim.key.
    With root given, the path is required (the environment form is refused) and must be under root.
    """
    if path is None and root is not None:
        raise Refusal(f"claim key path required under the named root (the {CLAIM_KEY_ENV} environment form "
                      "is not checked against a root)")
    env = os.environ.get(CLAIM_KEY_ENV, "").strip()
    if path is None and env:
        return claim_key_from_seed(env)
    if path is None:
        raise Refusal(f"claim key path required (or set {CLAIM_KEY_ENV})")
    p = _refuse_key_path(path, "open", root)
    if not p.is_file():
        raise Refusal(f"claim key file not found: {p}")
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        raise Refusal(f"claim key file empty: {p}")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(f"{CLAIM_KEY_ENV}="):
            return claim_key_from_seed(line.split("=", 1)[1].strip())
        return claim_key_from_seed(line)
    raise Refusal(f"claim key file has no seed line: {p}")


def save_claim_key(key: ClaimKey, path: str | Path, root: str | Path | None = None) -> Path:
    """Write claim seed for test-only use. Parent dirs created. Never call on live keys\\.
    Refuses to overwrite an existing file that holds a different key."""
    p = _refuse_key_path(path, "write", root)
    if p.exists():
        try:
            old = load_claim_key(p, root)
        except Refusal:
            raise Refusal(f"refusing to overwrite {p.name}: it exists and holds no readable claim key") from None
        if old.public_key != key.public_key:
            raise Refusal(f"refusing to overwrite {p.name}: it holds a different claim key ({old.public_key})")
        return p
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"# MTXNET fleet manager claim key (test-only; untracked)\n{CLAIM_KEY_ENV}={key.seed}\n", encoding="utf-8")
    return p


def encode_claim_payload(channel_id: str, amount_drops: int | str) -> bytes:
    """PaymentChannelClaim signing payload (channel + amount). Returns bytes for sign().

    Docs: payment-channels; channel_verify. Amount is cumulative for the channel (design L42).
    """
    ch = _normalize_channel_id(channel_id)
    amt = _normalize_amount(amount_drops)
    hex_str = encode_for_signing_claim({"channel": ch, "amount": amt})
    if not isinstance(hex_str, str):
        raise Refusal("encode_for_signing_claim returned unexpected type")
    return bytes.fromhex(hex_str)


def sign_claim(key: ClaimKey, channel_id: str, amount_drops: int | str) -> str:
    """Sign a cumulative claim; returns hex signature (xrpl-py sign())."""
    if not isinstance(key, ClaimKey):
        raise Refusal("sign_claim needs a ClaimKey")
    payload = encode_claim_payload(channel_id, amount_drops)
    return sign(payload, key._private_key)


def verify_claim(public_key: str, channel_id: str, amount_drops: int | str, signature_hex: str) -> bool:
    """Local verify (same math as channel_verify; no RPC)."""
    if not isinstance(public_key, str) or not public_key:
        raise Refusal("verify_claim needs public_key")
    if not isinstance(signature_hex, str) or not signature_hex:
        raise Refusal("verify_claim needs signature hex")
    payload = encode_claim_payload(channel_id, amount_drops)
    try:
        sig = bytes.fromhex(signature_hex)
    except ValueError as e:
        raise Refusal(f"signature is not hex: {e}") from e
    return bool(is_valid_message(payload, sig, public_key))


def _normalize_channel_id(channel_id: str) -> str:
    if not isinstance(channel_id, str) or not channel_id.strip():
        raise Refusal("channel id must be a non-empty hex string")
    ch = channel_id.strip().upper().replace("0X", "")
    if len(ch) != 64:
        raise Refusal(f"channel id must be 64 hex digits, got len={len(ch)}")
    try:
        int(ch, 16)
    except ValueError:
        raise Refusal("channel id must be hex") from None
    return ch


def _normalize_amount(amount_drops: int | str) -> str:
    if isinstance(amount_drops, bool):
        raise Refusal("amount must be int drops or digit string")
    if isinstance(amount_drops, int):
        if amount_drops < 0:
            raise Refusal("amount must be >= 0 drops")
        return str(amount_drops)
    if isinstance(amount_drops, str) and amount_drops.isdigit():
        return amount_drops
    raise Refusal("amount must be int drops or digit string")
