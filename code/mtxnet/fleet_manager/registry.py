"""Off-ledger device registry (design L65, L41; FLEET-MANAGER-offledger-specs Registry)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Iterable

from mtxnet.errors import Refusal
from mtxnet.fleet_manager.constants import (
    MODE_ACCOUNT, MODE_TAGGED, MODES, STATE_ACTIVE, STATE_REVOKED, STATES, TAG_FLEET_SETTLEMENT, TAG_MAX,
)


@dataclass(frozen=True)
class DeviceRecord:
    tag: int
    device_public_key: str
    descriptor_hash: str
    mode: str
    state: str = STATE_ACTIVE
    # Account-mode only: classic address of the funded device account (Subject of CredentialCreate).
    account: str = ""

    def __post_init__(self):
        if not isinstance(self.tag, int) or not (0 <= self.tag <= TAG_MAX):
            raise Refusal(f"device tag must be UInt32 0..{TAG_MAX}, got {self.tag!r}")
        if self.tag == TAG_FLEET_SETTLEMENT:
            raise Refusal(f"tag {TAG_FLEET_SETTLEMENT} is reserved for fleet settlement (design L43)")
        if self.mode not in MODES:
            raise Refusal(f"device mode must be {sorted(MODES)}, got {self.mode!r}")
        if self.state not in STATES:
            raise Refusal(f"device state must be {sorted(STATES)}, got {self.state!r}")
        if not isinstance(self.device_public_key, str) or len(self.device_public_key) < 32:
            raise Refusal("device public key must be a non-empty hex/base58 public key string")
        if not isinstance(self.descriptor_hash, str) or len(self.descriptor_hash) != 64:
            raise Refusal("descriptor hash must be 64 hex digits (sha256)")
        try:
            int(self.descriptor_hash, 16)
        except ValueError:
            raise Refusal("descriptor hash must be 64 hex digits (sha256)") from None
        if self.mode == MODE_ACCOUNT and not self.account:
            raise Refusal("account-mode device needs an XRPL account address (CredentialCreate Subject)")
        if self.mode == MODE_TAGGED and self.account:
            raise Refusal("tagged-mode device must not carry an on-ledger account address (design L41)")


class Registry:
    """Authoritative for tagged devices; fleet DIDSet URI = sha256 of the signed snapshot."""

    def __init__(self):
        self._by_tag: dict[int, DeviceRecord] = {}

    def __len__(self):
        return len(self._by_tag)

    def get(self, tag: int) -> DeviceRecord:
        if tag not in self._by_tag:
            raise Refusal(f"registry has no device with tag {tag}")
        return self._by_tag[tag]

    def add(self, rec: DeviceRecord) -> DeviceRecord:
        if not isinstance(rec, DeviceRecord):
            raise Refusal("registry.add needs a DeviceRecord")
        if rec.tag in self._by_tag:
            raise Refusal(f"registry already has tag {rec.tag}")
        self._by_tag[rec.tag] = rec
        return rec

    def revoke(self, tag: int) -> DeviceRecord:
        rec = self.get(tag)
        if rec.state == STATE_REVOKED:
            return rec
        revoked = DeviceRecord(
            tag=rec.tag, device_public_key=rec.device_public_key, descriptor_hash=rec.descriptor_hash,
            mode=rec.mode, state=STATE_REVOKED, account=rec.account,
        )
        self._by_tag[tag] = revoked
        return revoked

    def active(self) -> list[DeviceRecord]:
        return [r for r in self._by_tag.values() if r.state == STATE_ACTIVE]

    def snapshot(self) -> list[dict]:
        """Stable JSON-ready list sorted by tag (for DID URI hashing)."""
        return [asdict(self._by_tag[t]) for t in sorted(self._by_tag)]

    def snapshot_sha256(self) -> str:
        body = json.dumps(self.snapshot(), separators=(",", ":"), sort_keys=True).encode("utf-8")
        return hashlib.sha256(body).hexdigest()

    def did_uri(self) -> str:
        """Fleet DIDSet URI = sha256 of the registry snapshot (design L65)."""
        return self.snapshot_sha256()
