"""FleetManager facade: registry + claim key + caps + settlement book (design L64-69)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable

from mtxnet.errors import Refusal
from mtxnet.fleet_manager.caps import CapTable, DeviceCaps
from mtxnet.fleet_manager.claim_key import ClaimKey, sign_claim, verify_claim
from mtxnet.fleet_manager.constants import STATE_ACTIVE, TAG_FLEET_SETTLEMENT
from mtxnet.fleet_manager.registry import DeviceRecord, Registry
from mtxnet.fleet_manager.settlement import DailySettlePlan, SettlementBook, SignedClaim, utc_today


@dataclass
class FleetManager:
    registry: Registry
    claim_key: ClaimKey
    caps: CapTable
    book: SettlementBook
    # Rotation (design live rw3, fleet_manager additions): every known claim key by public key, the key each
    # channel is bound to, and the retired (deleted) channels. claim_key stays the active key.
    claim_keys: dict = field(default_factory=dict)
    channel_keys: dict = field(default_factory=dict)
    retired: set = field(default_factory=set)

    def __post_init__(self):
        if isinstance(self.claim_key, ClaimKey):
            self.claim_keys.setdefault(self.claim_key.public_key, self.claim_key)

    @staticmethod
    def _ch(channel_id: str) -> str:
        if not isinstance(channel_id, str) or not channel_id.strip():
            raise Refusal("channel id must be a non-empty hex string")
        return channel_id.strip().upper()

    def rotate_claim_key(self, new: ClaimKey) -> str:
        """Make new the active key; old keys stay for the channels bound to them. A known key is refused."""
        if not isinstance(new, ClaimKey):
            raise Refusal("rotate_claim_key needs a ClaimKey")
        if new.public_key in self.claim_keys:
            raise Refusal(f"claim key {new.public_key} is already known; rotation needs a new key")
        self.claim_keys[new.public_key] = new
        self.claim_key = new
        return new.public_key

    def bind_channel(self, channel_id: str, public_key: str) -> None:
        """After PaymentChannelCreate tesSUCCESS. A PayChannel PublicKey cannot change: a rebind is refused."""
        ch = self._ch(channel_id)
        if ch in self.retired:
            raise Refusal(f"channel {ch} is retired; it cannot be bound again")
        if public_key not in self.claim_keys:
            raise Refusal(f"bind_channel: public key {public_key} is not a known claim key")
        old = self.channel_keys.get(ch)
        if old is not None and old != public_key:
            raise Refusal(f"channel {ch} is bound to {old}; a PayChannel PublicKey cannot change")
        self.channel_keys[ch] = public_key

    def retire_channel(self, channel_id: str) -> None:
        """After the channel is deleted from the ledger. Signing for it is then refused."""
        ch = self._ch(channel_id)
        if ch not in self.channel_keys:
            raise Refusal(f"channel {ch} is not bound; nothing to retire")
        self.retired.add(ch)

    def key_view(self):
        """(active claim public key, frozenset of keys bound to an open or retired channel): guards G11."""
        return self.claim_key.public_key, frozenset(self.channel_keys.values())

    def _key_for(self, channel_id: str) -> ClaimKey:
        """The key a channel's claims are signed with. Refuses a retired channel. An unbound channel gets the
        active key; the caller binds it (_bind_after) only once the claim is signed."""
        ch = self._ch(channel_id)
        if ch in self.retired:
            raise Refusal(f"channel {ch} is retired; signing refused")
        return self.claim_keys[self.channel_keys.get(ch, self.claim_key.public_key)]

    def _bind_after(self, channel_id: str, key: ClaimKey) -> None:
        if self._ch(channel_id) not in self.channel_keys:     # the first claim binds it (today's behaviour)
            self.bind_channel(channel_id, key.public_key)

    @classmethod
    def create(cls, claim_key: ClaimKey) -> "FleetManager":
        if not isinstance(claim_key, ClaimKey):
            raise Refusal("FleetManager needs a ClaimKey")
        return cls(registry=Registry(), claim_key=claim_key, caps=CapTable(), book=SettlementBook())

    def register_device(self, rec: DeviceRecord, device_caps: DeviceCaps) -> DeviceRecord:
        if device_caps.tag != rec.tag:
            raise Refusal(f"caps.tag {device_caps.tag} != device.tag {rec.tag}")
        self.registry.add(rec)
        self.caps.set(device_caps)
        return rec

    def revoke_device(self, tag: int) -> DeviceRecord:
        return self.registry.revoke(tag)

    def fleet_did_uri(self) -> str:
        return self.registry.did_uri()

    def sign_device_claim(
        self,
        *,
        channel_id: str,
        device_tag: int,
        payee: str,
        increment_drops: int,
        now: datetime | None = None,
    ) -> SignedClaim:
        """Cap-check, book, and sign cumulative channel claim for one device increment."""
        rec = self.registry.get(device_tag)
        if rec.state != STATE_ACTIVE:
            raise Refusal(f"device tag {device_tag} is {rec.state}; refuse claim")
        key = self._key_for(channel_id)
        day = utc_today(now)
        day_spent = self.book.get_day(channel_id, day).device_spent(device_tag)
        self.caps.check(
            device_tag,
            payee=payee,
            increment_drops=increment_drops,
            day_spent_drops=day_spent,
        )
        self.book.record_claim(
            channel_id=channel_id,
            device_tag=device_tag,
            day=day,
            increment_drops=increment_drops,
        )
        cumulative = self.book.channel_cumulative(channel_id)
        sig = sign_claim(key, channel_id, cumulative)
        self._bind_after(channel_id, key)
        return SignedClaim(
            channel_id=channel_id.strip().upper(),
            amount_drops=cumulative,
            signature_hex=sig,
            public_key=key.public_key,
            device_tag=device_tag,
            day=day,
            increment_drops=increment_drops,
            payee=payee,
        )

    def verify_signed_claim(self, claim: SignedClaim) -> bool:
        return verify_claim(claim.public_key, claim.channel_id, claim.amount_drops, claim.signature_hex)

    def plan_daily_settle(
        self,
        channel_id: str,
        day: str | None = None,
        *,
        now: datetime | None = None,
    ) -> DailySettlePlan:
        """One PaymentChannelClaim/day/channel.

        Signs Balance = channel lifetime cumulative (PayChannelClaim Balance is monotonic).
        Day book must have activity; refuse double-settle for the same day.
        """
        if day is None:
            day = utc_today(now)
        key = self._key_for(channel_id)
        book = self.book.get_day(channel_id, day)
        if book.settled:
            raise Refusal(f"channel already settled for {day}")
        if book.channel_cumulative_drops <= 0:
            raise Refusal(f"no claims to settle for channel day {day}")
        balance = self.book.channel_cumulative(channel_id)
        if balance <= 0:
            raise Refusal(f"channel cumulative is zero; refuse settle")
        sig = sign_claim(key, channel_id, balance)
        self._bind_after(channel_id, key)
        self.book.mark_settled(channel_id, day, balance)
        return DailySettlePlan(
            channel_id=channel_id.strip().upper(),
            day=day,
            balance_drops=balance,
            public_key=key.public_key,
            signature_hex=sig,
            destination_tag=TAG_FLEET_SETTLEMENT,
        )

    def credential_create_fields(self, device_tag: int) -> dict:
        """Prep dict for CredentialCreate (Issuer=fleet, Subject=device account). No submit."""
        from mtxnet.fleet_manager.constants import DEVICE_V1_HEX, MODE_ACCOUNT
        rec = self.registry.get(device_tag)
        if rec.mode != MODE_ACCOUNT:
            raise Refusal("CredentialCreate prep only for account-mode devices (design L41)")
        if not rec.account:
            raise Refusal("account-mode device missing Subject account")
        return {
            "TransactionType": "CredentialCreate",
            "Subject": rec.account,
            "CredentialType": DEVICE_V1_HEX,
            # Expiration left to caller (design: now+7d on live steps)
        }

    def did_set_fields(self) -> dict:
        """Prep dict for DIDSet on the fleet account. URI = registry snapshot sha256."""
        return {
            "TransactionType": "DIDSet",
            "URI": self.fleet_did_uri(),
        }
