"""Settlement book: per channel × device × day (design L68; research Settlement).

Tracks off-ledger cumulative claims. Daily settle emits ONE PaymentChannelClaim
descriptor per channel (Balance = channel cumulative); no submit here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone

from mtxnet.errors import Refusal


def utc_today(now: datetime | None = None) -> str:
    """ISO date YYYY-MM-DD in UTC (settlement day key)."""
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).date().isoformat()


@dataclass
class DeviceDayBucket:
    device_tag: int
    spent_drops: int = 0
    claim_count: int = 0


@dataclass
class ChannelDayBook:
    channel_id: str
    day: str
    by_device: dict[int, DeviceDayBucket] = field(default_factory=dict)
    channel_cumulative_drops: int = 0
    settled: bool = False
    settle_balance_drops: int | None = None

    def device_spent(self, tag: int) -> int:
        b = self.by_device.get(tag)
        return 0 if b is None else b.spent_drops


@dataclass(frozen=True)
class SignedClaim:
    channel_id: str
    amount_drops: int
    signature_hex: str
    public_key: str
    device_tag: int
    day: str
    increment_drops: int
    payee: str


@dataclass(frozen=True)
class DailySettlePlan:
    """Ready-to-build PaymentChannelClaim fields. Caller submits (not this module)."""
    channel_id: str
    day: str
    balance_drops: int
    public_key: str
    signature_hex: str
    # DestinationTag 0 reserved for fleet settlement when RequireDest (design L43).
    destination_tag: int = 0


class SettlementBook:
    def __init__(self):
        # key: (channel_id_upper, day)
        self._days: dict[tuple[str, str], ChannelDayBook] = {}
        # running channel total across days (ledger Amount ceiling checked by caller)
        self._channel_total: dict[str, int] = {}

    def _key(self, channel_id: str, day: str) -> tuple[str, str]:
        ch = channel_id.strip().upper()
        if len(ch) != 64:
            raise Refusal("channel_id must be 64 hex digits")
        if not isinstance(day, str) or len(day) != 10:
            raise Refusal("day must be YYYY-MM-DD")
        try:
            date.fromisoformat(day)
        except ValueError as e:
            raise Refusal(f"day must be YYYY-MM-DD: {e}") from e
        return ch, day

    def get_day(self, channel_id: str, day: str) -> ChannelDayBook:
        k = self._key(channel_id, day)
        if k not in self._days:
            self._days[k] = ChannelDayBook(channel_id=k[0], day=k[1])
        return self._days[k]

    def channel_cumulative(self, channel_id: str) -> int:
        ch = channel_id.strip().upper()
        return self._channel_total.get(ch, 0)

    def record_claim(
        self,
        *,
        channel_id: str,
        device_tag: int,
        day: str,
        increment_drops: int,
    ) -> ChannelDayBook:
        if not isinstance(increment_drops, int) or increment_drops <= 0:
            raise Refusal("increment_drops must be int > 0")
        if not isinstance(device_tag, int):
            raise Refusal("device_tag must be int")
        book = self.get_day(channel_id, day)
        if book.settled:
            raise Refusal(f"channel {book.channel_id} day {day} already settled; refuse new claims")
        bucket = book.by_device.get(device_tag)
        if bucket is None:
            bucket = DeviceDayBucket(device_tag=device_tag)
            book.by_device[device_tag] = bucket
        bucket.spent_drops += increment_drops
        bucket.claim_count += 1
        book.channel_cumulative_drops += increment_drops
        ch = book.channel_id
        self._channel_total[ch] = self._channel_total.get(ch, 0) + increment_drops
        return book

    def mark_settled(self, channel_id: str, day: str, balance_drops: int) -> ChannelDayBook:
        """Mark day settled. balance_drops must equal channel lifetime cumulative (PayChan Balance)."""
        book = self.get_day(channel_id, day)
        if book.settled:
            raise Refusal(f"channel {book.channel_id} day {day} already settled")
        if book.channel_cumulative_drops == 0:
            raise Refusal("refuse settle with zero day activity")
        lifetime = self._channel_total.get(book.channel_id, 0)
        if balance_drops != lifetime:
            raise Refusal(
                f"settle balance {balance_drops} != channel lifetime cumulative {lifetime}"
            )
        if balance_drops < book.channel_cumulative_drops:
            raise Refusal("settle balance below day cumulative")
        book.settled = True
        book.settle_balance_drops = balance_drops
        return book
