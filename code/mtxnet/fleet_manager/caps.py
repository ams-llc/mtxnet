"""Per-device software caps (design L67; research Caps). Enforced here only — not on-ledger."""
from __future__ import annotations

from dataclasses import dataclass

from mtxnet.errors import Refusal
from mtxnet.fleet_manager.constants import TAG_MAX


@dataclass(frozen=True)
class DeviceCaps:
    daily_cap_drops: int
    allowed_payees: frozenset[str]
    max_claim_increment_drops: int
    tag: int

    def __post_init__(self):
        if not isinstance(self.daily_cap_drops, int) or self.daily_cap_drops < 0:
            raise Refusal("daily_cap_drops must be int >= 0")
        if not isinstance(self.max_claim_increment_drops, int) or self.max_claim_increment_drops < 0:
            raise Refusal("max_claim_increment_drops must be int >= 0")
        if not isinstance(self.tag, int) or not (0 <= self.tag <= TAG_MAX):
            raise Refusal(f"caps.tag must be UInt32, got {self.tag!r}")
        if not isinstance(self.allowed_payees, frozenset):
            object.__setattr__(self, "allowed_payees", frozenset(self.allowed_payees))
        for p in self.allowed_payees:
            if not isinstance(p, str) or not p:
                raise Refusal("allowed_payees entries must be non-empty strings")


class CapTable:
    def __init__(self):
        self._caps: dict[int, DeviceCaps] = {}

    def set(self, caps: DeviceCaps) -> DeviceCaps:
        if not isinstance(caps, DeviceCaps):
            raise Refusal("CapTable.set needs DeviceCaps")
        self._caps[caps.tag] = caps
        return caps

    def get(self, tag: int) -> DeviceCaps:
        if tag not in self._caps:
            raise Refusal(f"no caps for device tag {tag}")
        return self._caps[tag]

    def check(
        self,
        tag: int,
        *,
        payee: str,
        increment_drops: int,
        day_spent_drops: int,
    ) -> None:
        """Refuse if payee not allowed, increment over max, or daily remaining exceeded."""
        caps = self.get(tag)
        if not isinstance(payee, str) or not payee:
            raise Refusal("payee must be a non-empty string")
        if payee not in caps.allowed_payees:
            raise Refusal(f"payee {payee!r} not in allowed_payees for tag {tag}")
        if not isinstance(increment_drops, int) or increment_drops <= 0:
            raise Refusal("increment_drops must be int > 0")
        if increment_drops > caps.max_claim_increment_drops:
            raise Refusal(
                f"increment {increment_drops} exceeds max_claim_increment_drops "
                f"{caps.max_claim_increment_drops} for tag {tag}"
            )
        if not isinstance(day_spent_drops, int) or day_spent_drops < 0:
            raise Refusal("day_spent_drops must be int >= 0")
        remaining = caps.daily_cap_drops - day_spent_drops
        if increment_drops > remaining:
            raise Refusal(
                f"increment {increment_drops} exceeds daily remaining {remaining} "
                f"(cap {caps.daily_cap_drops}, spent {day_spent_drops}) for tag {tag}"
            )
