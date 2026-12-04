"""Off-ledger fleet manager (DESIGN-fleet-and-node.md § fleet-manager; FLEET-MANAGER-offledger-specs).

Unit-testable only: registry, claim key, caps, settlement book. No RPC, faucet, or submit.
"""
from mtxnet.fleet_manager.caps import CapTable, DeviceCaps
from mtxnet.fleet_manager.claim_key import (
    ClaimKey,
    claim_key_from_seed,
    encode_claim_payload,
    generate_claim_key,
    load_claim_key,
    save_claim_key,
    sign_claim,
    verify_claim,
)
from mtxnet.fleet_manager.constants import (
    CLAIM_KEY_REL,
    DEVICE_V1_ASCII,
    DEVICE_V1_HEX,
    MODE_ACCOUNT,
    MODE_TAGGED,
    STATE_ACTIVE,
    STATE_REVOKED,
    TAG_FLEET_SETTLEMENT,
)
from mtxnet.fleet_manager.manager import FleetManager
from mtxnet.fleet_manager.registry import DeviceRecord, Registry
from mtxnet.fleet_manager.settlement import DailySettlePlan, SettlementBook, SignedClaim, utc_today

__all__ = [
    "CLAIM_KEY_REL",
    "CapTable",
    "ClaimKey",
    "DEVICE_V1_ASCII",
    "DEVICE_V1_HEX",
    "DailySettlePlan",
    "DeviceCaps",
    "DeviceRecord",
    "FleetManager",
    "MODE_ACCOUNT",
    "MODE_TAGGED",
    "Registry",
    "STATE_ACTIVE",
    "STATE_REVOKED",
    "SettlementBook",
    "SignedClaim",
    "TAG_FLEET_SETTLEMENT",
    "claim_key_from_seed",
    "encode_claim_payload",
    "generate_claim_key",
    "load_claim_key",
    "save_claim_key",
    "sign_claim",
    "utc_today",
    "verify_claim",
]
