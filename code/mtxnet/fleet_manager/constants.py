"""Constants for the off-ledger fleet manager.

XRPL docs opened for this module (2026-10-23):
- https://xrpl.org/docs/concepts/payment-types/payment-channels
- https://xrpl.org/docs/references/protocol/transactions/types/paymentchannelcreate
- https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/paychannel
- https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/payment-channel-methods/channel_verify
- https://xrpl.org/docs/concepts/transactions/source-and-destination-tags
- https://xrpl.org/docs/concepts/decentralized-storage/credentials
- https://xrpl.org/docs/concepts/decentralized-storage/decentralized-identifiers
- https://xrpl.org/docs/concepts/accounts/depositauth
"""
from __future__ import annotations

# Credential type DEVICE_V1 (config.CRED_TYPE_ASCII). Hex form matches node_runner.
DEVICE_V1_ASCII = "DEVICE_V1"
DEVICE_V1_HEX = DEVICE_V1_ASCII.encode("utf-8").hex().upper()

# Tag 0 reserved for fleet settlement on channels when payee has RequireDest.
TAG_FLEET_SETTLEMENT = 0

MODE_TAGGED = "tagged"
MODE_ACCOUNT = "account"
MODES = frozenset({MODE_TAGGED, MODE_ACCOUNT})

STATE_ACTIVE = "active"
STATE_REVOKED = "revoked"
STATES = frozenset({STATE_ACTIVE, STATE_REVOKED})

# UInt32 max for tags (source-and-destination-tags: 32-bit unsigned integers).
TAG_MAX = 0xFFFF_FFFF

# Test-only claim-key path. Live runs never open this from unit tests;
# tests use a temp directory. Documented in code/README.md.
CLAIM_KEY_REL = r"fleetmgr\claim.key"
# The live runs keep their own claim keys and records in separate subfolders, apart from the plain
# fleet-manager folder (one for the testnet side, one for the node side).
# CLAIM_KEY_DIR_S is a site setting (site_config.py).
# NODE_CLAIM_KEY_DIR_S is a site setting (site_config.py).
CLAIM_KEY_ENV = "MTXNET_FLEETMGR_CLAIM"
