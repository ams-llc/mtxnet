"""Constants for the off-ledger fleet manager (DESIGN-fleet-and-node.md L64-69; FLEET-MANAGER-offledger-specs).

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

# Credential type DEVICE_V1 (design L7, L23; config.CRED_TYPE_ASCII). Hex form matches node_runner.
DEVICE_V1_ASCII = "DEVICE_V1"
DEVICE_V1_HEX = DEVICE_V1_ASCII.encode("utf-8").hex().upper()

# Tag 0 reserved for fleet settlement on channels when payee has RequireDest (design L43).
TAG_FLEET_SETTLEMENT = 0

MODE_TAGGED = "tagged"
MODE_ACCOUNT = "account"
MODES = frozenset({MODE_TAGGED, MODE_ACCOUNT})

STATE_ACTIVE = "active"
STATE_REVOKED = "revoked"
STATES = frozenset({STATE_ACTIVE, STATE_REVOKED})

# UInt32 max for tags (source-and-destination-tags: 32-bit unsigned integers).
TAG_MAX = 0xFFFF_FFFF

# Test-only claim-key path (design L69). Live runs never open this from unit tests;
# tests use a temp directory. Documented in code/README.md.
CLAIM_KEY_REL = r"testnet\fleetmgr\claim.key"
# Entry S (S rw4 L56): its claim keys and records live only in testnet\fleetmgr\entryS\, apart from the plain live
# testnet\fleetmgr\ (and node\fleetmgr\entryS\ on the node side, L58).
CLAIM_KEY_DIR_S = r"testnet\fleetmgr\entryS"
NODE_CLAIM_KEY_DIR_S = r"node\fleetmgr\entryS"
CLAIM_KEY_ENV = "MTXNET_FLEETMGR_CLAIM"
