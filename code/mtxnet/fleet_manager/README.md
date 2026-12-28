# Fleet manager (off-ledger)

Off-ledger fleet management for the device fleet: registry, claim keys, caps and settlement.

## Modules

| Module | Role |
|--------|------|
| `registry` | tag, device pubkey, descriptor hash, mode `tagged`\|`account`, state `active`\|`revoked` |
| `claim_key` | claim key ≠ fleet master; local sign/verify of PaymentChannelClaim payloads |
| `caps` | daily drops, allowed payees, max increment, tag — software only |
| `settlement` | book per channel × device × day; one settle plan / channel / day |
| `manager` | facade: register, sign claims, plan daily settle, DIDSet/CredentialCreate prep |

## Key path (test-only)

`claim.key` in the fleet-manager folder of the testnet root (untracked). Format:

```
MTXNET_FLEETMGR_CLAIM=<seed>
```

Or set env `MTXNET_FLEETMGR_CLAIM`. Unit tests use tempdirs only; they refuse signer key folders and `.env` files.

## XRPL primitives (docs opened)

- Payment Channels / PaymentChannelCreate / PayChannel / channel_verify
- Source and Destination Tags (UInt32; tag 0 = fleet settlement)
- Credentials (DEVICE_V1) / DIDs / DepositAuth

No RPC, faucet, live submit, or seeds in this package. Settlement plan fields are for a later submit step.

Daily settle `Balance` = channel **lifetime** cumulative (PayChannelClaim is monotonic), while the book still attributes spend per device per day.
