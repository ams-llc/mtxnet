# MTXNET

MTXNET is a prototype for device identity and machine-to-machine payments on the XRP Ledger (XRPL). It runs only on the XRPL testnet and on a stand-alone local xrpld node. There is no mainnet support, and no real funds are used.

## What it does

- **Device identity.** Each device account gets an on-ledger DID, and an issuer account grants it a Credential. Receiving accounts use Deposit Authorization, so they accept payments only from devices holding a valid Credential.
- **Credential-gated payments.** XRP payments between devices, plus the cases that must fail: payments without a Credential, and payments after a Credential is revoked.
- **Payment channels.** An off-ledger fleet manager keeps a device registry, signs payment-channel claims under per-device spending caps, and builds one settlement plan per channel per day.
- **Fleet multi-sign.** Fleet accounts are designed to be controlled by a multi-signature signer list, so no single key can move fleet funds.

The XRPL client is pinned to the testnet endpoint `https://s.altnet.rippletest.net:51234/` and checks every endpoint, transaction type and request against fixed allowlists before anything is sent. The run tooling that submits transactions, testnet keys and run logs are not part of this repository.

## Layout

| Path | Contents |
|---|---|
| `code/mtxnet/` | Library: guarded XRPL client, transaction guards, xrpl-py backend, ledger reconciliation, run log, key loading and redaction |
| `code/mtxnet/steps/` | Testnet steps: keys and faucet, amendment check, DID, Credential, Deposit Authorization, gated payments, negative cases, revocation, close |
| `code/mtxnet/fleet_manager/` | Off-ledger fleet manager: registry, claim signing, caps, settlement |
| `code/tests/` | unittest suite with fake ledger backends |
| `code/CHANGELOG-public.md` | Change history |

## Running the tests

Requires Python 3.12 on Windows. xrpl-py 5.2.0 is needed only for `test_real_xrpl.py`, which is skipped when it is not installed.

```powershell
cd code
python -m venv .venv
.venv\Scripts\python.exe -m pip install xrpl-py==5.2.0
.venv\Scripts\python.exe -m unittest discover -s tests -t .
```

The tests use fake ledger backends and temporary directories. They do not submit transactions.

## Owner

Copyright (c) 2026 Advanced Modern Solutions LLC. All rights reserved.

Use of this software is governed by the MTXNET Evaluation License in [EVALUATION-LICENSE.md](EVALUATION-LICENSE.md). Downloading, installing, running or modifying it means you accept that license.

Contact: dev@ams-llc.us
