"""One module per design step. Step 6 is intentionally absent.

Step 6 (delegated key rotation via DelegateSet) was removed in design rewrite 5:
"Some permissions cannot be delegated, especially permissions that would allow the
delegate to change cryptographic keys"
(https://xrpl.org/docs/concepts/accounts/permission-delegation). Numbering is kept so
steps 7-10 match SCRIPTS-testnet-run.md. DelegateSet is refused by the tx gate.
"""
from . import (step01_keys_faucet, step02_amendments, step03_did, step04_credential,
               step05_depositauth, step07_gated_payments, step08_negative,
               step09_revocation, step10_close)

STEPS = {m.STEP: m for m in (step01_keys_faucet, step02_amendments, step03_did,
                             step04_credential, step05_depositauth, step07_gated_payments,
                             step08_negative, step09_revocation, step10_close)}
