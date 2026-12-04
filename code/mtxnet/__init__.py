"""MTXNET testnet run: device identity (DID + Credential) and credential-gated
XRP payments on the XRPL testnet.

Built from <project root>\\design\\SCRIPTS-testnet-run.md (rewrite 2) against
<project root>\\design\\DESIGN-testnet-identity-payments.md (rewrite 5).

Importing this package never imports xrpl-py. Only mtxnet.xrpl_backend does, and
only when the runner builds the real backend.
"""
__version__ = "0.1.0"
