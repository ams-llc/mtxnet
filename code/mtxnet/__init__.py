"""MTXNET testnet run: device identity (DID + Credential) and credential-gated
XRP payments on the XRPL testnet.

Built from the project's testnet run scripts against
its identity and payments design.

Importing this package never imports xrpl-py. Only mtxnet.xrpl_backend does, and
only when the runner builds the real backend.
"""
__version__ = "0.1.0"
