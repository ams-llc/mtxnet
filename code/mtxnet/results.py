"""Parse engine result codes out of xrpl-py exception text. No xrpl import.

xrpl-py 5.2.0 raises XRPLReliableSubmissionException("Transaction failed: tecX") for a
validated non-tesSUCCESS result, and "temX: <message>" for a malformed preliminary
result (xrpl/asyncio/transaction/reliable_submission.py lines 43-114 at tag v5.2.0).
The first testnet run (<project root>\\testnet\\RUNLOG.md) saw the first form.
"""
import re

from .errors import Stop

RESULT_CODE_RE = re.compile(r"\b(te[cfmlr][A-Z][A-Z0-9_]*|tes[A-Z][A-Z0-9_]*)\b")


def parse_result_code(message):
    """Return the engine result code named in the message. Raise Stop if there is none:
    an unparseable failure is never treated as success or as a clean rejection."""
    m = RESULT_CODE_RE.search(message or "")
    if not m:
        raise Stop(f"submit raised without a parseable result code: {str(message)[:200]!r}")
    if m.group(1) == "tesSUCCESS":
        raise Stop(f"submit raised but names tesSUCCESS; refusing to guess: {str(message)[:200]!r}")
    return m.group(1)
