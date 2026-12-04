"""Seed scrubbing for RUNLOG and stdout."""
import re

# XRPL family seeds are base58 and start with 's' (ed25519: 'sEd').
SEED_PATTERN = re.compile(r"\bs[1-9A-HJ-NP-Za-km-z]{24,34}\b")


def contains_secret(text, secrets):
    if any(s and s in text for s in secrets):
        return True
    return bool(SEED_PATTERN.search(text))


def scrub(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "[REDACTED]")
    return SEED_PATTERN.sub("[REDACTED]", text)
