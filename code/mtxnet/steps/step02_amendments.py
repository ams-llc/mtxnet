"""Step 2: read-only amendment pre-check with `feature`. Kill if any is off."""
from ..config import REQUIRED_AMENDMENTS

STEP = 2
TITLE = "read-only amendment pre-check (feature)"


def run(ctx):
    feats = ctx.client.request("feature")["features"]
    state = {n: any(v.get("name") == n and bool(v.get("enabled")) for v in feats.values())
             for n in REQUIRED_AMENDMENTS}
    ctx.log.write("2", f"feature {state}")
    return {"amendments": state}
