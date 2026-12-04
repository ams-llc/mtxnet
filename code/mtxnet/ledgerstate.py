"""Counter integrity for a run authorization (fleet review, blocker 2).

Choice: append-only RUNLOG seals plus monotonic counters, with a genesis marker. Not a hash
chain inside RUNLOG.md: the RUNLOG format stays as the operator's tooling and fund_history() read
it, and a sealed prefix hash catches any edit, truncation or deletion of what was written.

fund-state.json  (testnet\\ or node\\), per fund id:
    runlogs:  {"RUNLOG.md": {"size": <bytes>, "sha256": <hex of those first bytes>}, ...}
    counters: {"runs", "fees", "failures", "kills"}   (never decrease)
fund-genesis.json, per fund id: {"created": <time>, "entry": <path|entry>, "date": <signed Date>}

verify() refuses when:
  * genesis names the fund but fund-state.json is missing, or has no sealed entry for it
  * fund-state.json seals the fund but fund-genesis.json has no marker for it
  * a sealed RUNLOG is missing, shorter than sealed, or its sealed prefix changed
  * the RUNLOGs now show fewer runs / fees / failed steps / kills than the sealed counters
A fund with neither genesis nor seal is a first-ever run (bootstrap): allowed, and the first
seal() records genesis. Check-only never writes.

Residual risk: someone who deletes RUNLOG*.md, fund-state.json AND fund-genesis.json
together resets the counters; one disk cannot prove a file never existed. The signed Date
per entry, the operator's own copy of the RUNLOG and the relay notes are the outside record."""
import datetime
import hashlib
import json
import os
from pathlib import Path

from . import config as cfg
from .errors import Refusal
from .runlog import FundHistory, fund_history

COUNTERS = ("runs", "fees", "failures", "kills")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _load(p, what):
    if not p.is_file():
        return None
    try:
        st = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        raise Refusal(f"{p} is not readable JSON ({e}); refusing rather than resetting the {what}")
    if not isinstance(st, dict) or not isinstance(st.get("funds"), dict):
        raise Refusal(f"{p} has an unexpected shape; refusing rather than resetting the {what}")
    return st


def _write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, p)


class Integrity:
    def __init__(self, root, runlog_names):
        self.root = Path(root)
        self.names = list(runlog_names)
        self.state_p = self.root / cfg.FUND_STATE_NAME
        self.gen_p = self.root / cfg.GENESIS_NAME

    def history(self, ids):
        h = FundHistory()
        for n in self.names:
            p = self.root / n
            if p.is_file():
                x = fund_history(p.read_text(encoding="utf-8", errors="replace"), ids)
                for k in COUNTERS:
                    setattr(h, k, getattr(h, k) + getattr(x, k))
        return h

    def verify(self, pol):
        """Return 'bootstrap' (first-ever: genesis not yet recorded) or 'sealed'."""
        fid = pol.fund_id
        gen = _load(self.gen_p, "genesis markers")
        st = _load(self.state_p, "fee count")
        g = (gen or {}).get("funds", {}).get(fid)
        s = (st or {}).get("funds", {}).get(fid)
        sealed = isinstance(s, dict) and "runlogs" in s
        if g and st is None:
            raise Refusal(f"tamper: {cfg.GENESIS_NAME} records fund {fid} (first seen {g.get('created')}) "
                          f"but {cfg.FUND_STATE_NAME} is missing; refusing rather than counting from zero")
        if g and not sealed:
            raise Refusal(f"tamper: {cfg.GENESIS_NAME} records fund {fid} but {cfg.FUND_STATE_NAME} has no "
                          "sealed entry for it; refusing rather than counting from zero")
        if sealed and not g:
            raise Refusal(f"tamper: {cfg.FUND_STATE_NAME} seals fund {fid} but {cfg.GENESIS_NAME} has no "
                          "genesis marker for it (deleted?)")
        if not sealed:
            return "bootstrap"
        for name, rec in sorted(s["runlogs"].items()):
            p = self.root / name
            if not p.is_file():
                raise Refusal(f"tamper: {name} is missing; it was sealed at {rec['size']} bytes")
            data = p.read_bytes()
            if len(data) < int(rec["size"]):
                raise Refusal(f"tamper: {name} is shorter ({len(data)} bytes) than sealed ({rec['size']} bytes)")
            if _sha(data[: int(rec["size"])]) != rec["sha256"]:
                raise Refusal(f"tamper: {name} changed inside its sealed first {rec['size']} bytes "
                              "(append-only file edited)")
        h = self.history(pol.history_ids)
        c = s.get("counters", {})
        for k in COUNTERS:
            if getattr(h, k) < int(c.get(k, 0)):
                raise Refusal(f"tamper: the RUNLOGs show fewer {k} ({getattr(h, k)}) than sealed "
                              f"({c.get(k)}) for fund {fid}")
        return "sealed"

    def seal(self, pol):
        """Verify, record genesis if first-ever, then seal every RUNLOG present and the counters."""
        self.verify(pol)
        fid = pol.fund_id
        now = datetime.datetime.now().isoformat(timespec="seconds")
        gen = _load(self.gen_p, "genesis markers") or {"version": 1, "funds": {}}
        if fid not in gen["funds"]:
            gen["funds"][fid] = {"created": now, "entry": pol.fund_key[0], "date": pol.fund_key[1]}
            _write(self.gen_p, gen)
        st = _load(self.state_p, "fee count") or {"version": 1, "funds": {}}
        f = st["funds"].setdefault(fid, {"fees": 0, "tx": 0, "sends": []})
        old = f.get("counters", {})
        h = self.history(pol.history_ids)
        f["counters"] = {k: max(getattr(h, k), int(old.get(k, 0))) for k in COUNTERS}
        runlogs = dict(f.get("runlogs", {}))
        for n in self.names:
            p = self.root / n
            if p.is_file():
                data = p.read_bytes()
                runlogs[n] = {"size": len(data), "sha256": _sha(data)}
        f["runlogs"] = runlogs
        f["sealed"] = now
        _write(self.state_p, st)
        return f


def status_line(root, names, pol):
    """For --check-only: never writes."""
    v = Integrity(root, names).verify(pol)
    if v == "bootstrap":
        return (f"counters: first-ever run for fund {pol.fund_id}; genesis would be recorded in "
                f"{cfg.GENESIS_NAME} on the first real run (check-only writes nothing)")
    return f"counters: sealed and verified ({cfg.FUND_STATE_NAME}, {cfg.GENESIS_NAME})"
