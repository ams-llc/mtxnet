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

R15 (DESIGN-repath-g 781FB300): fund-genesis.json and fund-state.json stay history; nothing is rekeyed.
verify() and status_line() look up the marker and seal for every id in pol.history_ids, current id
first. A fund whose current id has neither but whose legacy id has one is checked by the rules above
against that legacy record: 'sealed' or a tamper Refusal, never 'bootstrap'. seal() then writes the
current id's marker with "legacy": [legacy ids found] and never edits an existing marker.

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
        self.verified_id = None                         # R15: set by verify()

    def history(self, ids):
        h = FundHistory()
        for n in self.names:
            p = self.root / n
            if p.is_file():
                x = fund_history(p.read_text(encoding="utf-8", errors="replace"), ids)
                for k in COUNTERS:
                    setattr(h, k, getattr(h, k) + getattr(x, k))
        return h

    @staticmethod
    def _ids(pol):
        return [pol.fund_id] + [i for i in getattr(pol, "history_ids", ()) if i != pol.fund_id]

    def _record(self, pol, gen, st):
        """R15: (id, marker, seal) of the current id if it has either, else of the first legacy id that has."""
        gf, sf = (gen or {}).get("funds", {}), (st or {}).get("funds", {})
        for fid in self._ids(pol):
            if gf.get(fid) is not None or sf.get(fid) is not None:
                return fid, gf.get(fid), sf.get(fid)
        return pol.fund_id, None, None

    def _legacy(self, pol, gen, st):
        gf, sf = (gen or {}).get("funds", {}), (st or {}).get("funds", {})
        return [i for i in self._ids(pol)[1:] if gf.get(i) is not None or sf.get(i) is not None]

    def verify(self, pol):
        """Return 'bootstrap' (first-ever: genesis not yet recorded) or 'sealed'."""
        gen = _load(self.gen_p, "genesis markers")
        st = _load(self.state_p, "fee count")
        fid, g, s = self._record(pol, gen, st)          # R15 (repath-g)
        self.verified_id = fid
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
        st = _load(self.state_p, "fee count") or {"version": 1, "funds": {}}
        legacy = self._legacy(pol, gen, st)             # R15 (repath-g)
        if fid not in gen["funds"]:
            marker = {"created": now, "entry": pol.fund_key[0], "date": pol.fund_key[1]}
            if legacy:
                marker["legacy"] = legacy
            gen["funds"][fid] = marker
            _write(self.gen_p, gen)
        f = st["funds"].setdefault(fid, {"fees": 0, "tx": 0, "sends": []})
        old = dict(f.get("counters", {}))
        for lid in legacy:                               # R15: a path move never lowers a sealed counter
            lc = (st["funds"].get(lid) or {}).get("counters", {})
            for k in COUNTERS:
                old[k] = max(int(old.get(k, 0)), int(lc.get(k, 0)))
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
    integ = Integrity(root, names)
    v = integ.verify(pol)                               # R15: through pol.history_ids
    if v == "bootstrap":
        return (f"counters: first-ever run for fund {pol.fund_id}; genesis would be recorded in "
                f"{cfg.GENESIS_NAME} on the first real run (check-only writes nothing)")
    via = "" if integ.verified_id in (None, pol.fund_id) else f"; legacy record {integ.verified_id} (R15)"
    return f"counters: sealed and verified ({cfg.FUND_STATE_NAME}, {cfg.GENESIS_NAME}){via}"
