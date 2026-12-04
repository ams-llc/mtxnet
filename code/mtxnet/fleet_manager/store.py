"""Fleet manager persistence (DESIGN-live-recovery-reset.md rw3, "New module store.py").

save_state / load_state write and read one JSON file under a named root (testnet\\fleetmgr\\ for the live testnet run,
node\\fleetmgr\\ for the live node run). The file holds no seed: public keys and key file names only. Key files sit
beside it: the first key is claim.key, a rotated key claim-<first 16 hex of its public key>.key.
Local files only: no RPC, faucet, submit or network.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from pathlib import Path

from mtxnet.errors import Refusal
from mtxnet.fleet_manager.caps import CapTable, DeviceCaps
from mtxnet.fleet_manager.claim_key import ClaimKey, _refuse_key_path, load_claim_key, save_claim_key
from mtxnet.fleet_manager.manager import FleetManager
from mtxnet.fleet_manager.registry import DeviceRecord, Registry
from mtxnet.fleet_manager.settlement import ChannelDayBook, DeviceDayBucket, SettlementBook

SCHEMA = 1
FIRST_KEY_FILE = "claim.key"


def key_file_name(fm: FleetManager, public_key: str) -> str:
    """claim.key for the first key the manager knew, claim-<16 hex>.key for each rotated one."""
    first = next(iter(fm.claim_keys))
    return FIRST_KEY_FILE if public_key == first else f"claim-{public_key[:16].upper()}.key"


def _book_rows(book: SettlementBook) -> dict:
    days = []
    for (ch, day), b in sorted(book._days.items()):
        days.append({"channel_id": ch, "day": day, "cumulative": b.channel_cumulative_drops, "settled": b.settled,
                     "settle_balance": b.settle_balance_drops,
                     "by_device": [{"tag": t, "spent": d.spent_drops, "count": d.claim_count}
                                   for t, d in sorted(b.by_device.items())]})
    return {"days": days, "channel_total": dict(sorted(book._channel_total.items()))}


def _caps_rows(caps: CapTable) -> list:
    return [{"tag": c.tag, "daily_cap_drops": c.daily_cap_drops, "allowed_payees": sorted(c.allowed_payees),
             "max_claim_increment_drops": c.max_claim_increment_drops} for _, c in sorted(caps._caps.items())]


def save_state(fm: FleetManager, path, root, records=None) -> str:
    """Write state JSON (tmp + os.replace) and <path>.sha256; returns the hex of the file bytes. Missing key
    files are written beside it (save_claim_key refuses to overwrite a different key). records: optional
    JSON-ready run records (address map, expected ledger objects), never seeds."""
    p = _refuse_key_path(path, "write state", root)
    root = Path(root)
    keys = []
    for pub, key in fm.claim_keys.items():
        name = key_file_name(fm, pub)
        save_claim_key(key, root / name, root)
        keys.append({"public_key": pub, "file": name})
    data = {
        "schema": SCHEMA,
        "saved_local": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "registry": fm.registry.snapshot(),
        "caps": _caps_rows(fm.caps),
        "book": _book_rows(fm.book),
        "channels": {ch: {"public_key": pub, "state": "retired" if ch in fm.retired else "open"}
                     for ch, pub in sorted(fm.channel_keys.items())},
        "claim_keys": keys,
        "active_claim_key": fm.claim_key.public_key,
        "snapshot_sha256": fm.registry.snapshot_sha256(),
    }
    if records is not None:
        data["records"] = records
    body = (json.dumps(data, indent=1, sort_keys=True) + "\n").encode("utf-8")
    secrets = [k.seed for k in fm.claim_keys.values() if k.seed]
    if any(s.encode() in body for s in secrets):            # S6: a seed must never reach the file
        raise Refusal("state JSON would hold a claim key seed; not written")
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_bytes(body)
    os.replace(tmp, p)
    digest = hashlib.sha256(body).hexdigest()
    p.with_name(p.name + ".sha256").write_text(digest + "\n", encoding="utf-8")
    return digest


def _read_checked(path, root) -> dict:
    p = _refuse_key_path(path, "open state", root)
    if not p.is_file():
        raise Refusal(f"fleet manager state {p.name} not found")
    side = p.with_name(p.name + ".sha256")
    if not side.is_file():
        raise Refusal(f"fleet manager state {p.name}: no {side.name} sidecar")
    body = p.read_bytes()
    if hashlib.sha256(body).hexdigest() != side.read_text(encoding="utf-8").strip().lower():
        raise Refusal(f"fleet manager state {p.name}: SHA-256 does not match {side.name}")
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise Refusal(f"fleet manager state {p.name} is not JSON: {type(e).__name__}") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise Refusal(f"fleet manager state {p.name}: schema must be {SCHEMA}")
    return data


def read_records(path, root):
    """The records field after the same path, sidecar and schema checks (None when absent)."""
    return _read_checked(path, root).get("records")


def load_state(path, root) -> FleetManager:
    data = _read_checked(path, root)
    root = Path(root)
    try:
        reg = Registry()
        for row in data["registry"]:
            reg.add(DeviceRecord(**row))
        if reg.snapshot_sha256() != data["snapshot_sha256"]:
            raise Refusal("fleet manager state: rebuilt registry snapshot_sha256 differs from the stored one")
        caps = CapTable()
        for c in data["caps"]:
            caps.set(DeviceCaps(daily_cap_drops=c["daily_cap_drops"], allowed_payees=frozenset(c["allowed_payees"]),
                                max_claim_increment_drops=c["max_claim_increment_drops"], tag=c["tag"]))
        book = SettlementBook()
        for d in data["book"]["days"]:
            b = ChannelDayBook(channel_id=d["channel_id"], day=d["day"], channel_cumulative_drops=int(d["cumulative"]),
                               settled=bool(d["settled"]), settle_balance_drops=d["settle_balance"])
            for x in d["by_device"]:
                b.by_device[int(x["tag"])] = DeviceDayBucket(int(x["tag"]), int(x["spent"]), int(x["count"]))
            book._days[book._key(d["channel_id"], d["day"])] = b
        book._channel_total = {k: int(v) for k, v in data["book"]["channel_total"].items()}
        keys = {}
        for k in data["claim_keys"]:
            name = k["file"]
            if Path(name).name != name:
                raise Refusal(f"fleet manager state: key file {name!r} must be a bare file name")
            key = load_claim_key(root / name, root)
            if key.public_key != k["public_key"]:
                raise Refusal(f"fleet manager state: {name} holds {key.public_key}, the state says {k['public_key']}")
            keys[key.public_key] = key
        active = data["active_claim_key"]
        if active not in keys:
            raise Refusal("fleet manager state: the active claim key is not among the key files")
        chans, retired = {}, set()
        for ch, row in data["channels"].items():
            if row["public_key"] not in keys:
                raise Refusal(f"fleet manager state: channel {ch} is bound to an unknown key")
            if row["state"] not in ("open", "retired"):
                raise Refusal(f"fleet manager state: channel {ch} state {row['state']!r}")
            chans[ch] = row["public_key"]
            if row["state"] == "retired":
                retired.add(ch)
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise Refusal(f"fleet manager state: bad field ({type(e).__name__}: {str(e)[:80]})") from None
    return FleetManager(registry=reg, claim_key=keys[active], caps=caps, book=book, claim_keys=keys,
                        channel_keys=chans, retired=retired)
