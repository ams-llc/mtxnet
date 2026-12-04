"""Append-only RUNLOG.md writer and reader. Refuses any line that contains a seed.

Long-run funds: one block per run, headed
    ## MTXNET run <n> (fund <fund_id>) started <time>
fund_history() reads those blocks back so the fee cap, the failed-step total, the run
count and "a kill" hold across sessions for the same run authorization."""
import datetime
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .errors import Stop
from .redact import contains_secret

COLUMNS = ("| time (local) | step | what | result code | tx hash | test XRP spent (fee, drops) | delivered (drops) |\n"
           "|---|---|---|---|---|---|---|\n")
HEADER = "# MTXNET testnet RUNLOG\n\n" + COLUMNS
BLOCK_RE = re.compile(r"^## MTXNET run (\d+) \(fund ([0-9a-f]{12})\)")


class RunLog:
    def __init__(self, path, secrets=lambda: (), title="MTXNET testnet RUNLOG"):
        self.title = title
        self.path = Path(path)
        self._secrets = secrets
        self.in_block = False

    def _append(self, text):
        if contains_secret(text, tuple(self._secrets())):
            raise Stop("refused to write a RUNLOG line that contains a seed")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(text)

    def begin_block(self, run_no, fund, total=None, part=None):
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        head = "" if self.path.exists() else f"# {self.title}\n"
        of = f" of {total}" if total else ""
        if part is not None and not PART_RE.fullmatch(str(part)):
            raise ValueError(f"RUNLOG part {part!r}: one of the live design's parts (C1, C3b, C2, C3a)")
        pt = f" part {part}" if part else ""          # G10 (live rw3): after the existing text
        self._append(f"{head}\n## MTXNET run {run_no} (fund {fund}) started {ts}{of}{pt}\n\n{COLUMNS}")
        self.in_block = True

    def write(self, step, what, result="", tx_hash="", fee="", delivered=""):
        cells = [str(c).replace("|", "/").replace("\n", " ") for c in
                 (step, what, result, tx_hash, fee, delivered)]
        ts = datetime.datetime.now().isoformat(timespec="seconds")
        line = f"| {ts} | " + " | ".join(cells) + " |\n"
        if not self.in_block and not self.path.exists():
            line = f"# {self.title}\n\n" + COLUMNS + line
        self._append(line)


PART_RE = re.compile(r"C1|C3b|C2|C3a")
# A run or session summary row that ends in a kill: "session N (Part X) end: KILL", "session N end: KILL",
# "run N part X end: KILL" or "run N end: KILL". The 8th failed step ends this way with no KILL row
# (K-D10), so it counts as the block's kill.
_END_KILL = re.compile(r"^(?:session \d+ (?:\(Part \w+\) )?|run \d+ (?:part \w+ )?)end: KILL\b")
_HEAD_PART = re.compile(r" part (C1|C3b|C2|C3a)\s*$")


@dataclass
class FundHistory:
    runs: int = 0
    fees: int = 0
    failures: int = 0
    kills: int = 0
    # G10 (live rw3): per-part counters from the block head's " part X"; a block without one counts under None
    runs_by_part: dict = field(default_factory=dict)
    fees_by_part: dict = field(default_factory=dict)
    last_part: Optional[str] = None                  # the part of the fund's last block
    last_block_rows: list = field(default_factory=list)   # "what" cells of the fund's last block


def fund_history(text, fund):
    """Counters for one fund. `fund` is an id or an iterable of ids (current id plus legacy
    aliases from config.LEGACY_FUND_IDS)."""
    ids = {fund} if isinstance(fund, str) else set(fund)
    h, inside, killed = FundHistory(), False, False
    for line in (text or "").splitlines():
        m = BLOCK_RE.match(line)
        if m:
            inside, killed = m.group(2) in ids, False
            h.runs += inside
            if inside:
                pm = _HEAD_PART.search(line)
                part = pm.group(1) if pm else None
                h.runs_by_part[part] = h.runs_by_part.get(part, 0) + 1
                h.last_part, h.last_block_rows = part, []
            continue
        if line.startswith("## ") or line.startswith("# "):
            inside = False
            continue
        if not inside or not line.startswith("|") or line.startswith("|---") or "time (local)" in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and cells[5].isdigit():
            h.fees += int(cells[5])
            h.fees_by_part[h.last_part] = h.fees_by_part.get(h.last_part, 0) + int(cells[5])
        what = cells[2] if len(cells) > 2 else ""
        h.last_block_rows.append(what)
        if what.startswith("KILL") or (_END_KILL.match(what) and not killed):
            h.kills += 1                                # a KILL row, or an end: KILL row with none before it
            killed = True
        h.failures += what.startswith("FAILED (")
    return h


FAUCET_REFUSED = "faucet refused ("
FAUCET_ANSWERED = (" generated and funded, address ", " topped up from faucet (")


def faucet_streak(text, fund):
    """Faucet refusals in a row among this fund's faucet requests (2026-10-21i-b; narrowed 2026-10-21j, review
    blocker 2). Testnet kill line: "faucet refusing two requests in
    a row". Only rows that record a faucet request count: a refusal row adds one, an answered request (an
    account generated and funded, or topped up from the faucet) ends the streak. A row with no faucet
    request, a finished step 1 included, leaves the streak as it is. The streak is read from the RUNLOG, so
    it relies on the sealed-prefix SHA check (ledgerstate.Integrity.verify). Reads rows only; writes nothing."""
    ids = {fund} if isinstance(fund, str) else set(fund)
    n, inside = 0, False
    for line in (text or "").splitlines():
        m = BLOCK_RE.match(line)
        if m:
            inside = m.group(2) in ids
            continue
        if line.startswith("## ") or line.startswith("# "):
            inside = False
            continue
        if not inside or not line.startswith("|") or line.startswith("|---") or "time (local)" in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        what = cells[2] if len(cells) > 2 else ""
        if what.startswith(FAUCET_REFUSED):
            n += 1
        elif any(a in what for a in FAUCET_ANSWERED):
            n = 0
    return n
