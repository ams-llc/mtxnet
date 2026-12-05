"""GuardedClient sits between the steps and any backend (real xrpl-py or the test
fake). Every gate runs here, so the tests exercise the same checks the run uses:
tx allowlist, RPC allowlist (parsed from FUND), expected result codes (strict funds
kill on any difference), the test-fee cap (checked on the signed fee BEFORE submit),
and faucet refusals in a row."""
from dataclasses import dataclass
from typing import Optional

from .config import ALLOWED_RPC, REJECTED
from .errors import FaucetRefused, Kill, Refusal, StepFailed, Stop
from .txguards import check_endpoint, check_rpc, check_tx


@dataclass
class TxOutcome:
    tx_hash: str
    code: str
    fee_drops: str = ""
    delivered: Optional[str] = None
    raised: Optional[str] = None     # exception text, if submit_and_wait raised
    final: bool = True               # False: a preliminary code only (not validated, not proven final)

    @property
    def ok(self):
        return self.code == "tesSUCCESS"


# Entry S transaction rows (FIELD-FORMS.md L58-L64, gate batch review pass 3 B6)
PENDING_WHAT = " signed, not yet submitted"     # pre-submit row: what "<TxType> signed, not yet submitted; expected X"
PENDING_CODE = "pending"                         # its result code; the tx hash is the signed hash, the fee cell empty
NOT_FINAL = "not final"                          # result code when submit raised after signing, or a prelim code


def code_matches(code, expect):
    """REJECTED (design step 9a, code unverified) matches any non-tesSUCCESS result code."""
    if expect == REJECTED:
        return bool(code) and code != "tesSUCCESS"
    return code == expect


class GuardedClient:
    def __init__(self, backend, allowed_tx, known_addresses, runlog, *, allowed_rpc=ALLOWED_RPC,
                 fee_cap_drops=None, fee_spent=0, strict_codes=False, faucet_allowed=True,
                 faucet_kill_after=None, faucet_streak=0, rules=None, channel_ok=False, channel=None,
                 client_fee_ceiling=None, max_tx=None, part=None, part_fee_cap=None,
                 part_fee_spent=0, fee_ceiling_stop=False, faucet_stop_after=None, pending_rows=False):
        self.endpoint = check_endpoint(backend.endpoint)
        self._b = backend
        self._allowed = frozenset(allowed_tx)
        self.allowed_rpc = frozenset(allowed_rpc)
        self._known = known_addresses        # callable -> iterable of addresses
        self._log = runlog
        self.fee_cap = fee_cap_drops
        self.fee_spent = int(fee_spent)
        self.fee_run = 0
        self.strict = strict_codes
        self.faucet_allowed = faucet_allowed
        self.faucet_kill_after = faucet_kill_after
        # 2026-10-21i-b: refusals in a row carried in from earlier sessions (runlog.faucet_streak); the
        # fleet runner does one run per session and a refused request ends that run.
        self.faucet_streak = int(faucet_streak)
        self.rules = rules
        # G11 (live rw3, channel runs): channel types and their rules; client fee ceiling (K-C8) and the per-run
        # signed-transaction ceiling, both parsed from the run authorization (G9). None keeps testnet runs unchanged.
        self.channel_ok = bool(channel_ok)
        self.channel = channel
        self.client_fee_ceiling = client_fee_ceiling
        self.max_tx = max_tx
        self.tx_run = 0
        # Live per-part fee sub-cap (C3b 10,000 drops): fees of earlier blocks of this part plus this run.
        self.part, self.part_fee_cap, self.part_fee_spent = part, part_fee_cap, int(part_fee_spent)
        # Entry S Stop (rw4 L61): a Fee above the client fee ceiling is a Stop and the tx is not signed (the backend
        # checks the autofilled Fee before signing); "the faucet refusing two requests in a row" is a Stop.
        self.fee_ceiling_stop = bool(fee_ceiling_stop)
        self.faucet_stop_after = faucet_stop_after
        # Entry S (gate batch review pass 3 B6): every signed tx gets a row with its hash before it is sent.
        self.pending_rows = bool(pending_rows)

    def _fee_gate(self, fee):
        fee = int(fee)
        if self.client_fee_ceiling is not None and fee > self.client_fee_ceiling:
            if self.fee_ceiling_stop:
                raise Stop(f"Fee {fee} drops above the client fee ceiling {self.client_fee_ceiling} drops; not signed")
            raise Kill(f"signed Fee {fee} drops above the client fee ceiling {self.client_fee_ceiling} drops")
        if self.fee_cap is not None and self.fee_spent + fee > self.fee_cap:
            raise Kill(f"test-fee cap: {self.fee_spent} spent + {fee} next > cap {self.fee_cap} drops")
        if self.part_fee_cap is not None and self.part_fee_spent + self.fee_run + fee > self.part_fee_cap:
            raise Kill(f"{self.part} fee cap: {self.part_fee_spent + self.fee_run} spent + {fee} next > "
                       f"cap {self.part_fee_cap} drops")

    def submit(self, step, tx_type, fields, wallet, expect="tesSUCCESS"):
        check_tx(tx_type, fields, self._allowed, self._known(), self.rules, channel_ok=self.channel_ok,
                 channel=self.channel)
        if self.max_tx is not None and self.tx_run >= self.max_tx:
            raise Refusal(f"{step} {tx_type}: {self.tx_run} signed transactions this run, the fund allows {self.max_tx}")
        self.tx_run += 1
        if self.pending_rows:
            return self._submit_recorded(step, tx_type, fields, wallet, expect)
        if self.fee_ceiling_stop:
            out = self._b.submit(tx_type, dict(fields), wallet, self._fee_gate, gate_before_sign=True)
        else:
            out = self._b.submit(tx_type, dict(fields), wallet, self._fee_gate)
        charged = (out.code or "").startswith(("tes", "tec"))
        fee = out.fee_drops if charged else "0"
        if charged and str(fee).isdigit():
            self.fee_spent += int(fee)
            self.fee_run += int(fee)
        what = tx_type + (f" ({out.raised})" if out.raised else "") + f"; expected {expect}"
        self._log.write(step, what, out.code, out.tx_hash, fee, out.delivered or "")
        if self.strict and not code_matches(out.code, expect):
            raise Kill(f"{step} {tx_type}: result {out.code} differs from expected {expect}")
        return out

    def _charge(self, fee):
        if str(fee).isdigit():
            self.fee_spent += int(fee)
            self.fee_run += int(fee)

    def _submit_recorded(self, step, tx_type, fields, wallet, expect):
        """Entry S submit (FIELD-FORMS.md L58-L64). The backend signs, runs the fee gate, then calls on_signed: the
        pre-submit row (result code 'pending', the signed hash, no fee) is written before anything is sent. Then the
        final row with the same hash. If submit raises after signing (a timeout or request failure while waiting
        for validation, a Stop from an unparseable answer, Ctrl-C), a row with result code 'not final', the same
        hash and the signed Fee is written, the fee is counted, and the exception goes on. A preliminary code
        (TxOutcome.final False) is written as 'not final (<code>)' with the signed Fee counted."""
        signed = {}

        def on_signed(tx_hash, fee):
            signed.update(hash=str(tx_hash), fee=str(fee))
            self._log.write(step, f"{tx_type}{PENDING_WHAT}; expected {expect}", PENDING_CODE, tx_hash, "", "")
        kw = {"gate_before_sign": True} if self.fee_ceiling_stop else {}
        try:
            out = self._b.submit(tx_type, dict(fields), wallet, self._fee_gate, on_signed=on_signed, **kw)
        except BaseException as e:
            if signed:
                self._charge(signed["fee"])
                self._log.write(step, f"{tx_type} (submit raised after signing: {type(e).__name__}: {str(e)[:150]}); "
                                      f"expected {expect}", NOT_FINAL, signed["hash"], signed["fee"], "")
            raise
        final = getattr(out, "final", True)
        charged = (not final) or (out.code or "").startswith(("tes", "tec"))
        fee = (out.fee_drops or signed.get("fee", "")) if charged else "0"
        if charged:
            self._charge(fee)
        code = out.code if final else f"{NOT_FINAL} ({out.code})"
        what = tx_type + (f" ({out.raised})" if out.raised else "") + f"; expected {expect}"
        self._log.write(step, what, code, out.tx_hash, fee, out.delivered or "")
        if self.strict and not code_matches(out.code, expect):
            raise Kill(f"{step} {tx_type}: result {out.code} differs from expected {expect}")
        return out

    def request(self, method, **params):
        check_rpc(method, self.allowed_rpc)
        return self._b.request(method, params)

    def _faucet(self, call, what):
        if not self.faucet_allowed:
            raise Refusal("FUND does not allow faucet requests")
        try:
            r = call()
        except FaucetRefused as e:
            self.faucet_streak += 1
            self._log.write("1", f"faucet refused ({self.faucet_streak} in a row): {what}: {e}")
            if self.faucet_kill_after and self.faucet_streak >= self.faucet_kill_after:
                raise Kill(f"faucet refused {self.faucet_streak} requests in a row") from e
            if self.faucet_stop_after and self.faucet_streak >= self.faucet_stop_after:
                raise Stop(f"faucet refused {self.faucet_streak} requests in a row") from e
            raise StepFailed(f"faucet refused: {what}") from e
        self.faucet_streak = 0
        return r

    def new_funded_wallet(self):
        """FUND: generate testnet-only keypairs; request test XRP from the faucet."""
        return self._faucet(self._b.new_funded_wallet, "new account")

    def new_wallet(self):
        """C3b.3: generate a keypair locally; no faucet request."""
        return self._b.new_wallet()

    def top_up(self, wallet, name):
        """FUND (long run): more test XRP only when an account is below reserve + N XRP."""
        return self._faucet(lambda: self._b.top_up(wallet), f"top-up {name}")

    def wallet_from_seed(self, seed):
        return self._b.wallet_from_seed(seed)

    @property
    def library_rpc(self):
        return frozenset(getattr(self._b, "LIBRARY_RPC", frozenset()))
