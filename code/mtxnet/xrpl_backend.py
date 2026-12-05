"""Real backend: xrpl-py 5.2.0, imported lazily (inside methods), never at module import.

Class and field names follow SCRIPTS-testnet-run.md Block 0 and steps 1-10, checked
against https://github.com/XRPLF/xrpl-py/tree/v5.2.0/xrpl.

submit_and_wait in 5.2.0 raises XRPLReliableSubmissionException for any validated
result other than tesSUCCESS ("Transaction failed: <code>") and for tem* preliminary
results (xrpl/asyncio/transaction/reliable_submission.py). So this backend signs
first (autofill_and_sign) to know the hash, then catches the exception and records
the code, instead of crashing as SCRIPTS' send() would on steps 8-9.

Entry S (gate batch review pass 3 B6): on_signed(tx_hash, fee) runs after signing and the fee gate and before anything is sent,
so the client can write the pre-submit row; any exception after that (a timeout or request failure in the
reliable-submission wait, or a Stop from an unparseable message) reaches the client with that row already written.
TxOutcome.final is False when the code is only a preliminary result (LastLedgerSequence passed): not proven final.
"""
from .client import TxOutcome
from .config import LIBRARY_RPC
from .errors import AccountNotFound, FaucetRefused, Stop
from .txguards import check_endpoint
from .results import parse_result_code

EXPECTED_XRPL_VERSION = "5.2.0"
# Verified in the v5.2.0 tag: class XRPLReliableSubmissionException(XRPLException) is
# defined at xrpl/asyncio/transaction/reliable_submission.py line 23 and re-exported by
# xrpl.asyncio.transaction and xrpl.transaction. It is checked again at runtime against
# the installed package (load_submission_exception) before use.
EXC_MODULE = "xrpl.asyncio.transaction.reliable_submission"
EXC_NAME = "XRPLReliableSubmissionException"


def installed_xrpl_version():
    from importlib.metadata import PackageNotFoundError, version
    try:
        return version("xrpl-py")
    except PackageNotFoundError:
        return None


def load_submission_exception():
    """Find the exception class in the installed xrpl-py, by name, before importing it."""
    import importlib
    v = installed_xrpl_version()
    if v != EXPECTED_XRPL_VERSION:
        raise Stop(f"installed xrpl-py is {v!r}, expected {EXPECTED_XRPL_VERSION}")
    mod = importlib.import_module(EXC_MODULE)
    cls = getattr(mod, EXC_NAME, None)
    if not (isinstance(cls, type) and issubclass(cls, Exception)):
        raise Stop(f"{EXC_MODULE}.{EXC_NAME} not found in installed xrpl-py {v}")
    return cls

RPC_CLASSES = {
    "feature": "Feature", "account_info": "AccountInfo", "account_objects": "AccountObjects",
    "account_lines": "AccountLines", "account_offers": "AccountOffers",
    "deposit_authorized": "DepositAuthorized", "tx": "Tx",
    "server_info": "ServerInfo", "ledger_entry": "LedgerEntry", "ledger": "Ledger", "fee": "Fee",
    "account_channels": "AccountChannels", "channel_verify": "ChannelVerify",     # live rw3 channel runs
    "server_definitions": "ServerDefinitions",  # P1.0 retired-amendment capability check
}


class XrplPyBackend:
    LIBRARY_RPC = LIBRARY_RPC   # calls xrpl-py makes on its own; the FUND list must cover them

    def __init__(self, endpoint):
        self.endpoint = check_endpoint(endpoint)   # before any import or connection
        self._exc = load_submission_exception()     # lazy; verifies version and class
        from xrpl.clients import JsonRpcClient
        self._client = JsonRpcClient(self.endpoint)

    def new_funded_wallet(self):
        from xrpl.constants import CryptoAlgorithm
        from xrpl.wallet import Wallet, generate_faucet_wallet
        w = Wallet.create(algorithm=CryptoAlgorithm.ED25519)
        try:
            w = generate_faucet_wallet(self._client, wallet=w)
        except Exception as e:   # XRPLFaucetException, HTTP errors, timeouts: all "refused"
            raise FaucetRefused(f"{type(e).__name__}: {str(e)[:150]}")
        return w.address, w.seed

    def new_wallet(self):
        """Live runs (C3b.3): a keypair generated locally, no faucet request and no network call."""
        from xrpl.constants import CryptoAlgorithm
        from xrpl.wallet import Wallet
        w = Wallet.create(algorithm=CryptoAlgorithm.ED25519)
        return w.address, w.seed

    def top_up(self, wallet):
        """Request more test XRP for an existing account (no new keys)."""
        from xrpl.wallet import generate_faucet_wallet
        try:
            generate_faucet_wallet(self._client, wallet=wallet)
        except Exception as e:   # noqa: BLE001
            raise FaucetRefused(faucet_failure_text(e))

    def wallet_from_seed(self, seed):
        from xrpl.wallet import Wallet
        return Wallet.from_seed(seed)

    @staticmethod
    def build_tx(tx_type, fields):
        import xrpl.models.transactions as T
        f = dict(fields)
        if tx_type == "AccountSet":
            from xrpl.models.transactions.account_set import AccountSetAsfFlag
            f["set_flag"] = AccountSetAsfFlag(f["set_flag"])
        if tx_type == "DepositPreauth":
            from xrpl.models.transactions.deposit_preauth import Credential
            for k in ("authorize_credentials", "unauthorize_credentials"):
                if f.get(k):
                    f[k] = [Credential(issuer=c["issuer"], credential_type=c["credential_type"]) for c in f[k]]
        return getattr(T, tx_type)(**f)

    def submit(self, tx_type, fields, wallet, fee_gate=None, gate_before_sign=False, on_signed=None):
        from xrpl.transaction import autofill_and_sign, submit_and_wait
        if gate_before_sign:
            # Entry S Stop (rw4 L61): the autofilled Fee is checked before the tx is signed; above the client fee
            # ceiling the gate raises Stop and nothing is signed or sent.
            from xrpl.transaction import autofill, sign
            tx = autofill(self.build_tx(tx_type, fields), self._client)
            fee_gate(str(tx.fee))
            signed = sign(tx, wallet)
            tx_hash, fee = signed.get_hash(), str(signed.fee)
            if on_signed is not None:
                on_signed(tx_hash, fee)              # the pre-submit row (hash known, nothing sent yet)
            return self._send(tx_type, signed, tx_hash, fee, submit_and_wait)
        signed = autofill_and_sign(self.build_tx(tx_type, fields), self._client, wallet)
        # Fee comes from the signed tx: the first testnet run found no Fee field in the tx lookup.
        tx_hash, fee = signed.get_hash(), str(signed.fee)
        if fee_gate:
            fee_gate(fee)            # fee cap checked before anything is sent
        if on_signed is not None:
            on_signed(tx_hash, fee)
        return self._send(tx_type, signed, tx_hash, fee, submit_and_wait)

    def _send(self, tx_type, signed, tx_hash, fee, submit_and_wait):
        try:
            r = submit_and_wait(signed, self._client)
        except self._exc as e:
            msg = str(e)
            code = parse_result_code(msg)
            # Final: a validated result ("Transaction failed: <code>") or a tem preliminary result ("<tem>: ...").
            # "The latest validated ledger sequence ... Prelim result: <code>" is only a preliminary result.
            final = msg.startswith("Transaction failed: ") or (code.startswith("tem") and msg.startswith(code))
            return TxOutcome(tx_hash, code, fee, None, msg[:200], final=final)
        meta = r.result.get("meta", {})
        code = meta.get("TransactionResult")
        if not code:
            raise Stop(f"{tx_type} {tx_hash}: validated response has no TransactionResult")
        return TxOutcome(r.result.get("hash", tx_hash), code, fee, meta.get("delivered_amount"))

    @staticmethod
    def build_request(method, params):
        import xrpl.models.requests as R
        p = dict(params)
        if method == "account_objects" and "type" in p:
            from xrpl.models.requests.account_objects import AccountObjectType
            p["type"] = AccountObjectType(p["type"])
        return getattr(R, RPC_CLASSES[method])(**p)

    def request(self, method, params):
        r = self._client.request(self.build_request(method, params))
        if not r.is_successful():
            if r.result.get("error") == "actNotFound":
                raise AccountNotFound(params.get("account", ""))
            raise Stop(f"{method} failed: {r.result.get('error', r.result)}")
        return r.result


def faucet_failure_text(e):
    """top_up's FaucetRefused text: the exception type and its whole message (httpx's
    "Client error '429 Too Many Requests' ..." stays first, so entry_pilot.http_429_in_cause still finds 429), then,
    when the failure carries an HTTP response, its status, every response header (Retry-After included when sent)
    and the full response body. Nothing is cut. Line breaks inside the body become LF so the RUNLOG row stays one
    line (RunLog.write turns LF into a space); no other character changes."""
    text = f"{type(e).__name__}: {e}"
    try:
        resp = getattr(e, "response", None)
    except Exception:   # noqa: BLE001  (httpx raises RuntimeError when no response was set)
        resp = None
    if resp is None:
        return text
    try:
        status = resp.status_code
    except Exception:   # noqa: BLE001
        status = "unknown"
    try:
        items = list(resp.headers.multi_items())
    except Exception:   # noqa: BLE001
        try:
            items = list(resp.headers.items())
        except Exception:   # noqa: BLE001
            items = []
    headers = "; ".join(f"{k}: {v}" for k, v in items)
    try:
        body = "\n".join(str(resp.text).splitlines())
    except Exception as be:   # noqa: BLE001
        body = f"(body unreadable: {type(be).__name__}: {be})"
    return f"{text} :: HTTP status {status} :: headers: {headers} :: body: {body}"
