"""Tests for the real backend's submit wrapper, using stub `xrpl` modules injected into
sys.modules (xrpl-py is not installed). Covers result-code parsing from exception text,
unparseable messages (-> Stop), fee from the signed tx, and the installed-version check."""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mtxnet import xrpl_backend                        # noqa: E402
from mtxnet.errors import Stop                         # noqa: E402
from mtxnet.results import parse_result_code           # noqa: E402

URL = "https://s.altnet.rippletest.net:51234/"


class ParseCode(unittest.TestCase):
    def test_parses_codes(self):
        for msg, code in (("Transaction failed: tecNO_PERMISSION", "tecNO_PERMISSION"),
                          ("Transaction failed: tecBAD_CREDENTIALS", "tecBAD_CREDENTIALS"),
                          ("temBAD_AMOUNT: Can only send positive amounts.", "temBAD_AMOUNT"),
                          ("The latest validated ledger sequence 9 is greater than ... "
                           "Prelim result: terQUEUED", "terQUEUED"),
                          ("Transaction failed: tefPAST_SEQ", "tefPAST_SEQ")):
            with self.subTest(msg=msg):
                self.assertEqual(parse_result_code(msg), code)

    def test_unparseable_is_stop(self):
        for msg in ("Transaction failed: ", "connection reset by peer", "", None,
                    "Transaction failed: TECNO_PERMISSION", "notecNO_PERMISSION"):
            with self.subTest(msg=msg), self.assertRaises(Stop):
                parse_result_code(msg)

    def test_tessuccess_in_exception_is_stop(self):
        with self.assertRaises(Stop):
            parse_result_code("Transaction failed: tesSUCCESS")


class StubXrpl:
    """Installs a minimal fake `xrpl` package. Restores sys.modules on exit."""

    def __init__(self, version="5.2.0", with_class=True):
        self.version, self.with_class = version, with_class
        self.raise_msg = None
        self.response = {"hash": "H", "meta": {"TransactionResult": "tesSUCCESS",
                                               "delivered_amount": "100000"}}

    def __enter__(self):
        self.saved = {k: v for k, v in sys.modules.items() if k == "xrpl" or k.startswith("xrpl.")}
        stub = self

        class XRPLReliableSubmissionException(Exception):
            pass
        self.exc = XRPLReliableSubmissionException

        class Signed:
            fee = "12"

            def get_hash(self):
                return "SIGNEDHASH"

        class Resp:
            def __init__(self, result):
                self.result = result

        def autofill_and_sign(tx, client, wallet):
            return Signed()

        def submit_and_wait(tx, client):
            if stub.raise_msg is not None:
                raise XRPLReliableSubmissionException(stub.raise_msg)
            return Resp(stub.response)

        mods = {n: types.ModuleType(n) for n in (
            "xrpl", "xrpl.asyncio", "xrpl.asyncio.transaction",
            "xrpl.asyncio.transaction.reliable_submission", "xrpl.clients", "xrpl.transaction",
            "xrpl.models", "xrpl.models.transactions")}
        if self.with_class:
            mods["xrpl.asyncio.transaction.reliable_submission"].XRPLReliableSubmissionException = \
                XRPLReliableSubmissionException
        mods["xrpl.clients"].JsonRpcClient = lambda url: ("client", url)
        mods["xrpl.transaction"].autofill_and_sign = autofill_and_sign
        mods["xrpl.transaction"].submit_and_wait = submit_and_wait
        mods["xrpl.models.transactions"].Payment = lambda **f: ("Payment", f)
        sys.modules.update(mods)
        self._orig_version = xrpl_backend.installed_xrpl_version
        xrpl_backend.installed_xrpl_version = lambda: stub.version
        return self

    def __exit__(self, *a):
        xrpl_backend.installed_xrpl_version = self._orig_version
        for k in [k for k in sys.modules if k == "xrpl" or k.startswith("xrpl.")]:
            del sys.modules[k]
        sys.modules.update(self.saved)


PAY = {"account": "rA", "destination": "rB", "amount": "2000000"}


class BackendSubmit(unittest.TestCase):
    def test_rejection_returns_code_and_signed_fee(self):
        with StubXrpl() as s:
            b = xrpl_backend.XrplPyBackend(URL)
            s.raise_msg = "Transaction failed: tecNO_PERMISSION"
            out = b.submit("Payment", PAY, object())
        self.assertEqual((out.code, out.tx_hash, out.fee_drops), ("tecNO_PERMISSION", "SIGNEDHASH", "12"))
        self.assertFalse(out.ok)
        self.assertIn("Transaction failed", out.raised)

    def test_unparseable_exception_is_stop_not_success(self):
        with StubXrpl() as s:
            b = xrpl_backend.XrplPyBackend(URL)
            s.raise_msg = "Transaction failed: something odd"
            with self.assertRaises(Stop):
                b.submit("Payment", PAY, object())

    def test_success_fee_from_signed_tx_when_lookup_has_no_fee(self):
        with StubXrpl() as s:
            b = xrpl_backend.XrplPyBackend(URL)
            self.assertNotIn("Fee", s.response)
            out = b.submit("Payment", dict(PAY, amount="100000"), object())
        self.assertEqual((out.code, out.fee_drops, out.delivered), ("tesSUCCESS", "12", "100000"))

    def test_success_without_result_code_is_stop(self):
        with StubXrpl() as s:
            b = xrpl_backend.XrplPyBackend(URL)
            s.response = {"hash": "H", "meta": {}}
            with self.assertRaises(Stop):
                b.submit("Payment", PAY, object())

    def test_wrong_installed_version_stops(self):
        with StubXrpl(version="4.1.0"), self.assertRaisesRegex(Stop, "expected 5.2.0"):
            xrpl_backend.XrplPyBackend(URL)

    def test_missing_exception_class_stops(self):
        with StubXrpl(with_class=False), self.assertRaisesRegex(Stop, "not found"):
            xrpl_backend.XrplPyBackend(URL)

    def test_stub_cleanup(self):
        before = sys.modules.get("xrpl")
        with StubXrpl():
            self.assertIsNot(sys.modules.get("xrpl"), before)
        self.assertIs(sys.modules.get("xrpl"), before)





class RpcClassMap(unittest.TestCase):
    def test_every_known_rpc_has_a_request_class(self):
        from mtxnet.config import KNOWN_RPC
        from mtxnet.xrpl_backend import RPC_CLASSES
        self.assertLessEqual(set(KNOWN_RPC) - {"submit"}, set(RPC_CLASSES))


if __name__ == "__main__":
    unittest.main()
