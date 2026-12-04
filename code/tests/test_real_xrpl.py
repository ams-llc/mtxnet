"""Real xrpl-py 5.2.0 model tests. Skipped unless xrpl-py 5.2.0 is importable
(e.g. in code\\.venv). No signing, no wallets, no network: every transaction and
request the steps build is constructed with the real classes, validated, and
serialized (to_xrpl + binary encode, which needs no keys)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

try:
    from importlib.metadata import version as _v
    HAVE_XRPL = _v("xrpl-py") == "5.2.0"
except Exception:   # noqa: BLE001
    HAVE_XRPL = False

from mtxnet.config import (ACCOUNT_NAMES, ASF_DEPOSIT_AUTH, CRED_TYPE_HEX,   # noqa: E402
                           NEGATIVE_AMOUNT_DROPS, STEP7_AMOUNT_DROPS)
from mtxnet.errors import Stop                                               # noqa: E402
from mtxnet.results import parse_result_code                                 # noqa: E402

URL = "https://s.altnet.rippletest.net:51234/"
CRED_ID = "48546EC661865009B9FF94C98F68FB92CA7ADC4A54D207C7AC5EECB018880390"


def addresses():
    # Deterministic, keyless classic addresses from fixed 20-byte account IDs.
    from xrpl.core.addresscodec import encode_classic_address
    return {n: encode_classic_address(bytes([i + 1]) * 20) for i, n in enumerate(ACCOUNT_NAMES)}


@unittest.skipUnless(HAVE_XRPL, "xrpl-py 5.2.0 not installed")
class RealModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mtxnet.xrpl_backend import XrplPyBackend
        cls.B = XrplPyBackend
        cls.A = addresses()

    def check(self, model, expect):
        from xrpl.core.binarycodec import encode
        self.assertTrue(model.is_valid())
        x = model.to_xrpl()
        for k, v in expect.items():
            self.assertEqual(x[k], v, k)
        self.assertTrue(encode(x))        # binary field names/types accepted
        return x

    def test_didset(self):
        uri = ("sha256:" + "ab" * 32).encode().hex()
        self.check(self.B.build_tx("DIDSet", {"account": self.A["DEVICE_A"], "uri": uri}),
                   {"TransactionType": "DIDSet", "URI": uri})
        self.assertLessEqual(len(uri), 256)

    def test_credential_create_accept_delete(self):
        A = self.A
        self.check(self.B.build_tx("CredentialCreate", {"account": A["ISSUER"], "subject": A["DEVICE_A"],
                                   "credential_type": CRED_TYPE_HEX}),
                   {"TransactionType": "CredentialCreate", "Subject": A["DEVICE_A"],
                    "CredentialType": CRED_TYPE_HEX})
        self.check(self.B.build_tx("CredentialAccept", {"account": A["DEVICE_A"], "issuer": A["ISSUER"],
                                   "credential_type": CRED_TYPE_HEX}),
                   {"TransactionType": "CredentialAccept", "Issuer": A["ISSUER"]})
        self.check(self.B.build_tx("CredentialDelete", {"account": A["ISSUER"], "subject": A["DEVICE_A"],
                                   "credential_type": CRED_TYPE_HEX}),
                   {"TransactionType": "CredentialDelete", "Subject": A["DEVICE_A"]})

    def test_accountset_deposit_auth(self):
        from xrpl.models.transactions.account_set import AccountSetAsfFlag
        tx = self.B.build_tx("AccountSet", {"account": self.A["DEVICE_B"], "set_flag": ASF_DEPOSIT_AUTH})
        self.assertIs(tx.set_flag, AccountSetAsfFlag.ASF_DEPOSIT_AUTH)
        self.check(tx, {"TransactionType": "AccountSet", "SetFlag": 9})

    def test_depositpreauth_authorize_credentials(self):
        tx = self.B.build_tx("DepositPreauth", {"account": self.A["DEVICE_B"], "authorize_credentials": [
            {"issuer": self.A["ISSUER"], "credential_type": CRED_TYPE_HEX}]})
        x = self.check(tx, {"TransactionType": "DepositPreauth"})
        self.assertEqual(x["AuthorizeCredentials"],
                         [{"Credential": {"Issuer": self.A["ISSUER"], "CredentialType": CRED_TYPE_HEX}}])

    def test_payment_with_and_without_credential_ids(self):
        A = self.A
        x = self.check(self.B.build_tx("Payment", {"account": A["DEVICE_A"], "destination": A["DEVICE_B"],
                       "amount": STEP7_AMOUNT_DROPS, "credential_ids": [CRED_ID]}),
                       {"TransactionType": "Payment", "Amount": "100000"})
        self.assertEqual(x["CredentialIDs"], [CRED_ID])
        x = self.check(self.B.build_tx("Payment", {"account": A["NOCRED"], "destination": A["DEVICE_B"],
                       "amount": NEGATIVE_AMOUNT_DROPS}), {"Amount": "2000000"})
        self.assertNotIn("CredentialIDs", x)

    def test_validation_is_real(self):
        from xrpl.models.exceptions import XRPLModelException
        with self.assertRaises(XRPLModelException):
            self.B.build_tx("DIDSet", {"account": self.A["DEVICE_A"], "uri": "not hex!"})
        with self.assertRaises(XRPLModelException):
            self.B.build_tx("DepositPreauth", {"account": self.A["DEVICE_B"], "authorize_credentials": []})
        with self.assertRaises(XRPLModelException):
            self.B.build_tx("Payment", {"account": self.A["DEVICE_A"], "destination": self.A["DEVICE_B"],
                                        "amount": "1", "credential_ids": []})

    def test_malformed_credential_id_not_caught_by_model(self):
        """Found in testing: 5.2.0 validate_credential_ids checks only empty/count/duplicates,
        not hex/length. The model accepts "zz"; binary encode is the first to fail.
        mtxnet.txguards.check_tx refuses it before anything is built."""
        from mtxnet.errors import Refusal
        from mtxnet.txguards import check_tx
        from mtxnet.config import HARD_ALLOWED_TX
        f = {"account": self.A["DEVICE_A"], "destination": self.A["DEVICE_B"], "amount": "1",
             "credential_ids": ["zz"]}
        tx = self.B.build_tx("Payment", f)
        self.assertTrue(tx.is_valid())
        from xrpl.core.binarycodec import encode
        with self.assertRaises(Exception):
            encode(tx.to_xrpl())
        with self.assertRaises(Refusal):
            check_tx("Payment", f, HARD_ALLOWED_TX, self.A.values())

    def test_account_objects_type_enum_question(self):
        """SCRIPTS L108 passes type="did" (a str) where 5.2.0 declares AccountObjectType."""
        from xrpl.models.requests import AccountObjects
        from xrpl.models.requests.account_objects import AccountObjectType
        enum_req = AccountObjects(account=self.A["DEVICE_A"], type=AccountObjectType.DID)
        self.assertTrue(enum_req.is_valid())
        self.assertEqual(enum_req.to_dict()["type"], "did")
        built = self.B.build_request("account_objects", {"account": self.A["DEVICE_A"], "type": "did"})
        self.assertIs(built.type, AccountObjectType.DID)
        try:
            str_req = AccountObjects(account=self.A["DEVICE_A"], type="did")
            outcome = f"accepted; to_dict type={str_req.to_dict()['type']!r}"
        except Exception as e:   # noqa: BLE001
            outcome = f"rejected: {type(e).__name__}: {e}"
        print(f"\n    SCRIPTS L108 AccountObjects(type='did') with real 5.2.0: {outcome}", file=sys.stderr)

    def test_request_classes_exist(self):
        import xrpl.models.requests as R
        from mtxnet.xrpl_backend import RPC_CLASSES
        for m, cls in RPC_CLASSES.items():
            self.assertTrue(hasattr(R, cls), m)
        for m in ("server_info", "fee", "ledger"):
            self.assertTrue(self.B.build_request(m, {}).is_valid(), m)


@unittest.skipUnless(HAVE_XRPL, "xrpl-py 5.2.0 not installed")
class RealException(unittest.TestCase):
    def test_class_location_and_identity(self):
        from xrpl.asyncio.transaction.reliable_submission import XRPLReliableSubmissionException as E1
        from xrpl.transaction import XRPLReliableSubmissionException as E2
        from mtxnet.xrpl_backend import load_submission_exception
        self.assertIs(E1, E2)
        self.assertIs(load_submission_exception(), E1)

    def test_parse_from_real_exception(self):
        from xrpl.asyncio.transaction.reliable_submission import XRPLReliableSubmissionException as E
        for code in ("tecNO_PERMISSION", "tecBAD_CREDENTIALS"):
            self.assertEqual(parse_result_code(str(E(f"Transaction failed: {code}"))), code)
        self.assertEqual(parse_result_code(str(E("temMALFORMED: Malformed transaction."))), "temMALFORMED")
        with self.assertRaises(Stop):
            parse_result_code(str(E("Transaction failed: ")))

    def test_backend_submit_catches_real_exception(self):
        """Backend.submit with the real exception class; autofill_and_sign and
        submit_and_wait replaced in xrpl.transaction so nothing is signed or sent."""
        import xrpl.transaction as XT
        from xrpl.asyncio.transaction.reliable_submission import XRPLReliableSubmissionException as E
        from mtxnet.xrpl_backend import XrplPyBackend
        A = addresses()
        orig = XT.autofill_and_sign, XT.submit_and_wait

        class Signed:
            fee = "10"

            def get_hash(self):
                return "C118878370108D3E8EB7CF5C2027172B89F495B886B3E3B90AE36FEEB6F939C6"
        msgs = ["Transaction failed: tecNO_PERMISSION", "boom without code"]

        def saw(tx, client):
            raise E(msgs.pop(0))
        XT.autofill_and_sign, XT.submit_and_wait = (lambda tx, c, w: Signed()), saw
        try:
            b = XrplPyBackend(URL)          # JsonRpcClient construction does no I/O
            f = {"account": A["NOCRED"], "destination": A["DEVICE_B"], "amount": "2000000"}
            out = b.submit("Payment", f, object())
            self.assertEqual((out.code, out.fee_drops), ("tecNO_PERMISSION", "10"))
            with self.assertRaises(Stop):
                b.submit("Payment", f, object())
        finally:
            XT.autofill_and_sign, XT.submit_and_wait = orig


if __name__ == "__main__":
    unittest.main()
