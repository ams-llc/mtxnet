"""Unit tests for off-ledger fleet manager (no RPC, faucet, submit, or live keys)."""
from __future__ import annotations

import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from mtxnet.errors import Refusal
from mtxnet.fleet_manager import (
    CLAIM_KEY_REL,
    DEVICE_V1_HEX,
    MODE_ACCOUNT,
    MODE_TAGGED,
    STATE_REVOKED,
    TAG_FLEET_SETTLEMENT,
    CapTable,
    ClaimKey,
    DeviceCaps,
    DeviceRecord,
    FleetManager,
    Registry,
    SettlementBook,
    claim_key_from_seed,
    encode_claim_payload,
    generate_claim_key,
    load_claim_key,
    save_claim_key,
    sign_claim,
    utc_today,
    verify_claim,
)


CHANNEL = "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3"
DESC = "a" * 64
PAYEE = "rPayeeExample111111111111111111111"
NOW = datetime(2026, 10, 23, 18, 0, 0, tzinfo=timezone.utc)


def _dev(tag: int = 1, mode: str = MODE_TAGGED, account: str = "") -> DeviceRecord:
    return DeviceRecord(
        tag=tag,
        device_public_key="ED" + "11" * 32,
        descriptor_hash=DESC,
        mode=mode,
        account=account,
    )


def _caps(tag: int = 1, daily: int = 1_000_000, max_inc: int = 100_000, payees=None) -> DeviceCaps:
    return DeviceCaps(
        daily_cap_drops=daily,
        allowed_payees=frozenset(payees or [PAYEE]),
        max_claim_increment_drops=max_inc,
        tag=tag,
    )


class TestRegistry(unittest.TestCase):
    def test_add_get_snapshot_did(self):
        reg = Registry()
        r = reg.add(_dev(1))
        self.assertEqual(reg.get(1).tag, 1)
        self.assertEqual(len(reg), 1)
        uri1 = reg.did_uri()
        self.assertEqual(len(uri1), 64)
        reg.add(_dev(2))
        uri2 = reg.did_uri()
        self.assertNotEqual(uri1, uri2)
        self.assertEqual(uri2, reg.snapshot_sha256())

    def test_tag_zero_reserved(self):
        with self.assertRaises(Refusal):
            _dev(TAG_FLEET_SETTLEMENT)

    def test_revoke(self):
        reg = Registry()
        reg.add(_dev(3))
        rev = reg.revoke(3)
        self.assertEqual(rev.state, STATE_REVOKED)
        self.assertEqual(reg.active(), [])

    def test_account_mode_requires_account(self):
        with self.assertRaises(Refusal):
            DeviceRecord(tag=4, device_public_key="ED" + "22" * 32, descriptor_hash=DESC, mode=MODE_ACCOUNT)

    def test_tagged_rejects_account(self):
        with self.assertRaises(Refusal):
            DeviceRecord(
                tag=5, device_public_key="ED" + "33" * 32, descriptor_hash=DESC,
                mode=MODE_TAGGED, account="rSomething",
            )

    def test_duplicate_tag(self):
        reg = Registry()
        reg.add(_dev(7))
        with self.assertRaises(Refusal):
            reg.add(_dev(7))


class TestClaimKey(unittest.TestCase):
    def test_generate_sign_verify(self):
        key = generate_claim_key()
        self.assertIsInstance(key, ClaimKey)
        self.assertTrue(key.public_key.startswith("ED") or len(key.public_key) == 66)
        payload = encode_claim_payload(CHANNEL, 1000)
        self.assertIsInstance(payload, bytes)
        self.assertTrue(payload.startswith(b"CLM\x00") or payload[:3] == b"CLM")
        sig = sign_claim(key, CHANNEL, 1000)
        self.assertTrue(verify_claim(key.public_key, CHANNEL, 1000, sig))
        self.assertFalse(verify_claim(key.public_key, CHANNEL, 999, sig))

    def test_from_seed_roundtrip(self):
        key = generate_claim_key()
        key2 = claim_key_from_seed(key.seed)
        self.assertEqual(key.public_key, key2.public_key)

    def test_save_load_temp(self):
        key = generate_claim_key()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "claim.key"
            save_claim_key(key, path)
            loaded = load_claim_key(path)
            self.assertEqual(loaded.public_key, key.public_key)

    def test_refuse_signers_path(self):
        # a temp path with a signers part: refused on the path parts alone, nothing real is named
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(Refusal):
                load_claim_key(Path(td) / "node" / "signers" / "CLAIM.key")

    def test_refuse_keys_path(self):
        key = generate_claim_key()
        with tempfile.TemporaryDirectory() as td:
            keys_dir = Path(td) / "keys"
            keys_dir.mkdir()
            path = keys_dir / "claim.key"
            path.write_text(key.seed + "\n", encoding="utf-8")
            with self.assertRaises(Refusal):
                load_claim_key(path)

    def test_refuse_env_filename(self):
        key = generate_claim_key()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / ".env"
            path.write_text(key.seed + "\n", encoding="utf-8")
            with self.assertRaises(Refusal):
                load_claim_key(path)

    def test_bad_channel(self):
        key = generate_claim_key()
        with self.assertRaises(Refusal):
            sign_claim(key, "deadbeef", 1)


class TestCaps(unittest.TestCase):
    def test_ok_and_refusals(self):
        table = CapTable()
        table.set(_caps(1))
        table.check(1, payee=PAYEE, increment_drops=50_000, day_spent_drops=0)
        with self.assertRaises(Refusal):
            table.check(1, payee="rOther", increment_drops=1, day_spent_drops=0)
        with self.assertRaises(Refusal):
            table.check(1, payee=PAYEE, increment_drops=200_000, day_spent_drops=0)
        with self.assertRaises(Refusal):
            table.check(1, payee=PAYEE, increment_drops=50_000, day_spent_drops=960_000)


class TestSettlementBook(unittest.TestCase):
    def test_record_and_settle(self):
        book = SettlementBook()
        book.record_claim(channel_id=CHANNEL, device_tag=1, day="2026-10-23", increment_drops=100)
        book.record_claim(channel_id=CHANNEL, device_tag=2, day="2026-10-23", increment_drops=50)
        self.assertEqual(book.channel_cumulative(CHANNEL), 150)
        day = book.get_day(CHANNEL, "2026-10-23")
        self.assertEqual(day.device_spent(1), 100)
        book.mark_settled(CHANNEL, "2026-10-23", 150)
        with self.assertRaises(Refusal):
            book.record_claim(channel_id=CHANNEL, device_tag=1, day="2026-10-23", increment_drops=1)
        with self.assertRaises(Refusal):
            book.mark_settled(CHANNEL, "2026-10-23", 150)


class TestFleetManager(unittest.TestCase):
    def setUp(self):
        self.fm = FleetManager.create(generate_claim_key())
        self.fm.register_device(_dev(1), _caps(1))

    def test_sign_claim_and_verify(self):
        c1 = self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=10_000, now=NOW,
        )
        self.assertEqual(c1.amount_drops, 10_000)
        self.assertEqual(c1.day, "2026-10-23")
        self.assertTrue(self.fm.verify_signed_claim(c1))
        c2 = self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=5_000, now=NOW,
        )
        self.assertEqual(c2.amount_drops, 15_000)
        self.assertTrue(verify_claim(c2.public_key, c2.channel_id, c2.amount_drops, c2.signature_hex))

    def test_daily_cap_blocks(self):
        self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=100_000, now=NOW,
        )
        # burn remaining with max increments
        for _ in range(9):
            self.fm.sign_device_claim(
                channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=100_000, now=NOW,
            )
        with self.assertRaises(Refusal):
            self.fm.sign_device_claim(
                channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=1, now=NOW,
            )

    def test_revoked_refuses(self):
        self.fm.revoke_device(1)
        with self.assertRaises(Refusal):
            self.fm.sign_device_claim(
                channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=1, now=NOW,
            )

    def test_plan_daily_settle_once(self):
        self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=42_000, now=NOW,
        )
        plan = self.fm.plan_daily_settle(CHANNEL, day="2026-10-23")
        self.assertEqual(plan.balance_drops, 42_000)
        self.assertEqual(plan.destination_tag, TAG_FLEET_SETTLEMENT)
        self.assertTrue(verify_claim(plan.public_key, plan.channel_id, plan.balance_drops, plan.signature_hex))
        with self.assertRaises(Refusal):
            self.fm.plan_daily_settle(CHANNEL, day="2026-10-23")

    def test_did_and_credential_prep(self):
        uri = self.fm.fleet_did_uri()
        self.assertEqual(len(uri), 64)
        did = self.fm.did_set_fields()
        self.assertEqual(did["TransactionType"], "DIDSet")
        self.assertEqual(did["URI"], uri)
        with self.assertRaises(Refusal):
            self.fm.credential_create_fields(1)
        self.fm.register_device(
            DeviceRecord(
                tag=9, device_public_key="ED" + "44" * 32, descriptor_hash=DESC,
                mode=MODE_ACCOUNT, account="rDeviceAccountExample000000000001",
            ),
            _caps(9),
        )
        cred = self.fm.credential_create_fields(9)
        self.assertEqual(cred["CredentialType"], DEVICE_V1_HEX)
        self.assertEqual(cred["Subject"], "rDeviceAccountExample000000000001")


    def test_multi_day_settle_lifetime(self):
        """PayChan Balance is lifetime-cumulative across days."""
        day1 = datetime(2026, 10, 23, 12, 0, 0, tzinfo=timezone.utc)
        day2 = datetime(2026, 10, 24, 12, 0, 0, tzinfo=timezone.utc)
        self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=10_000, now=day1,
        )
        p1 = self.fm.plan_daily_settle(CHANNEL, day="2026-10-23")
        self.assertEqual(p1.balance_drops, 10_000)
        self.fm.sign_device_claim(
            channel_id=CHANNEL, device_tag=1, payee=PAYEE, increment_drops=5_000, now=day2,
        )
        p2 = self.fm.plan_daily_settle(CHANNEL, day="2026-10-24")
        self.assertEqual(p2.balance_drops, 15_000)
        self.assertTrue(verify_claim(p2.public_key, p2.channel_id, p2.balance_drops, p2.signature_hex))
    def test_claim_key_rel_documented(self):
        self.assertIn("fleetmgr", CLAIM_KEY_REL)
        self.assertEqual(utc_today(NOW), "2026-10-23")


if __name__ == "__main__":
    unittest.main()
