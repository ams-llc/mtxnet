"""fleet_manager additions S1-S14 (DESIGN-live-recovery-reset.md rw3): _refuse_key_path parity, store.py
save_state / load_state, claim-key rotation, bind / retire. Temp dirs and throwaway claim keys only."""
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mtxnet.errors import Refusal                                   # noqa: E402
from mtxnet.fleet_manager.constants import CLAIM_KEY_ENV                        # noqa: E402
from mtxnet.fleet_manager import (MODE_TAGGED, DeviceCaps, DeviceRecord,  # noqa: E402
                                  FleetManager, generate_claim_key, load_claim_key, save_claim_key, verify_claim)
from mtxnet.fleet_manager import store                              # noqa: E402

CH1 = "1" * 64
CH2 = "2" * 64
PAYEE = "rPayeeExample111111111111111111111"
NOW = datetime(2026, 10, 23, 18, 0, 0, tzinfo=timezone.utc)
SEEDS = []                  # every seed made here; S6 checks none appears in any refusal text
REFUSALS = []


def key():
    k = generate_claim_key()
    SEEDS.append(k.seed)
    return k


def fm_with_device(k=None):
    fm = FleetManager.create(k or key())
    fm.register_device(DeviceRecord(tag=1, device_public_key="ED" + "11" * 32, descriptor_hash="a" * 64,
                                    mode=MODE_TAGGED),
                       DeviceCaps(daily_cap_drops=10_000_000, allowed_payees=frozenset([PAYEE]),
                                  max_claim_increment_drops=100_000, tag=1))
    return fm


def claim(fm, ch, inc=100_000):
    return fm.sign_device_claim(channel_id=ch, device_tag=1, payee=PAYEE, increment_drops=inc, now=NOW)


class Base(unittest.TestCase):
    def setUp(self):
        self.td = Path(tempfile.mkdtemp(prefix="mtxnet-store-"))
        self.root = self.td / "fleetmgr"
        self.root.mkdir()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.td, ignore_errors=True))

    def refused(self, fn, *a, **kw):
        with self.assertRaises(Refusal) as cm:
            fn(*a, **kw)
        REFUSALS.append(str(cm.exception))
        return str(cm.exception)


class PathParity(Base):
    def test_s1_save_under_keys_subdir_refused(self):
        self.refused(save_claim_key, key(), self.td / "keys" / "sub" / "claim.key")

    def test_s2_save_to_env_refused(self):
        self.refused(save_claim_key, key(), self.td / ".env")

    def test_s3_state_paths_refused(self):
        fm = fm_with_device()
        for p in (self.td / "signers" / "s.json", self.td / "x" / "keys" / "s.json", self.td / ".env",
                  self.td / "elsewhere" / "s.json"):
            with self.subTest(p=p):
                self.refused(store.save_state, fm, p, self.root)
                self.refused(store.load_state, p, self.root)

    def test_s13_env_as_directory_refused(self):
        p = self.td / ".env" / "claim.key"
        self.refused(save_claim_key, key(), p)
        self.refused(load_claim_key, p)
        self.refused(store.save_state, fm_with_device(), self.td / ".env" / "state.json", self.td / ".env")

    def test_s12_regression_plain_temp_save_load(self):
        k = key()
        p = save_claim_key(k, self.root / "claim.key")
        self.assertEqual(load_claim_key(p).public_key, k.public_key)
        for bad in ("signers", "keys"):
            self.refused(load_claim_key, self.td / bad / "claim.key")

    def test_save_refuses_overwrite_with_other_key(self):
        p = save_claim_key(key(), self.root / "claim.key", self.root)
        self.refused(save_claim_key, key(), p, self.root)


class RoundTrip(Base):
    def test_s4_round_trip(self):
        fm = fm_with_device()
        for _ in range(5):
            last = claim(fm, CH1)
        p = self.root / "state.json"
        h = store.save_state(fm, p, self.root)
        self.assertEqual(h, (self.root / "state.json.sha256").read_text(encoding="utf-8").split()[0])
        fm2 = store.load_state(p, self.root)
        self.assertEqual(fm2.registry.snapshot_sha256(), fm.registry.snapshot_sha256())
        self.assertEqual(fm2.book.channel_cumulative(CH1), fm.book.channel_cumulative(CH1))
        self.assertEqual(fm2.caps.get(1), fm.caps.get(1))
        nxt = claim(fm2, CH1)
        self.assertEqual(nxt.amount_drops, last.amount_drops + 100_000)
        self.assertTrue(verify_claim(nxt.public_key, CH1, nxt.amount_drops, nxt.signature_hex))

    def test_s5_one_byte_changed_refused(self):
        fm = fm_with_device()
        claim(fm, CH1)
        p = self.root / "state.json"
        store.save_state(fm, p, self.root)
        b = bytearray(p.read_bytes())
        i = b.index(b'"schema"')
        b[i + 1] = ord("S")
        p.write_bytes(bytes(b))
        self.assertIn("SHA", self.refused(store.load_state, p, self.root).upper())

    def test_s11_key_file_public_key_mismatch_refused(self):
        fm = fm_with_device()
        p = self.root / "state.json"
        store.save_state(fm, p, self.root)
        other = key()
        (self.root / "claim.key").write_text(f"{CLAIM_KEY_ENV}={other.seed}\n", encoding="utf-8")
        self.refused(store.load_state, p, self.root)

    def test_s14_environment_key_is_ignored(self):
        k = key()
        fm = fm_with_device(k)
        p = self.root / "state.json"
        store.save_state(fm, p, self.root)
        env = key()
        with mock.patch.dict(os.environ, {CLAIM_KEY_ENV: env.seed}):
            fm2 = store.load_state(p, self.root)
            self.assertEqual(fm2.claim_key.public_key, k.public_key)
            self.refused(load_claim_key, None, self.root)


class Rotation(Base):
    def test_s7_channels_keep_their_keys(self):
        k1, k2 = key(), key()
        fm = fm_with_device(k1)
        fm.bind_channel(CH1, k1.public_key)
        fm.rotate_claim_key(k2)
        fm.bind_channel(CH2, k2.public_key)
        c1, c2 = claim(fm, CH1), claim(fm, CH2)
        self.assertTrue(verify_claim(k1.public_key, CH1, c1.amount_drops, c1.signature_hex))
        self.assertFalse(verify_claim(k2.public_key, CH1, c1.amount_drops, c1.signature_hex))
        self.assertTrue(verify_claim(k2.public_key, CH2, c2.amount_drops, c2.signature_hex))
        # the rotated key is written as claim-<16 hex>.key and reloads
        p = self.root / "state.json"
        store.save_state(fm, p, self.root)
        self.assertTrue((self.root / "claim.key").is_file())
        self.assertTrue((self.root / f"claim-{k2.public_key[:16].upper()}.key").is_file())
        fm2 = store.load_state(p, self.root)
        self.assertEqual(claim(fm2, CH1).public_key, k1.public_key)

    def test_s8_rebind_refused(self):
        k1, k2 = key(), key()
        fm = fm_with_device(k1)
        fm.bind_channel(CH1, k1.public_key)
        fm.rotate_claim_key(k2)
        self.refused(fm.bind_channel, CH1, k2.public_key)

    def test_s9_retired_channel_refused(self):
        fm = fm_with_device()
        claim(fm, CH1)
        fm.retire_channel(CH1)
        self.refused(claim, fm, CH1)
        self.refused(fm.bind_channel, CH1, fm.claim_key.public_key)

    def test_s10_rotate_to_known_key_refused(self):
        k1 = key()
        fm = fm_with_device(k1)
        self.refused(fm.rotate_claim_key, k1)
        k2 = key()
        fm.rotate_claim_key(k2)
        self.refused(fm.rotate_claim_key, k1)


class S6NoSeed(Base):
    def test_s6_seed_in_no_state_byte(self):
        k1, k2 = key(), key()
        fm = fm_with_device(k1)
        claim(fm, CH1)
        fm.rotate_claim_key(k2)
        claim(fm, CH2)
        p = self.root / "state.json"
        store.save_state(fm, p, self.root, records={"accounts": {"A": PAYEE}})
        data = p.read_bytes() + (self.root / "state.json.sha256").read_bytes()
        for s in (k1.seed, k2.seed):
            self.assertNotIn(s.encode(), data)
        self.assertEqual(json.loads(p.read_text(encoding="utf-8"))["schema"], 1)

    def test_s6_seed_in_no_refusal_text(self):
        """Runs last in this module (zz ordering is not relied on: it re-runs the refusal cases itself)."""
        for cls in (PathParity, RoundTrip, Rotation):
            suite = unittest.defaultTestLoader.loadTestsFromTestCase(cls)
            r = unittest.TestResult()
            suite.run(r)
            self.assertTrue(r.wasSuccessful(), r.failures + r.errors)
        self.assertGreater(len(REFUSALS), 15)
        for text in REFUSALS:
            for s in SEEDS:
                self.assertNotIn(s, text)


if __name__ == "__main__":
    unittest.main()
