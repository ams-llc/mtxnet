"""Multisig signer keys for the node (DESIGN-fleet-and-node.md Part B, SignerListSet and
submit_multisigned; fleet review: signer key custody).

Custody:
  * one key per file: <NODE_ROOT>\\signers\\<FLEET>\\<SIGNER>.key
    (<project root>\\node\\signers\\FLEET_A\\S1.key), holding exactly one line
    MTXNET_SIGNER_<FLEET>_<SIGNER>=<seed>
  * never in testnet\\.env and never beside the fleet seeds: the store refuses a root other
    than config.NODE_ROOT and a signer folder that overlaps config.TESTNET_ROOT
  * the operator creates and holds the files on the operator's machine; nothing here prints, logs or returns a seed
    except load() to the signing code; key_report() gives names and presence only
  * load() refuses to read any key unless <NODE_ROOT>\\signers\\.gitignore exists (a file),
    so key files cannot be committed by accident (2026-10-21c)
  * load() refuses a file with more than one key, a wrong variable name, a key equal to the
    master seed or deriving the master address, and one key used for two signers
SignerListSet rules (https://xrpl.org/docs/references/protocol/transactions/types/signerlistset):
the account cannot be in its own list, so a signer key equal to the master is refused here too."""
import re
from pathlib import Path

from . import config as cfg
from .errors import Refusal
from .paths import norm_path as _norm

_NAME = re.compile(r"[A-Z0-9_]+")


def _inside(a, b):
    a, b = _norm(a), _norm(b)
    return a == b or a.startswith(b.rstrip("\\/") + ("\\" if "\\" in b else "/"))


class SignerKeyStore:
    def __init__(self, node_root, wallet_from_seed=None):
        if _norm(node_root) != _norm(cfg.NODE_ROOT):
            raise Refusal(f"signer keys live only under the node root {cfg.NODE_ROOT}\\{cfg.SIGNER_KEY_DIR}, "
                          f"not {node_root} (never in the testnet folder)")
        self.dir = Path(node_root) / cfg.SIGNER_KEY_DIR
        t = cfg.TESTNET_ROOT
        if _inside(self.dir, t) or _inside(t, self.dir):
            raise Refusal(f"signer key folder {self.dir} overlaps the testnet root {t}; "
                          "signer keys never sit beside the fleet seeds")
        self._wfs = wallet_from_seed

    def __repr__(self):
        return f"<SignerKeyStore {self.dir} keys=hidden>"

    def path_for(self, fleet, signer):
        for n in (fleet, signer):
            if not isinstance(n, str) or not _NAME.fullmatch(n):
                raise Refusal(f"signer key name {n!r} invalid: use A-Z, 0-9 and _ only")
        return self.dir / fleet / f"{signer}.key"

    @staticmethod
    def var(fleet, signer):
        return f"MTXNET_SIGNER_{fleet}_{signer}"

    def _read_one(self, fleet, signer):
        p = self.path_for(fleet, signer)
        if not p.is_file():
            raise Refusal(f"signer key file {p} missing")
        lines = [l.strip() for l in p.read_text(encoding="utf-8").splitlines()
                 if l.strip() and not l.strip().startswith("#")]
        if len(lines) != 1:
            raise Refusal(f"{p.name} must hold exactly one key; it has {len(lines)} lines (one key per file)")
        k, eq, v = lines[0].partition("=")
        if not eq or k.strip() != self.var(fleet, signer) or not v.strip():
            raise Refusal(f"{p.name}: wrong variable name; expected {self.var(fleet, signer)}=<seed>")
        return v.strip().strip('"').strip("'")

    def _address(self, seed):
        f = self._wfs
        if f is None:
            from xrpl.wallet import Wallet
            f = Wallet.from_seed
        return f(seed).address

    def load(self, fleet, signers, master_seed, master_address):
        gi = self.dir / ".gitignore"
        if not gi.is_file():
            raise Refusal(f"signer keys refused: {gi} is missing; it must exist (\"*\" and \"!.gitignore\") "
                          "before any signer key is loaded")
        out = {}
        for s in signers:
            v = self._read_one(fleet, s)
            if v == master_seed:
                raise Refusal(f"signer {s} key equals the {fleet} master key; refused")
            if master_address and self._address(v) == master_address:
                raise Refusal(f"signer {s} key derives the {fleet} master address; refused")
            if v in out.values():
                raise Refusal(f"signer {s} uses the same key as another signer; refused")
            out[s] = v
        return out

    def key_report(self, fleet, signers):
        return {s: {"file": str(self.path_for(fleet, s)), "exists": self.path_for(fleet, s).is_file(),
                    "variable": self.var(fleet, s)} for s in signers}
