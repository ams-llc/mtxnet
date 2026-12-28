"""Testnet seeds: loaded ONLY from the .env file in the testnet root (the run policy names
that file). Never under the code folder, never printed or logged, never
overwritten. Nothing is read from the testnet key folder.

Variable names: the operator's names are not known to the code (the .env was never opened). The
loader accepts, case-insensitively, for NAME in ISSUER, DEVICE_A, DEVICE_B, NOCRED:
  MTXNET_SEED_NAME, MTXNET_NAME_SEED, NAME_SEED, SEED_NAME, NAME
and extra mappings via the environment variable MTXNET_SEED_NAMES, e.g.
  MTXNET_SEED_NAMES="<NAME>=<ENV VAR>,..." (example: ISSUER mapped to an issuer variable name)
`key_report()` returns variable NAMES only, for --check-only.

Fleet runner (Part A): a separate namespace in the same file,
MTXNET_FLEET_SEED_<FLEET_A|FLEET_B|DEV_A1|NOCRED>, exact names only. The old store skips
those names (they are another runner's, not unrecognised); the fleet store reads only them,
so neither runner ever reads, reuses or overwrites the other's seeds.

Live runner: a third namespace, MTXNET_LIVE_SEED_<name> for
config.LIVE_ACCOUNT_NAMES (live=True). The old and fleet stores skip it the same way.

Standing live run (live=True, standing=True): the names config.LIVE_ACCOUNT_NAMES_S (S_C1_PAYER, ...),
stored as MTXNET_LIVE_SEED_S_<name>. The S store skips the plain live names (MTXNET_LIVE_SEED_C1_PAYER ...) as
another runner's (never mapped, loaded, counted, overwritten or deleted), and the plain live store skips the S_ names."""
import os
from pathlib import Path, PureWindowsPath

from .config import (ACCOUNT_NAMES, CODE_ROOT, FLEET_ACCOUNT_NAMES, LIVE_ACCOUNT_NAMES,
                     LIVE_ACCOUNT_NAMES_S, FLEET_SEED_PREFIX, LIVE_SEED_PREFIX)

_PREFIXES = (FLEET_SEED_PREFIX, LIVE_SEED_PREFIX)        # the namespaced runners; the old store skips both
from .errors import Refusal, Stop; from . import config as _config   # DEFAULT_TESTNET_ROOT is a site setting (Q4)
from .redact import SEED_PATTERN


def _extra_map():
    out = {}
    for pair in os.environ.get("MTXNET_SEED_NAMES", "").split(","):
        acct, _, var = pair.partition("=")
        if acct.strip().upper() in ACCOUNT_NAMES and var.strip():
            out[var.strip().upper()] = acct.strip().upper()
    return out


def _clean(key):
    k = key.strip()
    if k.lower().startswith("export "):
        k = k[7:].strip()
    return k.upper()


def fleet_env_name(key, names=FLEET_ACCOUNT_NAMES, prefix=FLEET_SEED_PREFIX):
    k = _clean(key)
    if k.startswith(prefix) and k[len(prefix):] in names:
        return k[len(prefix):]
    return None


def env_name(key):
    k = _clean(key)
    if k.startswith(_PREFIXES):
        return None
    extra = _extra_map()
    if k in extra:
        return extra[k]
    for n in ACCOUNT_NAMES:
        if k in (f"MTXNET_SEED_{n}", f"MTXNET_{n}_SEED", f"{n}_SEED", f"SEED_{n}", n):
            return n
    return None


def map_fund_seed_path(fund_path_str, testnet_root):
    """Map the policy-named seed file (a path under the real testnet root, config.DEFAULT_TESTNET_ROOT) into the
    testnet root in use. Refuse anything outside the testnet root or not named .env."""
    want = PureWindowsPath(fund_path_str)
    real_root = PureWindowsPath(str(_config.DEFAULT_TESTNET_ROOT))   # site setting (Q4)
    try:
        rel = want.relative_to(real_root)
    except ValueError:
        raise Refusal(f"the run policy names a seed file outside {real_root}: {fund_path_str}")
    if rel.parts != (".env",):
        raise Refusal(f"seeds load only from the environment file in {real_root}; the run policy names {fund_path_str}")
    return Path(testnet_root).joinpath(*rel.parts)


def _lex(p):
    """Absolute, case-folded path by string rules only (no filesystem call)."""
    return os.path.normcase(os.path.abspath(os.fspath(p)))


def _env_like_part(root):
    """A testnet root with a .env-like folder in it (.env, x.env, .env.local) is refused by name."""
    return any(q == ".env" or q.endswith(".env") or q.startswith(".env.")
               for q in (s.lower() for s in PureWindowsPath(os.fspath(root)).parts))


class KeyStore:
    def __init__(self, testnet_root, code_root=CODE_ROOT, env_path=None, fleet=False, live=False, standing=False):
        if fleet and live:
            raise Refusal("a key store is the fleet store or the live store, not both")
        if standing and not live:
            raise Refusal("this key store is a live store (live=True, standing=True)")
        self.fleet = bool(fleet) or bool(live)          # a namespaced store (exact prefixed names only)
        self.live = bool(live)
        self.standing = bool(standing)
        self.prefix = LIVE_SEED_PREFIX if live else FLEET_SEED_PREFIX
        self.names = (LIVE_ACCOUNT_NAMES_S if standing else LIVE_ACCOUNT_NAMES) if live else \
            FLEET_ACCOUNT_NAMES if fleet else ACCOUNT_NAMES
        self.root = Path(testnet_root)
        self.path = Path(env_path) if env_path else self.root / ".env"
        # 2026-10-29: refuse by NAME before any filesystem call. Lexical only (abspath/normcase);
        # no resolve, stat, exists or realpath runs on a path that is refused.
        if self.path.name != ".env" or _env_like_part(self.root) or _lex(self.path.parent) != _lex(self.root):
            raise Refusal("seeds load only from the environment file in the testnet root")
        c, r = _lex(code_root), _lex(self.path)
        if r.startswith(c.rstrip("\\/") + os.sep):
            raise Refusal("key store may not live inside the code folder")
        # Only now, with the name checks passed: resolve symlinks and junctions and apply the same rules to
        # the resolved paths (a .env link, or a root link, must not lead into the code folder, out of the
        # root or to another name).
        rp, rr, rc = (os.path.normcase(os.path.realpath(os.fspath(q))) for q in (self.path, self.root, code_root))
        if rp.startswith(rc.rstrip("\\/") + os.sep) or rp.startswith(c.rstrip("\\/") + os.sep):
            raise Refusal("key store may not live inside the code folder (resolved path)")
        if os.path.basename(rp) != ".env" or _env_like_part(rr) or os.path.dirname(rp) != rr:
            raise Refusal("seeds load only from the environment file in the testnet root (resolved path)")
        self._seeds = {}

    def __repr__(self):
        kind = "live S " if self.standing else "live " if self.live else "fleet " if self.fleet else ""
        return f"<KeyStore {self.path} {kind}seeds=hidden>"

    def _name(self, key):
        return fleet_env_name(key, self.names, self.prefix) if self.fleet else env_name(key)

    def _other(self, key):
        """A name that belongs to another runner's namespace (skipped, never counted unknown)."""
        k = _clean(key)
        if not self.fleet:
            return k.startswith(_PREFIXES)
        if not k.startswith(self.prefix):
            return True
        if self.live:                       # the plain live store and the S store share the prefix; each skips the other's names
            return k[len(self.prefix):] in (LIVE_ACCOUNT_NAMES if self.standing else LIVE_ACCOUNT_NAMES_S)
        return False

    def exists(self):
        return self.path.is_file()

    def _lines(self):
        if not self.path.is_file():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, _, v = line.partition("=")
                out.append((k.strip(), v.strip().strip('"').strip("'")))
        return out

    def _read(self):
        seeds, unknown = {}, 0
        for k, v in self._lines():
            n = self._name(k)
            if n and v:
                seeds[n] = v
            elif self._other(k):
                continue
            elif SEED_PATTERN.fullmatch(v):
                unknown += 1
        self._seeds.update(seeds)          # known to the scrubbers as soon as read
        return seeds, unknown

    def key_report(self):
        """Variable NAMES only (never values), and which account each maps to."""
        if not self.path.is_file():
            return {"file": str(self.path), "exists": False, "names": [], "mapped": {}}
        names = [k for k, _ in self._lines()]
        self._read()                       # values go only to the redaction list
        mapped = {k: self._name(k) for k in names if self._name(k)}
        return {"file": str(self.path), "exists": True, "names": names, "mapped": mapped,
                "missing": [n for n in self.names if n not in mapped.values()]}

    def present(self):
        """Accounts that have a seed. Stop if the file holds seeds under names this code
        cannot map, so it never creates new accounts beside unrecognised ones."""
        seeds, unknown = self._read()
        if unknown:
            raise Stop(f"{self.path.name} holds {unknown} seed(s) under unrecognised names; refusing "
                       "to generate new accounts beside them (set MTXNET_SEED_NAMES)")
        return [n for n in self.names if n in seeds]

    def load(self, names=None):
        """All of this store's accounts, or (live store) only `names`."""
        seeds, _ = self._read()
        want = tuple(names) if names is not None else self.names
        missing = [n for n in want if n not in seeds]
        if missing:
            raise Stop("seed file is missing accounts: " + ", ".join(missing) + " (run step 1)")
        self._seeds.update({n: seeds[n] for n in want})
        return {n: seeds[n] for n in want}

    def save_one(self, name, seed):
        """Append one seed right after funding. Never overwrites an existing seed."""
        seeds, _ = self._read()
        if name in seeds:
            raise Stop(f"{name} already has a seed; refusing to overwrite it")
        if name not in self.names:
            raise Refusal(f"{name} is not an account of this runner")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # A file whose last line has no newline would join the new line onto it.
        lead = "\n" if self.path.is_file() and self.path.stat().st_size and \
            not self.path.read_bytes().endswith(b"\n") else ""
        var = f"{self.prefix}{name}" if self.fleet else f"MTXNET_SEED_{name}"
        with self.path.open("a", encoding="utf-8") as f:
            f.write(f"{lead}{var}={seed}\n")
        self._seeds[name] = seed

    def secrets(self):
        return tuple(self._seeds.values())
