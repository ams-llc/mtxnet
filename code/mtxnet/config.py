"""Constants. Every value here is cited to the design or SCRIPTS file."""
from pathlib import Path

# SCRIPTS Block 0 (per https://xrpl.org/resources/dev-tools/xrp-faucets).
# The design says: if this endpoint times out, stop and ask the operator; do not switch servers.
TESTNET_URL = "https://s.altnet.rippletest.net:51234/"
ALLOWED_ENDPOINTS = frozenset({TESTNET_URL})

# Site settings are not library constants: the run-authorization file path, its legacy run ids,
# retired authorization paths and the per-run log names of the live runs. They live in the
# optional site module imported at the end of this file, which is not part of the library.
# Tests patch those attributes on this module as before; there is no CLI or environment
# override. The lines below keep their numbers (see the L160 note further down).






FUND_STATE_NAME = "fund-state.json"   # state file: fees of sends made by the run scripts

FUND_TZ = "America/New_York"         # Expires "ET" = America/New_York
# DEFAULT_TESTNET_ROOT / TESTNET_ROOT are site settings (Q4, 2026-11-04): set in site_config, not shipped.
# The ONLY testnet root the runners and the script check accept (a removed CLI option:
# --testnet-root pointed at an empty folder read as 0 runs / 0 fees). Tests patch this
# attribute, like FUND_PATH; there is no CLI or environment override.
# (TESTNET_ROOT = DEFAULT_TESTNET_ROOT is set in site_config with it; tests patch config.TESTNET_ROOT as before.)
GENESIS_NAME = "fund-genesis.json"   # testnet or node root: first-seen marker per authorization key
CODE_ROOT = Path(__file__).resolve().parents[1]   # ...\MTXNET\code

# DESIGN_FILENAME is a site setting (site_config.py).
SCRIPTS_REWRITE = 3
DESIGN_REWRITE = 6

ACCOUNT_NAMES = ("ISSUER", "DEVICE_A", "DEVICE_B", "NOCRED")

CRED_TYPE_ASCII = "DEVICE_V1"
CRED_TYPE_HEX = CRED_TYPE_ASCII.encode("utf-8").hex()   # same as xrpl.utils.str_to_hex

# Transaction types any run may use (DelegateSet was removed).
# The runner uses the intersection of this set and the types named in the run policy file.
HARD_ALLOWED_TX = frozenset({
    "DIDSet", "CredentialCreate", "CredentialAccept", "CredentialDelete",
    "AccountSet", "DepositPreauth", "Payment",
})
# Default read-only RPC (feature, account_info, account_objects, account_lines,
# account_offers, deposit_authorized, tx).
ALLOWED_RPC = frozenset({
    "feature", "account_info", "account_objects", "account_lines",
    "account_offers", "deposit_authorized", "tx",
})

# Every read-only RPC any run policy so far has named.
# The list in force is parsed from the run policy; this set only bounds what the parser accepts.
KNOWN_RPC = frozenset(ALLOWED_RPC | {"server_info", "ledger_entry", "ledger", "fee", "account_channels", "channel_verify", "server_definitions"})
# Calls xrpl-py 5.2.0 itself makes inside autofill_and_sign / submit_and_wait
# (asyncio/clients/client.py L73 server_info; asyncio/ledger/main.py L25 ledger, L97 fee;
# reliable_submission.py submit + tx). The real backend needs all of them on the policy's RPC list.
LIBRARY_RPC = frozenset({"server_info", "fee", "ledger", "tx", "submit"})

ASF_DEPOSIT_AUTH = 9                 # AccountSetAsfFlag.ASF_DEPOSIT_AUTH (xrpl-py 5.2.0)
LSF_DEPOSIT_AUTH = 0x01000000        # design step 5
LSF_ACCEPTED = 0x00010000            # https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/credential

REQUIRED_AMENDMENTS = ("DID", "Credentials", "DepositAuth", "DepositPreauth")

STEP7_AMOUNT_DROPS = "100000"        # 0.1 test XRP (design step 7)
STEP7_RUNS = 5
NEGATIVE_AMOUNT_DROPS = "2000000"    # 2 test XRP, over the 1 XRP below-reserve exception
MAX_PAYMENT_DROPS = 2_000_000        # no payment in the design exceeds 2 test XRP

# Design "Costs": reserve is 1 base + 0.2 per owned object (live testnet).
BASE_RESERVE_DROPS = 1_000_000
OWNER_RESERVE_DROPS = 200_000

EXPECTED_CODES = {                   # expected result codes of the negative steps
    "8a": "tecNO_PERMISSION", "8b": "tecNO_PERMISSION",
    "9a": "tecBAD_CREDENTIALS", "9b": "tecNO_PERMISSION",
}

FAILED_STEP_CEILING = 8              # loop ceiling: 8 failed steps (default if the policy names none)

PLANNED_STEPS = (1, 2, 3, 4, 5, 7, 8, 9, 10)   # step 6 was removed


# ---------------------------------------------------------------- fleet design (Part A)
# Fleet design version pin: FLEET_DESIGN_REWRITE is the only version the fleet runner accepts.
# The later versions changed only the standalone genesis options section and its log.
# A run policy file
# naming another rewrite of this design is refused (fundgate.method_reasons). The old runner accepts
# only DESIGN_FILENAME; the fleet runner only FLEET_DESIGN_FILENAME; each refuses the other.
# FLEET_DESIGN_FILENAME is a site setting (site_config.py).
FLEET_DESIGN_REWRITE = 8
FLEET_ACCOUNT_NAMES = ("FLEET_A", "FLEET_B", "DEV_A1", "NOCRED")
FLEET_SEED_PREFIX = ("MTXNET_FLEET_SEED_")    # .env names; never the old runner's names
RUNLOG_NAME = "RUNLOG.md"
# FLEET_RUNLOG_NAME and TESTNET_RUNLOGS are site settings (site_config.py).
#
TAG_DEV_A1_PAYEE = 101                       # B-101: tag 101 on FLEET_B (design Part A accounts)
TAG_A7 = 7                                   # A-7: tag 7 on FLEET_A
CRED_EXPIRY_SECONDS = 7 * 24 * 3600          # design step 5: Expiration = now + 7 days
RIPPLE_EPOCH_OFFSET = 946684800              # https://xrpl.org/docs/references/protocol/data-types/basic-data-types
FLEET_STEP7_RUNS = 5
FLEET_STEP8_RUNS = 5
REJECTED = "REJECTED (any non-tes)"          # 9a: "rejected (RequireDest)", code recorded by the run
FLEET_EXPECTED_CODES = {"9a": REJECTED, "9b": "tecNO_PERMISSION", "9c": "tecNO_PERMISSION",
                        "10a": "tecBAD_CREDENTIALS", "10b": "tecNO_PERMISSION"}
FLEET_REQUIRED_AMENDMENTS = ("DID", "Credentials", "DepositAuth", "DepositPreauth")
ASF_REQUIRE_DEST = 1                         # https://xrpl.org/docs/references/protocol/transactions/types/accountset
ASF_DISABLE_MASTER = 4
LSF_REQUIRE_DEST_TAG = 0x00020000            # https://xrpl.org/docs/references/protocol/ledger-data/ledger-entry-types/accountroot
ASF_BY_NAME = {"asfRequireDest": ASF_REQUIRE_DEST, "asfDepositAuth": ASF_DEPOSIT_AUTH,
               "asfDisableMaster": ASF_DISABLE_MASTER}
PREAUTH_MODES = {"Authorize": "authorize", "Unauthorize": "unauthorize",
                 "AuthorizeCredentials": "authorize_credentials",
                 "UnauthorizeCredentials": "unauthorize_credentials"}

# ---------------------------------------------------------------- node gate (Part B)
# Allowed ONLY under the node gate. The testnet gate, the testnet tx guard and testnet runs refuse
# them. Pages: paymentchannelcreate / paymentchannelfund / paymentchannelclaim / signerlistset,
# submit_multisigned, ledger_accept (stand-alone only, admin), accountset asfDisableMaster.
NODE_ONLY_TX = frozenset({"PaymentChannelCreate", "PaymentChannelFund", "PaymentChannelClaim", "SignerListSet"})
NODE_ONLY_RPC = frozenset({"submit_multisigned", "ledger_accept"})
NODE_ONLY_ASF = frozenset({ASF_DISABLE_MASTER})
NODE_HARD_ALLOWED_TX = frozenset(HARD_ALLOWED_TX | NODE_ONLY_TX | {"SetRegularKey"})   # SetRegularKey for the node runs
# DEFAULT_NODE_ROOT / NODE_ROOT (the node folder) are site settings too: set in site_config with the
# testnet root (NODE_ROOT = DEFAULT_NODE_ROOT); tests patch config.NODE_ROOT as before.
# NODE_RUNLOG_NAME is a site setting (site_config.py).
NODE_IMAGE_REPO = "rippleci/xrpld"
NODE_IMAGE_DIGEST = "74aaec05f91c55ab80046c7c73d4fb129f5db0dc9b056f2b30907d31d1c4c2f2"  # design N1
NODE_CONTAINER = "mtx-xrpld"
NODE_VOLUME = "mtx-xrpld-db"
NODE_CONF_DIR_IN_CONTAINER = "/etc/xrpld"
NODE_CONF_NAME = "rippled.cfg"
# No published port and no host-side client. Every node RPC runs as
# `docker exec mtx-xrpld xrpld --conf /etc/xrpld/rippled.cfg <method> [params]` (client mode is admin).
# Reads, with or without the node write policy:
NODE_EXEC_RPC = frozenset({"server_info", "feature", "fee", "ledger", "ledger_entry", "tx", "account_info",
                           "account_objects", "account_channels", "channel_verify", "deposit_authorized"})
# Through the same exec, only with the node write policy and in the client-mode forms confirmed from
# rippled 3.4.1 RPCCall.cpp: submit <tx_blob>, submit_multisigned <tx_json>, ledger_accept.
# Everything else (stop, wallet_propose, sign*, connect, log_level, ...) refused.
NODE_EXEC_WRITE_RPC = frozenset({"submit", "submit_multisigned", "ledger_accept"})
NODE_ADMIN_RPC = frozenset(NODE_EXEC_RPC | NODE_EXEC_WRITE_RPC)
NODE_KNOWN_RPC = NODE_ADMIN_RPC
SIGNER_KEY_DIR = "signers"                   # <signer dir>\<FLEET>\<SIGNER>.key, one key per file
# Node runner. The stand-alone genesis account is documented on
# https://xrpl.org/docs/concepts/networks-and-servers/rippled-server-modes ("genesis account");
# its secret is public and is used against this node only. It is never in code: the operator writes it to
# <signer dir>\GENESIS\MASTER.key as MTXNET_SIGNER_GENESIS_MASTER=<secret> (same custody rules).
GENESIS_ADDRESS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_KEY = ("GENESIS", "MASTER")
# Node payment cap: the bound must cover the worst-case genesis
# amounts sized from the reserves (at 10/2 that is OPERATOR 2,011 XRP). It was raised
# from 1,015,000,000 to 2,020,000,000 so the run can finish under 10/2 when
# the node authorization names the 2,020 line. The value enforced is still the one it names; this constant is
# only the code's upper bound. The testnet ceiling MAX_PAYMENT_DROPS (2 XRP) stays for testnet runs.
# This block keeps NODE_MAX_PAYMENT_DROPS on line 160: do not collapse it.
# The node gate still reads the named cap; the authorization file is not edited here.
NODE_MAX_PAYMENT_DROPS = 2_020_000_000       # 2,020 standalone-only XRP
NODE_STOP_FILE = "STOP"                      # operator stop file in the node root, checked before every docker command

# ---------------------------------------------------------------- live design (live testnet and node runs)
# Live-run settings. They sit here rather than higher up
# so NODE_MAX_PAYMENT_DROPS keeps its pinned line 160 (comment above).
# The channel RPCs in KNOWN_RPC and SetRegularKey are edited in place on their own lines.
# LIVE_DESIGN_FILENAME is a site setting (site_config.py).
LIVE_DESIGN_REWRITE = 5          # older versions are refused
TESTNET_CHANNEL_TX = frozenset({"PaymentChannelCreate", "PaymentChannelFund", "PaymentChannelClaim"})   # channel types for the live testnet runs
# The live runs' per-run log names are site settings (see L9-L13).

LIVE_ACCOUNT_NAMES = ("C1_PAYER", "C1_PAYEE", "C1_DEV", "C3_PAYER", "C3_PAYEE", "C3_DEV")
LIVE_SEED_PREFIX = ("MTXNET_LIVE_SEED_")      # .env names for the live testnet run; never the other runners' names
LIVE_ACCOUNT_NAMES_S = tuple("S_" + n for n in LIVE_ACCOUNT_NAMES)   # the standing live run's own names
FLEETMGR_DIR = "fleetmgr"                    # fleet-manager folder name under the testnet and node roots
LIVE_SETTLE_DELAY = 600                      # C1.7 / C2.e1 / C3a.2: SettleDelay 600

# ---------------------------------------------------------------- fleet container run (Stages 1-3)
FLEET_MAX_PAYMENT_DROPS = 80_000_000         # 80 XRP fail-closed ceiling (Stage 3 orchestrator funding)
FLEET_SETTLE_DELAY = 3600                    # 3,600 s SettleDelay for fleet payment channels
FLEET_CLAIM_BALANCE_CAP_DROPS = 20_000_000   # 20 XRP cumulative PaymentChannelClaim Balance cap
FLEET_CHANNEL_CAP_DROPS = 2_000_000          # 2 XRP PaymentChannelCreate and PaymentChannelFund cap
FLEET_STAGE1_URL = "http://mtx-s1-xrpld:5005/"
FLEET_FAUCET_URL = "https://faucet.altnet.rippletest.net/"
FLEET_STAGE_ENDPOINTS = {
    1: (FLEET_STAGE1_URL,),
    2: (TESTNET_URL, FLEET_FAUCET_URL),
    3: (TESTNET_URL, FLEET_FAUCET_URL),
}
FLEET_STAGE_ACCOUNT_COUNTS = {1: 10, 2: 50, 3: 97}   # S1: 9 + genesis; S2: 50; S3: 97
FLEET_MAX_ACCOUNTS = 100

# Site settings (L9-L13): this machine's run tooling may add names that are not library
# constants. The library runs without them.
try:
    from .site_config import *  # noqa: F401,F403
except ModuleNotFoundError as e:
    if e.name != f"{__package__}.site_config":
        raise
