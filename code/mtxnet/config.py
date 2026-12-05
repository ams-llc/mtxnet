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






FUND_STATE_NAME = "fund-state.json"   # testnet\ state: fees of sends made by testnet\scripts

FUND_TZ = "America/New_York"         # Expires "ET" = America/New_York
# DEFAULT_TESTNET_ROOT / TESTNET_ROOT are site settings (Q4, 2026-11-04): set in site_config, not shipped.
# The ONLY testnet root the runners and the script gate accept (fleet review, blocker 2:
# --testnet-root pointed at an empty folder read as 0 runs / 0 fees). Tests patch this
# attribute, like FUND_PATH; there is no CLI or environment override.
# (TESTNET_ROOT = DEFAULT_TESTNET_ROOT is set in site_config with it; tests patch config.TESTNET_ROOT as before.)
GENESIS_NAME = "fund-genesis.json"   # testnet\ or node\: first-seen marker per authorization key
CODE_ROOT = Path(__file__).resolve().parents[1]   # ...\MTXNET\code

DESIGN_FILENAME = "DESIGN-testnet-identity-payments.md"
SCRIPTS_REWRITE = 3
DESIGN_REWRITE = 6

ACCOUNT_NAMES = ("ISSUER", "DEVICE_A", "DEVICE_B", "NOCRED")

CRED_TYPE_ASCII = "DEVICE_V1"
CRED_TYPE_HEX = CRED_TYPE_ASCII.encode("utf-8").hex()   # same as xrpl.utils.str_to_hex

# Design rewrite 5, run-authorization draft "Allowed actions" (DelegateSet removed in rewrite 5).
# The runner uses the intersection of this set and the types named in the run authorization.
HARD_ALLOWED_TX = frozenset({
    "DIDSet", "CredentialCreate", "CredentialAccept", "CredentialDelete",
    "AccountSet", "DepositPreauth", "Payment",
})
# FUND draft: read-only RPC (feature, account_info, account_objects, account_lines,
# account_offers, deposit_authorized, tx).
ALLOWED_RPC = frozenset({
    "feature", "account_info", "account_objects", "account_lines",
    "account_offers", "deposit_authorized", "tx",
})

# Every read-only RPC any run authorization so far has named (design rw6 / long-run draft L7).
# The list in force is parsed from the run authorization; this set only bounds what the parser accepts.
KNOWN_RPC = frozenset(ALLOWED_RPC | {"server_info", "ledger_entry", "ledger", "fee", "account_channels", "channel_verify", "server_definitions"})
# Calls xrpl-py 5.2.0 itself makes inside autofill_and_sign / submit_and_wait
# (asyncio/clients/client.py L73 server_info; asyncio/ledger/main.py L25 ledger, L97 fee;
# reliable_submission.py submit + tx). The real backend needs all of them on the FUND list.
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

EXPECTED_CODES = {                   # SCRIPTS rewrite 2
    "8a": "tecNO_PERMISSION", "8b": "tecNO_PERMISSION",
    "9a": "tecBAD_CREDENTIALS", "9b": "tecNO_PERMISSION",
}

FAILED_STEP_CEILING = 8              # design loop ceiling: 8 failed steps (default if FUND names none)

PLANNED_STEPS = (1, 2, 3, 4, 5, 7, 8, 9, 10)   # step 6 removed in design rewrite 5


# ---------------------------------------------------------------- fleet design (Part A)
# design\DESIGN-fleet-and-node.md rewrite 8 since 2026-10-22n (SHA-256 ABCC98DD...8AC8;
# R3 and A1 picked; was rewrite 4, 8CD6D6A8...7C05C7; per the design's L3 header, rewrites 5-8 changed
# only the "N4 standalone genesis" options section and its log). A run authorization Method
# naming another rewrite of this design is refused (fundgate.method_reasons). The old runner accepts
# only DESIGN_FILENAME; the fleet runner only FLEET_DESIGN_FILENAME; each refuses the other.
FLEET_DESIGN_FILENAME = "DESIGN-fleet-and-node.md"
FLEET_DESIGN_REWRITE = 8
FLEET_ACCOUNT_NAMES = ("FLEET_A", "FLEET_B", "DEV_A1", "NOCRED")
FLEET_SEED_PREFIX = ("MTXNET_FLEET_SEED_")    # .env names; never the old runner's names
RUNLOG_NAME = "RUNLOG.md"
FLEET_RUNLOG_NAME = "RUNLOG-fleet.md"
TESTNET_RUNLOGS = (RUNLOG_NAME, FLEET_RUNLOG_NAME)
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
NODE_HARD_ALLOWED_TX = frozenset(HARD_ALLOWED_TX | NODE_ONLY_TX | {"SetRegularKey"})   # G13 (live rw3)
# DEFAULT_NODE_ROOT / NODE_ROOT (<project root>\node) are site settings too: set in site_config with the
# testnet root (NODE_ROOT = DEFAULT_NODE_ROOT); tests patch config.NODE_ROOT as before.
NODE_RUNLOG_NAME = "RUNLOG-node.md"
NODE_IMAGE_REPO = "rippleci/xrpld"
NODE_IMAGE_DIGEST = "74aaec05f91c55ab80046c7c73d4fb129f5db0dc9b056f2b30907d31d1c4c2f2"  # design N1
NODE_CONTAINER = "mtx-xrpld"
NODE_VOLUME = "mtx-xrpld-db"
NODE_CONF_DIR_IN_CONTAINER = "/etc/xrpld"
NODE_CONF_NAME = "rippled.cfg"
# Design rw2 N3: no published port and no host-side client. Every node RPC runs as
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
SIGNER_KEY_DIR = "signers"                   # node\signers\<FLEET>\<SIGNER>.key, one key per file
# Node runner (final review blocker 1). The stand-alone genesis account is documented on
# https://xrpl.org/docs/concepts/networks-and-servers/rippled-server-modes ("genesis account");
# its secret is public and is used against this node only. It is never in code: the operator writes it to
# node\signers\GENESIS\MASTER.key as MTXNET_SIGNER_GENESIS_MASTER=<secret> (same custody rules).
GENESIS_ADDRESS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_KEY = ("GENESIS", "MASTER")
# Node payment cap (design rw4 Cap math + rw8 R2/R3: the bound must cover the worst-case genesis
# amounts N5 sizes from the reserves; at 10/2 that is OPERATOR 2,011 XRP). 2026-10-22n2 Cap B1
# (2026-10-22n2): raised from 1,015,000,000 to 2,020,000,000 so R3+A1 can finish under 10/2 when
# the node authorization names the 2,020 line. The value enforced is still the one it names; this constant is
# only the code's upper bound. The testnet ceiling MAX_PAYMENT_DROPS (2 XRP) stays for testnet runs.
# Line number kept at L160 (Cap B1 / rw8 R2): do not collapse this block.
# The node gate still reads the named cap; the authorization file is not edited here.
NODE_MAX_PAYMENT_DROPS = 2_020_000_000       # 2,020 standalone-only XRP (rw8 R2; Cap B1)
NODE_STOP_FILE = "STOP"                      # operator stop: <NODE_ROOT>\STOP before every docker command

# ---------------------------------------------------------------- live design (live testnet and node runs)
# design\\DESIGN-live-recovery-reset.md rewrite 3 (SHA-256 07609845...DA80). G1 asks for
# these "after L93"; they sit here instead so NODE_MAX_PAYMENT_DROPS keeps its pinned line L160 (comment above).
# G8 (account_channels, channel_verify in KNOWN_RPC) and G13 (SetRegularKey) are edited in place on their own lines.
LIVE_DESIGN_FILENAME = "DESIGN-live-recovery-reset.md"
LIVE_DESIGN_REWRITE = 5          # design rw5 L402; rewrite 4 and older are stale
TESTNET_CHANNEL_TX = frozenset({"PaymentChannelCreate", "PaymentChannelFund", "PaymentChannelClaim"})   # G8
# The live runs' per-run log names are site settings (see L9-L13).

LIVE_ACCOUNT_NAMES = ("C1_PAYER", "C1_PAYEE", "C1_DEV", "C3_PAYER", "C3_PAYEE", "C3_DEV")
LIVE_SEED_PREFIX = ("MTXNET_LIVE_SEED_")      # testnet\.env names for the live testnet run; never the other runners' names
LIVE_ACCOUNT_NAMES_S = tuple("S_" + n for n in LIVE_ACCOUNT_NAMES)   # Entry S: its own names (S rw4 L56)
FLEETMGR_DIR = "fleetmgr"                    # testnet\fleetmgr\ (live testnet run), node\fleetmgr\ (live node run)
LIVE_SETTLE_DELAY = 600                      # C1.7 / C2.e1 / C3a.2: SettleDelay 600

# Site settings (L9-L13): this machine's run tooling may add names that are not library
# constants. The library runs without them.
try:
    from .site_config import *  # noqa: F401,F403
except ModuleNotFoundError as e:
    if e.name != f"{__package__}.site_config":
        raise
