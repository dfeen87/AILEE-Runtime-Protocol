"""Optional disposable Core 30.2 regtest. Only an unspendable coinbase output."""
import json
from pathlib import Path
import tempfile

from pilots.bridge.tests.regtest import _Core
from pilots.mainnet import administration as ad, chain_view as cv


def capture(commitment):
    cv.require(ad.digest_pin(commitment), "commitment")
    with tempfile.TemporaryDirectory() as root:
        core = _Core(Path(root).resolve())
        # The shared lab never calls wallet RPCs. Disable wallet support explicitly too.
        (core.root/"bitcoin.conf").write_text("disablewallet=1\n")
        try:
            core.start()
            block, = json.loads(core.call("generatetodescriptor", "1", f"raw(6a20{commitment})"))
            successors = json.loads(core.call("generatetodescriptor", "2", "raw(51)"))
            tip = core.call("getbestblockhash")
            cv.require(tip == successors[-1], "tip")
            tx, = json.loads(core.call("getblock", block, "2"))["tx"]
            proof = dict(headers_hex=[core.call("getblockheader", h, "false")
                                      for h in [block, *successors]], anchor_tx_hex=tx["hex"],
                         commitment_hex=commitment, merkle_branch_hex=[], tx_index=0,
                         anchor_header_index=0, required_confirmations=3)
            return proof, dict(tip=tip, anchor_block=block, network="regtest", txid=tx["txid"],
                               coinbase_vsize=tx["vsize"], weight=tx["weight"], fee_sat=None)
        finally:
            core.stop()
