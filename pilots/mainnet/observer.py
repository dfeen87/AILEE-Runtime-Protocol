"""V50B executable observation contract scaffold."""
from dataclasses import dataclass

@dataclass(frozen=True)
class PublicSource:
    source_id: str
    host: str

SOURCES = (PublicSource("blockstream-public", "blockstream.info"),
           PublicSource("mempool-public", "mempool.space"))

def observe_round(fetch, *, request_nonce, minimum_tip_height, timeout_s=45, monotonic=None, wall_time=None):
    raise NotImplementedError("V50B contract first")

def run_isolated(args, *, timeout_s):
    raise NotImplementedError("V50B isolation contract first")
