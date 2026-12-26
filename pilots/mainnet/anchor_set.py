"""V50E executable multi-candidate anchor contract scaffold."""
from dataclasses import dataclass

@dataclass(frozen=True)
class RegtestContext:
    tip: bytes
    tip_sha256: str
    window: bytes

@dataclass(frozen=True)
class MainnetContext:
    admin: object
    pins: dict

def view_selection(context):
    raise NotImplementedError("V50E contract first")

def make_record(network,commitment,generation,previous,view_sha256,candidates):
    raise NotImplementedError("V50E contract first")

def replay(records,contexts,terminal_pin,network,minimum,raw_intent,commitment,bridge,admin,binaries,**pins):
    raise NotImplementedError("V50E contract first")
