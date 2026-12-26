"""Bridge/1 structural contract. A well-formed digest is never a verdict."""
from hashlib import sha256
import re

from pilots.interchange import contract as wire

VERSION = "ailee-dual-clock-bridge/1"
DOMAIN = b"ailee-dual-clock-bridge-1/"
MAX_MANIFEST = 4096
MAX_CLOCK = 16_384
MAX_CHAIN = 327_680
MAX_STAGE = 409_600
TRANSITIONS = ("enroll", "witness_signed", "state_sync", "state_sync",
               "reserve_attempt", "reserve_attempt", "intent", "commit_complete")
TARGET = dict(mode="SIMULATED", checkpoint_id="ckpt-1-e0", epoch=1, tick=50)
# These are real catalog requests. Changing the workload requires another profile.
CALLS = (("add", "1100000019000000"), ("mul", "0200000003000000"))


def require(ok, reason):
    if not ok:
        raise ValueError("bridge: " + reason)


def fields(obj, *names):
    require(type(obj) is dict and obj.keys() == set(names), "fields")


def digest_fields(obj, *names):
    for key in names:
        require(wire.is_hex(obj[key], 64) and obj[key] != "0" * 64, "invalid " + key)


def exact(obj, **constants):
    for key, value in constants.items():
        require(type(obj[key]) is type(value) and obj[key] == value, "invalid " + key)


def encode(obj):
    return wire.encode_strict_cbor(obj, max_bytes=MAX_MANIFEST, max_array_items=0, max_map_entries=16)


def _hash(label, obj):
    return sha256(DOMAIN + label + b"\0" + encode(obj)).hexdigest()


def opening(scope):
    """Before the first grant. Never take scope from a publisher."""
    keys = ("trust_sha256", "policy_digest", "witness_key", "custodian_key", "run_id",
            "enrollment_digest", "retained_digest", "challenge")
    fields(scope, *keys, "history_id", "custodian_id", "peer_id", "retained_seq")
    digest_fields(scope, *keys)
    exact(scope, peer_id="a", retained_seq=1)
    require(wire.is_hex(scope["history_id"], 32), "history")
    identity = scope["custodian_id"]
    require(type(identity) is str and re.fullmatch("[a-z][a-z0-9-]{0,31}", identity), "custodian")
    require(scope["custodian_key"] != scope["witness_key"], "role overlap")
    return _hash(b"open", dict(scope=scope, target=TARGET, count=len(CALLS), version=VERSION))


def closing(scope, heartbeat, first_head):
    """At rollover, after event 1 and before issuing the terminal grant."""
    keys = ("state_root", "local_anchor", "journal_head", "report_sha256")
    fields(heartbeat, *TARGET, *keys, "journal_size")
    exact(heartbeat, **TARGET, journal_size=2)
    digest_fields(heartbeat, *keys)
    body = dict(opening=opening(scope), heartbeat=heartbeat, first_head=first_head)
    digest_fields(body, "first_head")
    return _hash(b"close", body)


def selection(close_digest, checkpoint_digest):
    """Full-width reference retained independently before export/acceptance."""
    body = dict(closing=close_digest, checkpoint_digest=checkpoint_digest)
    digest_fields(body, *body)
    return _hash(b"selection", body)


def manifest_bytes(doc):
    fields(doc, "version", "scope", "heartbeat", "execution", "accepted")
    exact(doc, version=VERSION)
    execution = doc["execution"]
    keys = ("first_head", "head", "checkpoint_digest", "package_sha256", "envelope_sha256")
    fields(execution, "count", *keys)
    exact(execution, count=len(CALLS))
    digest_fields(execution, *keys)
    closing(doc["scope"], doc["heartbeat"], execution["first_head"])
    accepted = doc["accepted"]
    fields(accepted, "seq", "record_digest", "decision_sha256", "local_policy_sha256")
    exact(accepted, seq=len(TRANSITIONS))
    digest_fields(accepted, "record_digest", "decision_sha256", "local_policy_sha256")
    return encode(doc)


def parse_manifest(raw):
    doc = wire.decode_strict_cbor(raw, max_bytes=MAX_MANIFEST, max_array_items=0, max_map_entries=16)
    require(manifest_bytes(doc) == raw, "manifest")
    return doc


def commitment(raw):
    return _hash(b"manifest", parse_manifest(raw))
