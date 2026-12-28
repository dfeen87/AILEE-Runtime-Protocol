"""One offline research round. The caller owns the pins, policy, clock and local slot."""
from dataclasses import asdict, dataclass
from itertools import islice

from pilots.mainnet import administration as ad, chain_view as cv, observatory as obs
from pilots.mainnet.fee_policy import ceildiv
from pilots.network import components as files

require, encode, uint = cv.require, cv.canonical, cv.strict_int
LIMIT = 8192
MAX_INT = 2**63-1
SIZE = 234  # estimated total transaction vbytes in both arms
PROFILE = "collective-lab/1"


def domain(role):
    return (PROFILE+"/"+role+"\0").encode("ascii")


def digest(role, value):
    return cv.sha(domain(role)+encode(value))


@dataclass(frozen=True)
class Pin:
    member: str
    key: str
    scope: str
    raw_pin: str
    meta_pin: str
    sequence: int = 1
    previous: str = "0"*64
    max_age: int = 300
    max_count: int = 8
    max_fee: int = 5000
    max_rate: int = 20000


@dataclass(frozen=True)
class Plan:
    round_id: str
    generation: int
    roster: tuple[Pin, ...]


@dataclass(frozen=True)
class Offer:
    raw: bytes
    meta: bytes
    envelope: bytes


@dataclass(frozen=True)
class Batch:
    offers: tuple[Offer, ...]
    manifest: bytes
    proofs: tuple[bytes, ...]


@dataclass(frozen=True)
class Replay:
    commitment: str
    records: int  # authenticated scope and ordinal
    unique_payloads: int  # conservative cross-scope credit
    slack: int
    remaining: tuple[int, ...]
    execution_records: None = None
    broadcast: bool = False


def policy(plan):
    require(type(plan) is Plan and ad.digest_pin(plan.round_id) and uint(plan.generation, 1, MAX_INT)
            and type(plan.roster) is tuple and 1 <= len(plan.roster) <= 4, "roster")
    for p in plan.roster:
        require(type(p) is Pin and cv.source_id(p.member)
                and all(ad.digest_pin(d) for d in (p.scope, p.raw_pin, p.meta_pin))
                and uint(p.sequence, 1, MAX_INT) and cv.lower_hex(p.previous, 64)
                and (p.previous == "0"*64) == (p.sequence == 1)
                and uint(p.max_age, 1, 300) and uint(p.max_count, 1, 8)
                and uint(p.max_fee, 1, 5000) and uint(p.max_rate, 1, 20000), "member policy")
        ad.public_key(p.key)
    for field in ("member", "scope", "key", "raw_pin", "meta_pin"):
        values = [getattr(p, field) for p in plan.roster]
        require(len(set(values)) == len(values), "duplicate "+field)
        if field == "member":
            require(sorted(values) == values, "roster order")
    return digest("policy", asdict(plan))


def bounded(raw, limit=LIMIT):
    require(type(raw) is bytes and 0 < len(raw) <= limit, "size")


def _inspect(plan, p, offer):
    require(type(offer) is Offer, "offer")
    bounded(offer.raw, 262144)
    bounded(offer.meta, 65536)
    require(cv.sha(offer.raw) == p.raw_pin and cv.sha(offer.meta) == p.meta_pin, "retained bytes")
    sample = obs.NativeSample(offer.raw, p.raw_pin, 0, offer.meta)
    x = obs.inspect_sample(sample, p.scope)
    selected = x["selected"]
    require(x["mode"] == "SIMULATED" and x["external_connected"] and not x["quarantined"]
            and x["selection_persisted"] and x["snapshot_metadata_verified"]
            and x["snapshot_pin"] == p.meta_pin and selected and x["count"] <= p.max_count
            and selected["checkpoint_count"] == x["count"] and selected["root"] == x["root"]
            and selected["external_tip_hash"] == x["external_tip_hash"]
            and selected["external_tip_height"] == x["external_height"], "ineligible prefix")
    from . import native_profile
    native_profile.check(offer)
    age = x["tick"]-x["checkpoints"][0]["fast_tick_index"]
    require(age <= p.max_age, "age")
    body = dict(member=p.member, generation=plan.generation, round=plan.round_id, scope=p.scope,
                sequence=p.sequence, previous=p.previous, sample=p.raw_pin, snapshot=p.meta_pin,
                root=x["root"], selection=selected["selection_id"], count=x["count"], age=age)
    # Synthetic scopes can replay identical native work. Deduplicate normalized
    # state/anchor pairs before dividing any cost by the underlying workload.
    payloads = {(obs.native_digest(cp["local_state_root"]),
                 obs.native_digest(cp["local_anchor_commitment"])) for cp in x["checkpoints"]}
    return body, payloads


def assertion(plan, p, offer):
    return _inspect(plan, p, offer)[0]


def signed(p, offer):
    require(type(offer) is Offer, "offer")
    e = cv.closed(offer.envelope, LIMIT, {"body", "signature"})
    b = e["body"]
    require(type(b) is dict and b.keys() == {
        "member","generation","round","scope","sequence","previous","sample","snapshot",
        "root","selection","count","age"} and b["member"] == p.member and b["scope"] == p.scope
        and uint(b["sequence"], p.sequence, p.sequence) and b["previous"] == p.previous
        and uint(b["generation"], 1, MAX_INT) and uint(b["count"], 1, 8) and uint(b["age"], 0, 300)
        and all(ad.digest_pin(b[k]) for k in ("round","root","selection","sample","snapshot")), "body")
    ad.verify_sig(ad.public_key(p.key), e["signature"], domain("offer"), b)
    return b


def conflict(plan, first, second):
    """Conflicting signed assertions at one cursor. Neither assertion earns credit."""
    policy(plan)
    a = cv.closed(first.envelope, LIMIT, {"body", "signature"})["body"]
    require(type(a) is dict, "identity")
    p = next((p for p in plan.roster if p.member == a.get("member")), None)
    require(p is not None, "identity")
    x, y = signed(p, first), signed(p, second)
    require(x["round"] == y["round"] == plan.round_id
            and x["generation"] == y["generation"] == plan.generation, "cursor")
    return encode(x) != encode(y)


def tree(bodies):
    n = len(bodies)
    level = [digest("leaf", [i, b]) for i, b in enumerate(bodies)]
    level.extend(digest("empty", i) for i in range(n, 1 << (n-1).bit_length()))
    paths = [[] for _ in bodies]
    depth = 0
    while len(level) > 1:
        for i in range(n):
            paths[i].append(level[(i >> depth) ^ 1])
        level = [digest("node", level[i:i+2]) for i in range(0, len(level), 2)]
        depth += 1
    return level[0], paths


def _rebuild(plan, offers):
    context = policy(plan)
    n = len(plan.roster)
    require(type(offers) is tuple and len(offers) == n, "membership")
    bodies, unique = [], set()
    for p, offer in zip(plan.roster, offers, strict=True):
        b = signed(p, offer)
        expected, payloads = _inspect(plan, p, offer)
        require(encode(b) == encode(expected), "replay")
        unique.update(payloads)
        bodies.append(b)
    for key in ("root", "selection"):
        require(len({b[key] for b in bodies}) == n, "duplicate history")
    root, paths = tree(bodies)
    doc = dict(profile=PROFILE, network="simulation", minimum=3, policy=context,
               round=plan.round_id, generation=plan.generation, count=n, root=root)
    commitment = digest("manifest", doc)
    proofs = tuple(encode(dict(index=i, member=b["member"], commitment=commitment,
                               siblings=paths[i])) for i, b in enumerate(bodies))
    replay = Replay(commitment, sum(b["count"] for b in bodies), len(unique),
                    min(p.max_age-b["age"] for p, b in zip(plan.roster, bodies, strict=True)),
                    tuple(p.max_count-b["count"] for p, b in zip(plan.roster, bodies, strict=True)))
    return Batch(offers, encode(doc), proofs), replay


def assemble(plan, offers):
    return _rebuild(plan, offers)[0]


def verify(plan, batch, commitment):
    require(ad.digest_pin(commitment) and type(batch) is Batch and type(batch.proofs) is tuple
            and 1 <= len(batch.proofs) <= 4, "batch")
    bounded(batch.manifest)
    for proof in batch.proofs:
        bounded(proof)
    expected, result = _rebuild(plan, batch.offers)
    require(result.commitment == commitment and expected.manifest == batch.manifest
            and expected.proofs == batch.proofs, "manifest or paths")
    return result


def fee(vbytes, rate):
    require(uint(rate, 1, 10**9) and uint(vbytes, 1, 10**6), "fee")
    return ceildiv(vbytes*rate, 1000)


def shares(members, total):
    require(type(members) is tuple and 1 <= len(members) <= 4 and all(map(cv.source_id, members))
            and tuple(sorted(set(members))) == members and uint(total, 1, MAX_INT), "allocation")
    q, r = divmod(total, len(members))
    return tuple(q + (i < r) for i in range(len(members)))


def schedule(rows, now, rate, connected, busy, *, voluntary_wait=True):
    """One pre-enrolled cohort. No backlog processing or authority."""
    require(type(rows) is tuple and 1 <= len(rows) <= 4 and uint(now, 0, MAX_INT)
            and type(connected) is bool and type(busy) is bool and type(voluntary_wait) is bool, "queue")
    for row in rows:
        require(type(row) is tuple and len(row) == 3 and cv.source_id(row[0])
                and uint(row[1], 0, now) and uint(row[2], 1, MAX_INT), "queue row")
    require(len(set(r[0] for r in rows)) == len(rows), "duplicate")
    age = now-min(r[1] for r in rows)
    peak = max(r[2] for r in rows)
    if age > 6 or peak > 8:
        return "breach", ()
    if busy or not connected or not uint(rate, 1, 20000) or fee(SIZE, rate) > 5000:
        return ("breach" if age == 6 or peak == 8 else "blocked"), ()
    if voluntary_wait and len(rows) < 2 and age < 3 and peak < 8:
        return "wait", ()
    return "ready", tuple(r[0] for r in sorted(rows, key=lambda r: (r[1], r[0])))


@dataclass(frozen=True)
class Terms:
    commitment: str
    candidate: str
    nonce: str
    view: str
    slot: str
    rate: int
    ceiling: int
    issued: int
    expiry: int
    generation: int


@dataclass(frozen=True)
class Context:
    time: int
    generation: int
    view: str | None
    view_time: int
    pending: tuple[int, ...]
    elapsed_ticks: int = 0


def slot(path):
    info = files.check_private_dir(path)
    return digest("slot", [info.st_dev, info.st_ino])


def status(path):
    files.check_private_dir(path)
    names = {p.name for p in islice(path.iterdir(), 3)}
    if not names:
        return "unused"
    if names != {"reserved", "recorded"}:
        return "held"
    def read(name):
        return files.read_checked_file(path/name, LIMIT, allowed_modes={0o400})[0]
    payload = read("recorded")
    return "recorded" if read("reserved") == digest("reserved", cv.sha(payload)).encode() else "held"


def validate_consent(plan, terms, approvals):
    """Verify exact signed terms, without establishing a live slot or context."""
    policy(plan)
    require(type(terms) is Terms and type(approvals) is tuple
            and len(approvals) == len(plan.roster)
            and all(ad.digest_pin(d) for d in (terms.commitment, terms.candidate,
                                                terms.nonce, terms.view, terms.slot))
            and uint(terms.generation, plan.generation, plan.generation)
            and uint(terms.issued, 1, MAX_INT-60)
            and uint(terms.expiry, terms.issued+1, terms.issued+60)
            and uint(terms.rate, 1, min(p.max_rate for p in plan.roster))
            and uint(terms.ceiling, fee(SIZE, terms.rate), min(p.max_fee for p in plan.roster)), "limits")
    body = asdict(terms)
    for p, sig in zip(plan.roster, approvals, strict=True):
        ad.verify_sig(ad.public_key(p.key), sig, domain("consent"), body)
    return body


def record(path, plan, batch, terms, approvals, current):
    """Single retained slot, no network. An ambiguous attempt is permanently held."""
    body = validate_consent(plan, terms, approvals)
    result = verify(plan, batch, terms.commitment)
    require(terms.slot == slot(path), "slot")

    def check(earliest, elapsed, previous, observed):
        x = current()
        require(type(x) is Context and uint(x.time, earliest, terms.expiry-1)
                and uint(x.generation, plan.generation, plan.generation)
                and x.view == terms.view and uint(x.elapsed_ticks, elapsed, result.slack)
                and uint(x.view_time, max(observed, x.time-2), x.time)
                and type(x.pending) is tuple and len(x.pending) == len(result.remaining)
                and all(uint(value, low, high) for value, low, high in
                        zip(x.pending, previous, result.remaining, strict=True))
                and terms.slot == slot(path), "fenced")
        return x

    payload = encode(dict(terms=body, approvals=approvals, broadcast=False))
    bounded(payload)
    with files.directory_lock(path, timeout=0):
        require(status(path) == "unused", "spent or ambiguous")
        before = check(terms.issued, 0, (0,)*len(plan.roster), 0)
        files.atomic_write_new_mode(path/"reserved", digest("reserved", cv.sha(payload)).encode(), 0o400)
        check(before.time, before.elapsed_ticks, before.pending, before.view_time)
        files.atomic_write_new_mode(path/"recorded", payload, 0o400)
