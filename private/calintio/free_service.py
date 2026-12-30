"""A single private operator slot. No wallet, observer, paid order, public listener or signer."""

import secrets
import threading
import subprocess
from pathlib import Path

from free_protocol import (
    collect,
    destination,
    exact,
    fingerprint,
    native_manifest,
    now,
    number,
    offer_body,
    replay,
    replay_with_native,
    seal,
    unpack,
    validate,
    verify_native,
)
from premium import HERE, atomic, encode, parse, require
import reporting
from transport import RelayHTTPClient, TransportKeys, open_envelope, seal_envelope

ROLES = ("customer", "operator")


def peer(role):
    return ROLES[1 - ROLES.index(role)]


def initial_state(role):
    return dict(
        stage="off" if role == "operator" else "waiting",
        revision=0,
        seq=0,
        received=0,
        cursor=0,
        outbox=[],
        chain=[],
        used={},
        attempts=[],
        archive={},
        offer=None,
    )


def stage_choices(folder_root, custom=None):
    catalog = parse((HERE / "catalog.json").read_bytes())
    sources = {k: (HERE / "fixtures" / k, v["manifest"]) for k, v in catalog.items()}
    if custom:
        path = custom / "manifest.json"
        require(path.stat().st_size <= 8192, "Manifest too large")
        m = parse(path.read_bytes())
        sources = {m["driver"]: (custom / "evidence", m)}
    choices = {}
    for k, (folder, m) in sources.items():
        native_manifest(m)
        data, size = collect(folder, m)
        choices[k] = dict(manifest=m, bytes=size, example=not custom)
        atomic(folder_root / (k + ".json"), encode(data))
    return choices


def provision(root, url, custom=None):
    """Local provisioning substitutes for two independent exchanges of public pins."""
    require(not any((root / role).exists() for role in ROLES), "Incomplete setup. Preserve this folder.")
    keys = {}
    pins = dict(session=secrets.token_hex(32))
    for role in ROLES:
        folder = root / role
        (folder / "identity").mkdir(mode=0o700, parents=True)
        keys[role] = TransportKeys.load_or_create(folder)
        pins[role] = TransportKeys.load_or_create(folder / "identity").sign_pub_hex
    token = secrets.token_hex(32)
    st, session = RelayHTTPClient(url, keys["operator"]).create_session(pins["session"], token, 7200)
    require(st == 200, "Unable to open private relay session")
    st, join = RelayHTTPClient(url, keys["customer"]).join_session(pins["session"], token)
    require(st == 200 and join["operator_key"] == keys["operator"].sign_pub_hex, "Pairing failed")
    for role in ROLES:
        other = keys[peer(role)]
        config = dict(
            role=role,
            pins=pins,
            until=session["expires_at"],
            transport=keys[role].sign_pub_hex,
            enc=keys[role].enc_pub_hex,
            peer=other.sign_pub_hex,
            peer_enc=other.enc_pub_hex,
        )
        state = initial_state(role)
        if role == "customer":
            config["choices"] = stage_choices(root / role, custom)
        atomic(root / role / "config.json", encode(config))
        atomic(root / role / "state.json", encode(state))
    atomic(root / "paired", encode(pins))


class Endpoint:
    def __init__(self, folder, url):
        self.folder = Path(folder)
        self.mu = threading.RLock()
        self.cfg = parse((self.folder / "config.json").read_bytes())
        self.role = self.cfg["role"]
        self.pins = self.cfg["pins"]
        self.sid = self.pins["session"]
        self.keys = TransportKeys.load(self.folder)
        self.identity = TransportKeys.load(self.folder / "identity")
        require(
            self.identity.sign_pub_hex == self.pins[self.role]
            and self.keys.sign_pub_hex == self.cfg["transport"]
            and self.keys.enc_pub_hex == self.cfg["enc"],
            "Restore the original keys",
        )
        self.client = RelayHTTPClient(url, self.keys, timeout=2)
        self.problem = None
        self.result_cache = None
        self.derived_cache = {}
        s = self.load()
        if s["stage"] == "running":
            self.failure(s, "interrupted")
            self.save(s)
        # Historical result access after a restart always repeats local verification.
        if s["stage"] == "verified":
            result = self.check_result(s)
            require(result == s["result"], "Saved verification changed")
            self.check_tip(s)

    def check_tip(self, s):
        tip = s.get("tip")
        if tip is not None and tip != {"choice": "skipped"}:
            exact(tip, "choice destination amount_sat network request operator payment_verified")
            number(tip["amount_sat"], 100000, 546)
            require(
                tip["choice"] == "prepared"
                and tip["request"] == s["request"]
                and tip["destination"] == s["chain"][-1]["body"]["destination"]
                and tip["operator"] == self.pins["operator"]
                and tip["network"] == "regtest"
                and tip["payment_verified"] is False,
                "Prepared tip no longer matches receipt",
            )

    def load(self):
        return parse((self.folder / "state.json").read_bytes())

    def save(self, s, change=True):
        if change:
            s["revision"] += 1
        self.persist(s)

    def persist(self, s):
        atomic(self.folder / "state.json", encode(s))

    def execute(self, job, files):
        return verify_native(job, files)

    def originals(self, job):
        dr = job["manifest"]["driver"]
        choice = self.cfg["choices"][dr]
        require(choice["manifest"] == job["manifest"] and choice["bytes"] == job["bytes"], "Changed input")
        return parse((self.folder / (dr + ".json")).read_bytes())

    def queue(self, s, kind, doc):
        s["seq"] += 1
        _, env = seal_envelope(
            self.keys,
            session_id=self.sid,
            recipient_tk=self.cfg["peer"],
            recipient_ek=self.cfg["peer_enc"],
            seq=s["seq"],
            kind="free-check",
            payload=encode({"type": kind, "data": doc}),
            expires_at=self.cfg["until"],
        )
        s["outbox"].append(env)

    def check_result(self, s):
        job = validate(s["chain"], self.pins, 5)
        result = replay(s["chain"], self.pins, self.originals(job), s["request"])
        mark = fingerprint(s["chain"])
        self.result_cache = (mark, result)
        return result

    def report(
        self,
        request,
        *,
        fmt="json",
        redaction="shareable-redacted",
        include_url_paths=False,
        include_io_values=False,
        preview=False,
    ):
        with self.mu:
            s = self.load()
            if request not in s["archive"]:
                require(s.get("request") == request and s["stage"] in reporting.LIFECYCLES,
                        "No report for this request")
                require(redaction=="shareable-redacted" and not include_io_values and not include_url_paths,
                        "Lifecycle exports are redacted")
                chain = s["chain"]
                require(2 <= len(chain) <= 4 and fingerprint(chain[1]) == request, "Request changed")
                return self.lifecycle_report(s["stage"], validate(chain, self.pins, len(chain)), request, fmt=fmt)
            chain = s["archive"][request]
            job = validate(chain, self.pins, 5)
            require(fingerprint(chain[1]) == request, "Request changed")
            key = (fingerprint(chain), fmt, redaction, bool(include_url_paths), bool(include_io_values))
            if preview and key in self.derived_cache:
                return self.derived_cache[key]
            result, native_report = replay_with_native(chain, self.pins, self.originals(job), request)
            if key not in self.derived_cache:
                out = reporting.render_native(
                    job["manifest"]["driver"],
                    native_report,
                    expected_commitment=result["report"],
                    fmt=fmt,
                    redaction=redaction,
                    include_url_paths=include_url_paths,
                    include_io_values=include_io_values,
                    execution_mode="locally-replayed",
                    receipt_format="calintio/free-check/1",
                    request_pin=request,
                    manifest_sha256=native_manifest(job["manifest"]),
                    declared_input_bytes=job["bytes"],
                    native_exit_code=0,
                )
                if redaction == "full-local":
                    return out
                self.derived_cache[key] = out
            return self.derived_cache[key]

    def lifecycle_report(self, stage, job=None, request_pin=None, *, fmt="json"):
        if not job:
            return None
        driver = job["manifest"]["driver"]
        size = job["bytes"]
        msha = native_manifest(job["manifest"])
        key = ("lifecycle", stage, driver, request_pin, size, fmt)
        if key not in self.derived_cache:
            self.derived_cache[key] = reporting.render_lifecycle(
                driver,
                stage,
                fmt=fmt,
                execution_mode="derived-from-saved-report",
                receipt_format="calintio/free-check/1",
                request_pin=request_pin,
                manifest_sha256=msha,
                declared_input_bytes=size,
            )
        return self.derived_cache[key]

    def receipt(self, request):
        with self.mu:
            s = self.load()
            chain = s["archive"][request]
            job = validate(chain, self.pins, 5)
            replay(chain, self.pins, self.originals(job), request)
            return chain

    def eligible(self, s, job):
        o = offer_body(s["offer"], self.pins, now())
        require(s["chain"][0] == s["offer"] and job["until"] > now(), "Offer changed or request expired")
        require(
            len(s["used"]) < o["jobs"] and sum(s["used"].values()) + job["bytes"] <= o["budget"],
            "Free work allowance reached",
        )
        require(job["id"] not in s["used"], "Request already reserved")

    def failure(self, s, reason):
        s.update(stage=reason, files=None)
        if now() < self.cfg["until"]:
            self.queue(s, "close", dict(request=s["request"], reason=reason))

    def decide(self, data):
        with self.mu:
            s = self.load()
            action = data["action"]
            require(
                type(data.get("revision")) is int and s["revision"] == data["revision"],
                "State changed. Review again.",
            )
            require(data.get("consent") is True, "Explicit consent required")
            params = data.get("params", {})
            exact(data, "action revision consent params")
            fields = {"enable": "drivers jobs limit budget destination", "request": "driver", "tip": "amount"}
            exact(params, fields.get(action, ""))
            stage = s["stage"]
            chain = s["chain"]
            if action not in ("skip", "tip"):
                require(now() < self.cfg["until"], "Session expired")
            if self.role == "operator":
                if action == "enable" and stage == "off":
                    addr = params["destination"]
                    if addr is not None:
                        destination(addr)
                    body = dict(
                        **self.pins,
                        network="regtest",
                        fee_sat=0,
                        capacity=1,
                        until=self.cfg["until"],
                        drivers=params["drivers"],
                        jobs=params["jobs"],
                        limit=params["limit"],
                        budget=params["budget"],
                        destination_hash=fingerprint(addr) if addr else None,
                    )
                    offer = seal(self.identity, "offer", body)
                    offer_body(offer, self.pins, now())
                    s.update(stage="available", offer=offer, address=addr)
                    self.queue(s, "offer", offer)
                elif action == "pause" and stage in (
                    "available",
                    "delivered",
                    "declined",
                    "cancelled",
                    "failed",
                    "expired",
                    "interrupted",
                    "refused",
                ):
                    s["stage"] = "paused"
                    self.queue(s, "pause", fingerprint(s["offer"]))
                elif action == "resume" and stage == "paused":
                    s["stage"] = "available"
                    self.queue(s, "offer", s["offer"])
                elif stage == "review" and action == "accept":
                    job = validate(chain, self.pins, 2)
                    self.eligible(s, job)
                    s["used"][job["id"]] = job["bytes"]
                    ack = seal(self.identity, "accept", dict(previous=s["request"], at=now()))
                    chain.append(ack)
                    s["stage"] = "accepted"
                    self.queue(s, "accept", ack)
                elif stage in ("review", "accepted", "ready") and action == "decline":
                    self.failure(s, "declined")
                elif stage == "ready" and action == "run":
                    job = validate(chain, self.pins, 4)
                    require(
                        job["until"] > now()
                        and s["used"].get(job["id"]) == job["bytes"]
                        and job["id"] not in s["attempts"],
                        "Expired or already attempted",
                    )
                    unpack(job, s["files"])
                    # This durable attempt consumes its reservation even on a crash.
                    s["attempts"].append(job["id"])
                    s["stage"] = "running"
                    self.save(s)
                    try:
                        report = self.execute(job, s["files"])
                        result = seal(
                            self.identity,
                            "delivery",
                            dict(
                                previous=fingerprint(chain[-1]),
                                at=now(),
                                report=report,
                                destination=s["address"],
                            ),
                        )
                        validate(chain + [result], self.pins, 5)
                        self.queue(s, "delivery", result)
                        s.update(stage="delivered", files=None)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        self.failure(s, "failed")
                else:
                    raise ValueError("Operator decision unavailable")
            elif action == "request" and stage == "available":
                choice = self.cfg["choices"][params["driver"]]
                t = now()
                job = dict(
                    id=secrets.token_hex(32),
                    offer=fingerprint(s["offer"]),
                    manifest=choice["manifest"],
                    bytes=choice["bytes"],
                    at=t,
                    until=min(t + 900, self.cfg["until"]),
                )
                req = seal(self.identity, "request", job)
                chain = [s["offer"], req]
                validate(chain, self.pins, 2)
                unpack(job, self.originals(job))
                s.update(stage="requested", chain=chain, request=fingerprint(req), tip=None)
                self.queue(s, "request", req)
            elif action == "release" and stage == "accepted":
                job = validate(chain, self.pins, 3)
                require(job["until"] > now(), "Acceptance expired")
                files = self.originals(job)
                unpack(job, files)
                auth = seal(self.identity, "release", dict(previous=fingerprint(chain[-1]), at=now()))
                chain.append(auth)
                s["stage"] = "released"
                self.queue(s, "release", dict(auth=auth, files=files))
            elif action == "cancel" and stage in ("requested", "accepted"):
                self.failure(s, "cancelled")
            elif action == "again" and stage in (
                "verified",
                "declined",
                "cancelled",
                "expired",
                "failed",
                "interrupted",
                "refused",
            ):
                require(s["offer"], "Operator is paused")
                s.update(stage="available", chain=[], tip=None)
                for key in ("request", "result", "warning"):
                    s.pop(key, None)
            elif action in ("skip", "tip") and stage == "verified" and s.get("tip") is None:
                self.check_result(s)
                addr = chain[-1]["body"]["destination"]
                require(addr is not None, "Tips are disabled")
                s["tip"] = (
                    {"choice": "skipped"}
                    if action == "skip"
                    else dict(
                        choice="prepared",
                        destination=destination(addr),
                        amount_sat=number(params["amount"], 100000, 546),
                        network="regtest",
                        request=s["request"],
                        operator=self.pins["operator"],
                        payment_verified=False,
                    )
                )
            else:
                raise ValueError("Customer decision unavailable")
            self.save(s)
            return self.view()

    def receive(self, s, kind, obj):
        stage = s["stage"]
        chain = s["chain"]
        if kind == "close":
            exact(obj, "request reason")
            if obj["request"] != s.get("request"):
                return
            if self.role == "operator":
                require(obj["reason"] == "cancelled" and stage in ("review", "accepted"), "Late cancellation")
            else:
                require(
                    obj["reason"] in ("declined", "expired", "refused", "failed", "interrupted")
                    and stage in ("requested", "accepted", "released"),
                    "Late notice",
                )
            s.update(stage=obj["reason"], files=None)
        elif self.role == "operator":
            if kind == "request":
                require(s["offer"] and stage not in ("review", "accepted", "ready", "running"), "Slot busy")
                candidate = [s["offer"], obj]
                job = validate(candidate, self.pins, 2)
                if stage == "paused" or job["id"] in s["used"] or fingerprint(obj) in s["archive"]:
                    self.queue(s, "close", dict(request=fingerprint(obj), reason="refused"))
                    return
                s.update(chain=candidate, request=fingerprint(obj), stage="review")
                s["archive"][s["request"]] = True
                try:
                    self.eligible(s, job)
                except ValueError:
                    self.failure(s, "refused")
            elif kind == "release" and stage == "accepted":
                exact(obj, "auth files")
                job = validate(chain + [obj["auth"]], self.pins, 4)
                require(now() < job["until"], "Job expired")
                unpack(job, obj["files"])
                chain.append(obj["auth"])
                s.update(stage="ready", files=obj["files"])
            else:
                raise ValueError("No matching operator step")
        elif kind == "offer":
            offer_body(obj, self.pins, now())
            s["offer"] = obj
            if stage in ("waiting", "available"):
                s["stage"] = "available"
        elif kind == "pause":
            require(obj == fingerprint(s["offer"]), "Different offer")
            s["offer"] = None
            if stage == "available":
                s["stage"] = "waiting"
        elif kind == "accept" and stage == "requested":
            job = validate(chain + [obj], self.pins, 3)
            require(now() < job["until"], "Expired acceptance")
            s["used"][job["id"]] = job["bytes"]
            chain.append(obj)
            s["stage"] = "accepted"
        elif kind == "delivery" and stage == "released":
            candidate = chain + [obj]
            job = validate(candidate, self.pins, 5)
            result = replay(candidate, self.pins, self.originals(job), s["request"])
            s["archive"][s["request"]] = candidate
            self.result_cache = (fingerprint(candidate), result)
            s.update(stage="verified", chain=candidate, result=result)
        else:
            raise ValueError("Unexpected message")

    def sync(self):
        with self.mu:
            s = self.load()
            if (
                s["stage"] in ("review", "accepted", "ready", "requested")
                and s["chain"][1]["body"]["until"] <= now()
            ):
                if self.role == "operator":
                    self.failure(s, "expired")
                else:
                    s["stage"] = "expired"
                self.save(s)
            if now() >= self.cfg["until"]:
                self.problem = "Session ended. Saved results remain available."
                return
            while s["outbox"]:
                env = s["outbox"][0]
                # Never send new evidence after its dispatch window.
                if s["stage"] == "released" and now() >= s["chain"][1]["body"]["until"]:
                    self.problem = "Evidence delivery uncertain. Session held. Do not repeat."
                    return
                code, resp = self.client.post_envelope(self.sid, env)
                require(code == 200 and resp["msg_id"] == env["msg_id"], "Relay did not acknowledge")
                s["outbox"].pop(0)
                self.save(s, False)
            code, batch = self.client.fetch(self.sid, s["cursor"])
            require(code == 200 and batch["session_id"] == self.sid, "Relay unavailable")
            for row in batch["messages"]:
                msg = open_envelope(
                    self.keys, row["envelope"], session_id=self.sid, expected_sender_tk=self.cfg["peer"]
                )
                require(
                    msg["kind"] == "free-check" and msg["seq"] == s["received"] + 1,
                    "Hold for ordered delivery",
                )
                payload = parse(msg["payload"])
                exact(payload, "type data")
                try:
                    self.receive(s, payload["type"], payload["data"])
                except (
                    ValueError,
                    KeyError,
                    TypeError,
                    IndexError,
                    AttributeError,
                    subprocess.SubprocessError,
                ):
                    s = self.load()
                    s["warning"] = "Rejected a message that did not match this check."
                    if self.role == "operator" and s["stage"] == "accepted" and payload["type"] == "release":
                        self.failure(s, "failed")
                    elif (
                        self.role == "customer" and s["stage"] == "released" and payload["type"] == "delivery"
                    ):
                        s["stage"] = "failed"
                s.update(cursor=row["cursor"], received=msg["seq"])
                self.save(s)
            self.problem = None

    def view(self):
        with self.mu:
            s = self.load()
            v = {k: s[k] for k in ("stage", "revision", "request", "warning") if k in s}
            v.update(
                role=self.role,
                pins=self.pins,
                problem=self.problem,
                until=self.cfg["until"],
                offer=s["offer"]["body"] if s["offer"] else None,
                queued=len(s["outbox"]),
            )
            if s["chain"]:
                v["job"] = s["chain"][1]["body"]
            if self.role == "operator":
                v.update(reserved=len(s["used"]), volume=sum(s["used"].values()), attempts=len(s["attempts"]))
            else:
                v.update(choices=self.cfg["choices"], saved=list(s["archive"]))
                if v["offer"]:
                    v.update(
                        slots_left=v["offer"]["jobs"] - len(s["used"]),
                        bytes_left=v["offer"]["budget"] - sum(s["used"].values()),
                    )
                if s["stage"] == "verified":
                    if self.result_cache != (fingerprint(s["chain"]), s["result"]):
                        require(self.check_result(s) == s["result"], "Saved result changed")
                    require(s["request"] == s["result"]["request"], "Wrong saved request")
                    self.check_tip(s)
                    v.update(
                        result=s["result"],
                        tip=s.get("tip"),
                        destination=s["chain"][-1]["body"]["destination"],
                        derived_report=reporting.display(self.report, s["request"], preview=True),
                    )
                elif s["stage"] in (
                    "declined",
                    "refused",
                    "cancelled",
                    "expired",
                    "interrupted",
                    "failed",
                ):
                    v["derived_report"] = reporting.display(self.lifecycle_report,
                        s["stage"],
                        job=s["chain"][1]["body"] if s["chain"] else None,
                        request_pin=s.get("request"),
                    )
            return v
