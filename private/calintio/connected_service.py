"""One endpoint per machine. Keep free-check/1 and the native verdict authoritative."""
import os
import sys
import threading
import cryptography

from control_center import ACTIONS, Center, Operator, check_engine
from free_protocol import (
    DOMAIN, PREDICATE, fingerprint, native_manifest, now, offer_body, validate, verify_native_full,
)
from free_service import Endpoint
from pairing import read_local, store_state
from premium import parse, require
import reporting


class PairedState:
    last_poll = None

    def __init__(self, folder, url):
        self.wake = threading.Event()
        super().__init__(folder, url)

    def load(self):
        record = read_local(self.folder, "state.json", self.identity)
        require(record["config"] == fingerprint(self.cfg), "Pairing changed. Restore this case.")
        return record["state"]

    def persist(self, state):
        store_state(self.folder, self.cfg, state, self.identity)
        if state["outbox"]:
            self.wake.set()

    def sync(self):
        with self.mu:
            try:
                super().sync()
                if not self.problem:
                    self.last_poll = now()
            except Exception:
                self.problem = "Relay check failed. Retrying automatically. Keep this case open and do not repeat your decision."
                raise

    def require_connection(self):
        check_engine()
        # Drain newly arrived cancellations or pauses before checking the displayed revision.
        self.sync()
        require(not self.problem and self.last_poll and 0 <= now() - self.last_poll <= 5,
                "Wait for the private relay and review again.")

    def view(self):
        with self.mu:
            v = super().view()
            v.update(pilot=True, directory=self.cfg.get("directory"), reachable=bool(not self.problem and self.last_poll
                                                and 0 <= now() - self.last_poll <= 5
                                                and now() < self.cfg["until"]))
            v["connection"] = ("expired" if now() >= self.cfg["until"] else
                               "held" if self.problem and "uncertain" in self.problem else
                               "offline" if self.problem else
                               "responded" if v["reachable"] else "waiting")
            if self.role == "customer" and v["stage"] == "waiting" and self.load().get("offer_pin"):
                v["paused"] = True
            return v


class Customer(PairedState, Endpoint):
    def receive(self, s, kind, obj):
        if kind == "offer":
            body = offer_body(obj, self.pins, now())
            require(body["until"] == self.cfg["until"],
                    "Only the paired free offer is supported.")
            if self.cfg.get("directory"):
                require(set(body["drivers"]) <= set(self.cfg["directory"]["drivers"]),
                        "Offer exceeds the signed listing.")
            prior = s.setdefault("offer_pin", fingerprint(obj))
            require(prior == fingerprint(obj), "Offer changed. Use a new case.")
        elif kind == "delivery":
            check_engine()
        super().receive(s, kind, obj)

    def decide(self, data):
        with self.mu:
            action = data["action"]
            require(action in ("request", "release", "cancel", "again", "skip", "tip"), "Unavailable customer decision.")
            if action in ("skip", "tip"):
                # Local decisions only. Endpoint checks the signed destination and repeats replay.
                check_engine()
            if action in ("request", "release", "again"):
                self.require_connection()
            state = self.load()
            require(data.get("request") == state.get("request"), "Review this request again.")
            if action == "request":
                choice = self.cfg["choices"][data["params"]["driver"]]
                offer = offer_body(state["offer"], self.pins, now())
                require(len(state["used"]) < offer["jobs"] and
                        sum(state["used"].values()) + choice["bytes"] <= offer["budget"],
                        "No remaining allowance.")
            return super().decide({k: v for k, v in data.items() if k != "request"})

    def view(self):
        v = super().view()
        if v["stage"] == "released" and v["job"]["until"] <= now():
            v["problem"] = "Deadline passed. Delivery is uncertain. Keep the case and do not resubmit."
        return v

    def receipt(self, request):
        check_engine()
        return super().receipt(request)

    def report(self, request, **opts):
        if not opts.get("preview"):
            check_engine()
        return super().report(request, **opts)


def redacted_views(job, native, pin, commitment):
    """Optional read-only presentation. Retain redacted exports, never the input files."""
    driver = job["manifest"]["driver"]
    scope = native_manifest(job["manifest"])
    return {fmt: reporting.as_bytes(reporting.render_native(
        driver, native, expected_commitment=commitment, fmt=fmt, execution_mode="derived-from-saved-report",
        receipt_format=DOMAIN, request_pin=pin, manifest_sha256=scope,
        declared_input_bytes=job["bytes"], native_exit_code=0), fmt).decode()
        for fmt in reporting.FORMATS}


class Provider(PairedState, Operator):
    def execute(self, job, files):
        commitment, native = verify_native_full(job, files)
        self.native_result = native
        return commitment

    def queue(self, state, kind, doc):
        super().queue(state, kind, doc)
        if kind == "delivery":
            # Signing and envelope creation precede optional rendering.
            views = reporting.display(redacted_views, state["chain"][1]["body"], self.native_result,
                                      state["request"], doc["body"]["report"])
            state.setdefault("sent", {})[state["request"]] = dict(
                chain=state["chain"] + [doc], exports=views)
            self.native_result = None


def readiness(v):
    """Read-only projection of the existing operator snapshot, never a decision."""
    linked, offer = v.get("directory"), v["offer"]
    expired = v["connection"] == "expired"
    if expired:
        pair = "Ended / keep both cases and start a separate pair for new work"
    elif not v["reachable"]:
        pair = "Confirmed pair / check the private route and wait for the relay"
    else:
        pair = "Confirmed pair / relay responded / customer presence unknown"
    identity = "Case keys only / signing identity optional"
    directory = "Unlisted pair / publication unknown"
    if linked:
        identity = "Linked signing key " + linked["provider"][:12] + "..."
        directory = "Signed listing / publication unknown"
    if offer:
        services = ", ".join(offer["drivers"]) + " / " + ("ended" if expired else v["stage"])
        limits = (f"1 slot max / {v['reserved']}/{offer['jobs']} reserved / "
                  f"{v['volume']:,}/{offer['budget']:,} bytes / {offer['limit']:,} per job")
    else:
        services = "None enabled" + ("" if expired else " / choose Services & limits")
        limits = "1 slot max / up to 5 jobs / 262,144 bytes each / 1,048,576 total"
    manifest = ("Launcher manifest matched" if os.getenv("AILEE_READY_MANIFEST") == "checked"
                else "Manifest unconfirmed / launch via the Ready kit")
    return [
        ("Case identity", identity),
        ("Companion", manifest + " / engine pin matched"),
        ("Dependencies", f"Python {sys.version.split()[0]} / cryptography {cryptography.__version__}"),
        ("Directory", directory + " / dashboard 5 checks a saved feed"),
        ("Private pair", pair),
        ("Services", services),
        ("Limits", limits),
    ]


class PrivateCenter(Center):
    """Use only operator-local records. A signature does not imply recipient replay."""
    def __init__(self, root, op, version, stop, *, regtest_tips=False):
        self.regtest_tips = regtest_tips
        super().__init__(root, {"operator": op, "customer": None}, None, version, stop)

    def snapshot(self, force=False):
        view = dict(super().snapshot(force), regtest_tips=self.regtest_tips)
        view["readiness"] = readiness(view)
        return view

    def decide(self, data):
        with self.op.mu:
            action = data["action"]
            require(action in ACTIONS + ("enable", "stop"), "Unavailable pilot action.")
            if action == "enable" and self.op.cfg.get("directory"):
                require(set(data["params"]["drivers"]) <= set(self.op.cfg["directory"]["drivers"]),
                        "Choose only services in this free listing.")
            if action == "enable" and not self.regtest_tips:
                require(data["params"]["destination"] is None, "Test tips are disabled.")
            if action in ("accept", "run", "enable", "resume"):
                self.op.require_connection()
            return super().decide(data)

    def receipt(self, pin):
        state = self.op.load()
        chain = state["sent"][pin]["chain"]
        validate(chain, self.op.pins, 5)
        require(chain[0] == state["offer"] and pin == fingerprint(chain[1]), "Wrong signed delivery.")
        return chain

    def receipts(self, state):
        for pin, record in state.get("sent", {}).items():
            mark = fingerprint(record["chain"])
            if self.history.get(pin, {}).get("digest") != mark:
                chain = self.receipt(pin)
                job, delivery = chain[1]["body"], chain[4]["body"]
                driver = job["manifest"]["driver"]
                self.history[pin] = dict(driver=driver, size=job["bytes"], at=delivery["at"],
                                         predicate=PREDICATE[driver], report=delivery["report"], digest=mark)
        return {k: self.history[k] for k in state.get("sent", {})}

    def report(self, pin, *, fmt="json", **opts):
        require(fmt in reporting.FORMATS and opts.get("redaction", "shareable-redacted") == "shareable-redacted"
                and not opts.get("include_url_paths") and not opts.get("include_io_values"), "Redacted only.")
        state = self.op.load()
        if pin not in state.get("sent", {}):
            event = state["display_history"][pin]
            require(event["stage"] in reporting.LIFECYCLES, "No saved report.")
            return self.status_report(pin, event, fmt)
        self.receipt(pin)
        raw = state["sent"][pin]["exports"][fmt].encode()
        return parse(raw) if fmt == "json" else raw

    def derived_reports(self, state, receipts):
        out = {pin: parse(record["exports"]["json"]) for pin, record in state.get("sent", {}).items()
               if record["exports"]}
        for pin, event in state.get("display_history", {}).items():
            if event["stage"] in reporting.LIFECYCLES:
                out[pin] = reporting.display(self.status_report, pin, event, "json")
        return out
