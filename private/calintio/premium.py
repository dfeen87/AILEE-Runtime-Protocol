"""One order per private case. Only native Verify decides protocol validity."""

import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from decimal import Decimal
from pathlib import Path

_OBS_LOCAL = threading.local()


def set_observer_env(env_dict):
    _OBS_LOCAL.env = dict(env_dict) if env_dict is not None else None


def get_observer_env():
    local = getattr(_OBS_LOCAL, "env", None)
    if local is not None:
        return local
    return {k: os.environ.get(k, "") for k in OBS}

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "pilot-handoff"))
import pilot
from pilot import DRIVERS, HEX64_RE, encode, require, sha

BIN = HERE / "bin/ailee-verify"
SR = ("service", "single-receipt")
EX = ("service", "exchange")
CAP = 1_048_576
OBS = ("AILEE_CORE_CLI", "AILEE_CORE_DIR", "AILEE_CORE_PORT")


def unique(pairs):
    d = dict(pairs)
    require(len(d) == len(pairs), "Duplicate JSON fields")
    return d


def parse(data):
    return json.loads(data, object_pairs_hook=unique, parse_constant=lambda _: require(False, "Invalid number"))


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def integer(v, high=1_000_000_000, low=1):
    require(bool(re.fullmatch("[0-9]{1,16}", str(v))) and low <= int(v) <= high, "Number outside allowed range")
    return int(v)


def address(a):
    require(re.fullmatch("bcrt1q[a-z0-9]{38}", a), "Use a regtest native SegWit address")
    return a


def digest(h):
    require(HEX64_RE.fullmatch(h), "Expected 64 lowercase hexadecimal characters")
    return h


def observer(*args):
    env = get_observer_env()
    cli, directory, port = [env.get(k, "") for k in OBS]
    require(
        Path(cli).is_absolute() and Path(directory).is_absolute() and port.isdecimal(),
        "Set the three local observer variables first",
    )
    cmd = [
        cli,
        "-chain=regtest",
        "-datadir=" + directory,
        "-rpcport=" + port,
        "-rpcconnect=127.0.0.1",
        "-rpcclienttimeout=6",
        *map(str, args),
    ]
    raw = subprocess.check_output(cmd, env={}, stderr=subprocess.DEVNULL, timeout=10).decode().strip()
    if not raw:
        return None
    if HEX64_RE.fullmatch(raw):
        return raw
    return json.loads(raw, parse_float=Decimal)


def active():
    info = observer("getblockchaininfo")
    require(info["chain"] == "regtest" and not info["initialblockdownload"], "Observer must be synced on regtest")
    return info["bestblockhash"]


def call(binary, args, cwd, home=None, live=False):
    env = {"HOME": str(cwd), "LANG": "C", "PATH": ""}
    if home:
        env.update(AILEE_HOME=str(home))
    if live:
        obs_env = get_observer_env()
        env.update({k: obs_env[k] for k in OBS if k in obs_env})
    r = subprocess.run(
        [binary, *map(str, args)], env=env, cwd=cwd, capture_output=True, timeout=45, stdin=subprocess.DEVNULL
    )
    require(r.returncode == 0, r.stderr[:350].decode(errors="replace") or "Native command refused")
    return parse(r.stdout)


def check_args(x):
    return [
        "--pin",
        x["pin"],
        "--payee",
        x["payee"],
        "--amount-sat",
        x["quote_sat"],
        "--funding-outpoint",
        x["outpoint"],
        "--funding-sat",
        x["funding_sat"],
        "--change-address",
        x["change"],
        "--max-fee-sat",
        x["max_fee"],
        "--max-rate",
        x["max_rate"],
    ]


def unpack(path, names, ev=False, large=False):
    files = pilot._read_bundle(path, set(names), ev, large=large)
    files.pop("README.txt", None)
    expected = set(names)
    if ev:
        auth = parse(files["authorization.json"])
        expected.update("evidence/" + n for n in DRIVERS[auth["order"]["manifest"]["driver"]])
    require(set(files) == expected, "Unexpected or missing handoff files")
    for name, raw in files.items():
        if name.endswith(".json"):
            parse(raw)
    return files


def init(root, role, addr, manifest=None, evidence=None, costs=None, *, service_selectable=False):
    require(role in ("buyer", "operator"), "Invalid role")
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    ident = call(BIN, ["service", "init", "pilot-" + role, "--network", "regtest"], root, root / "identity")
    call(BIN, ["wallet", "register", address(addr)], root, root / "identity")
    info = call(BIN, ["wallet", "status", "--show-address"], root, root / "identity")
    atomic(root / "registration.json", encode(info["signed_registration"]))
    state = {
        "role": role,
        "stage": "pair",
        "revision": 0,
        "key": ident["key"],
        "address": addr,
        "history": [],
        "exports": [],
        "details": {},
        "payment": "No payment proposed",
    }
    if role == "buyer":
        total = pilot._stage_evidence(evidence, manifest, root / "evidence")
        require(total <= CAP, "Preview input limit is 1 MiB")
        atomic(root / "manifest.json", encode(manifest))
        m = call(BIN, [*EX, "manifest", "manifest.json"], root)
        state.update(
            driver=manifest["driver"],
            manifest=manifest,
            bytes=total,
            service_selectable=bool(service_selectable),
            **m,
        )
    else:
        policy = pilot._read_bounded_file(costs or HERE / "pilot-handoff/local-costs.example.json", 4096)
        values = parse(policy)
        require(
            values.pop("version") == "ailee-local-costs/1" and all(type(i) is int and i >= 0 for i in values.values()),
            "Invalid private costs",
        )
        atomic(root / "costs.json", policy)
    atomic(root / "case.json", encode(state))


def cost_floor(case_root):
    cp = parse((Path(case_root) / "costs.json").read_bytes())
    require(cp.get("version") == "ailee-local-costs/1", "Invalid cost policy version")
    variable = sum(
        int(cp[k])
        for k in (
            "time_sat_per_job",
            "compute_sat_per_job",
            "support_sat_per_job",
            "allocated_overhead_sat_per_job",
            "operator_network_sat_per_job",
        )
    )
    return variable + int(cp["fixed_batch_sat"]) + int(cp["min_margin_sat_per_job"])


class Case:
    def __init__(self, root):
        self.root = root
        self.home = root / "identity"
        self.s = parse((root / "case.json").read_bytes())
        self.pin = self.s.get("pin")
        self.at = int(time.time())
        self.ctx = ["--trust", "trust.json", "--at", self.at]
        self.delivery = ["--delivery", "delivery.json", "--pin", self.pin, *self.ctx, "--evidence", "evidence"]
        self.pair = ["--invoice", "invoice.json", "--acceptance", "acceptance.json"]

    def read(self, name):
        return parse((self.root / name).read_bytes())

    def write(self, name, value):
        atomic(self.root / name, encode(value))

    def native(self, *args, local=False, live=False):
        return call(BIN, args, self.root, self.home if local else None, live)

    def ex(self, *args):
        return self.native(*EX, *args, local=True)

    def sr(self, *args, **kw):
        return self.native(*SR, *args, **kw)

    def pack(self, name, files):
        with tempfile.TemporaryDirectory(dir=self.root) as d:
            path = Path(d) / name
            pilot._write_bundle(path, files)
            atomic(self.root / name, path.read_bytes())
        self.s["exports"] = [name]

    def incoming(self, data, names, ev=False, large=False):
        with tempfile.TemporaryDirectory(dir=self.root) as d:
            path = Path(d) / "input.zip"
            path.write_bytes(data)
            return unpack(path, names, ev, large)

    def next(self, stage, **changes):
        self.s.update(stage=stage, **changes)
        self.s["revision"] += 1
        self.s["history"].append([stage, self.at])
        # Persist the exact consented export in the same commit as the transition.
        routes = {"requested": "01-request.zip", "quoted": "02-quote.zip", "proposed": "03-proposal.zip",
                  "agreed": "04-agreement.zip", "authorized": "05-authorized.zip", "delivered": "06-delivery.zip",
                  "reviewed": "07-review.zip", "invoiced": "08-invoice.zip", "confirmed": "10-receipt.zip"}
        name = routes.get(stage)
        self.s.pop("relay_export", None)
        if (name in self.s["exports"] and (self.root / "relay-state.sqlite3").exists()
                and (stage != "confirmed" or self.s["role"] == "buyer")):
            self.s["relay_export"] = [name, sha((self.root / name).read_bytes())]
        self.write("case.json", self.s)

    def apply(self, action, revision, consent=False, **v):
        s = self.s
        require(consent is True, "Explicit consent required for this step")
        require(type(revision) is int and revision == s["revision"] and action in choices(s), "Stale or duplicate action. Reload this case.")
        s["exports"] = []
        if s["stage"] == "signed" and self.recovered()["observe_only"]:
            require(action == "recover", "Submission already attempted. Observe only.")
        if action == "stop":
            if s["stage"] in ("proposed", "agreement", "approved", "agreed", "ready"):
                job = self.ex("inbox")["orders"][0]
                if job["state"] not in ("expired", "cancelled"):
                    action = "expire" if self.at >= job["expires_at"] else "cancel"
                    self.ex(action, "--pin", self.pin, "--at", self.at)
            self.next("stopped", payment="Stopped locally. No recall of files already sent.")
            return
        if action == "pair":
            peer = digest(v["peer"])
            require(peer != s["key"], "Select a distinct peer")
            b, w = (s["key"], peer) if s["role"] == "buyer" else (peer, s["key"])
            self.write(
                "trust.json",
                {"version": "ailee-discovery-trust/1", "network": "regtest", "requesters": [b], "providers": [w]},
            )
            self.next("draft" if s["role"] == "buyer" else "inquiry", peer=peer)
            return
        getattr(self, "do_" + action)(**v)

    def select_service(self, driver):
        s = self.s
        require(
            s["role"] == "buyer" and s["stage"] in ("pair", "draft") and s.get("service_selectable"),
            "Service can only be changed before a draft is signed.",
        )
        require(not s.get("pending_request_draft"), "Quote scope locked during pairing")
        require(driver in DRIVERS, "Unsupported service driver")
        catalog = parse((HERE / "catalog.json").read_bytes())
        manifest = catalog[driver]["manifest"]
        ev_src = HERE / "fixtures" / driver
        with tempfile.TemporaryDirectory(dir=self.root) as td:
            staged = Path(td) / "evidence"
            total = pilot._stage_evidence(ev_src, manifest, staged)
            require(total <= CAP, "Preview input limit is 1 MiB")
            ev_dst = self.root / "evidence"
            import shutil

            if ev_dst.exists():
                for child in ev_dst.iterdir():
                    child.chmod(0o600)
                shutil.rmtree(ev_dst)
            staged.rename(ev_dst)
        self.write("manifest.json", manifest)
        m = self.native(*EX, "manifest", "manifest.json")
        self.s.update(driver=driver, manifest=manifest, bytes=total, **m)
        self.s["revision"] += 1
        self.write("case.json", self.s)

    def do_draft(self, file):
        s = self.s
        require(len(file) <= 16384, "Oversized draft")
        d = parse(file)
        e = d["entry"]
        require(
            set(d) == {"kind", "entry"}
            and d["kind"] == "request"
            and set(e) == {"request_id", "driver", "evidence_sha256", "max_quote_sat", "expires_at", "opt_in"}
            and e["opt_in"] is True,
            "Select the unsigned Calintio request",
        )
        require(
            e["driver"] == s["driver"] and e["evidence_sha256"] == s["evidence_sha256"],
            "Draft does not match local manifest",
        )
        require(
            type(e["max_quote_sat"]) is int
            and 546 <= e["max_quote_sat"] <= 1_000_000_000
            and type(e["expires_at"]) is int
            and self.at < e["expires_at"] <= self.at + 604800,
            "Use a fresh draft with ceiling at least 546 test sats",
        )
        digest(e["request_id"])
        atomic(self.root / "draft.json", file)
        self.next(
            "request",
            request_id=e["request_id"],
            ceiling=e["max_quote_sat"],
            expires=e["expires_at"],
            draft_sha256=sha(file),
        )

    def do_request(self):
        s = self.s
        require(
            sha((self.root / "draft.json").read_bytes()) == s["draft_sha256"] and self.at < s["expires"],
            "Draft changed or expired",
        )
        r = self.native("service", "sign-listing", "draft.json", "--issued-at", self.at, local=True)
        self.write("request.json", r)
        self.pack(
            "01-request.zip",
            {
                "request.json": encode(r),
                "manifest.json": encode(s["manifest"]),
                "meta.json": encode(
                    {"declared_input_bytes": s["bytes"], "issued_at": self.at, "expires_at": s["expires"]}
                ),
            },
        )
        self.next("requested")

    def discover(self, feed):
        self.write("feed.json", feed)
        return self.native("service", "discover-signed", "--feed", "feed.json", *self.ctx)

    def do_inquiry(self, file):
        f = self.incoming(file, ["request.json", "manifest.json", "meta.json"])
        req = parse(f["request.json"])
        e = req["body"]["listing"]["entry"]
        manifest = parse(f["manifest.json"])
        self.write("manifest.json", manifest)
        m = self.native(*EX, "manifest", "manifest.json")
        require(m["evidence_sha256"] == e["evidence_sha256"] and manifest["driver"] == e["driver"], "Manifest mismatch")
        plan = self.discover([req])
        require(
            plan["authenticated_listing_count"] == 1
            and req["body"]["issuer_key"] == self.s["peer"]
            and e["opt_in"]
            and req["body"]["issued_at"] <= self.at < e["expires_at"]
            and e["max_quote_sat"] >= 546,
            "Ineligible request",
        )
        total = integer(parse(f["meta.json"])["declared_input_bytes"], CAP)
        atomic(self.root / "01-request.zip", file)
        self.write("request.json", req)
        self.next(
            "quote",
            driver=e["driver"],
            manifest=manifest,
            bytes=total,
            request_id=e["request_id"],
            ceiling=e["max_quote_sat"],
            expires=e["expires_at"],
            **m,
        )

    def do_quote(self, amount):
        q = integer(amount, self.s["ceiling"], 546)
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            out = Path(tmp) / "quote.zip"
            call(
                sys.executable,
                [
                    "-B",
                    HERE / "pilot-handoff/pilot.py",
                    "operator-quote",
                    "--home",
                    self.home,
                    "--trust",
                    self.root / "trust.json",
                    "--request-zip",
                    self.root / "01-request.zip",
                    "--cost-policy",
                    self.root / "costs.json",
                    "--quote-sat",
                    q,
                    "--out",
                    out,
                    "--consent",
                ],
                self.root,
            )
            f = unpack(out, ["ad.json"])
        self.write("ad.json", parse(f["ad.json"]))
        self.pack("02-quote.zip", f)
        self.next("quoted", quote_sat=q)

    def do_read_quote(self, file):
        ad = parse(self.incoming(file, ["ad.json"])["ad.json"])
        entry = ad["body"]["listing"]["entry"]
        require(len(entry["offers"]) == 1 and entry["offers"][0]["driver"] == self.s["driver"],
                "Require a single quote for the selected service")
        plan = self.discover([self.read("request.json"), ad])
        require(len(plan["matches"]) == 1, "No matching active signed quote")
        q = plan["matches"][0]
        require(
            q["provider_id"] == self.s["peer"]
            and q["request_id"] == self.s["request_id"]
            and q["evidence_sha256"] == self.s["evidence_sha256"],
            "Different request or operator",
        )
        price = integer(q["proposed_quote_sat"], self.s["ceiling"], 546)
        require(price == entry["offers"][0]["quote_sat"], "Displayed quote differs from match")
        self.next(
            "review_quote",
            quote_sat=price,
            quote_expires=min(self.s["expires"], ad["body"]["listing"]["entry"]["expires_at"]),
            feed_sha256=sha(encode(self.read("feed.json"))),
        )

    def do_propose(self):
        feed = self.read("feed.json")
        require(
            self.s["feed_sha256"] == sha(encode(feed)) and self.s["manifest"] == self.read("manifest.json"),
            "Reviewed inputs changed",
        )
        jobs = self.ex("inbox")["orders"]
        p = (
            self.ex("export", "--pin", jobs[0]["pin"])
            if jobs
            else self.ex("propose", "--feed", "feed.json", "--manifest", "manifest.json", *self.ctx)
        )
        require(
            p["order"]["quote_sat"] == self.s["quote_sat"] and p["order"]["request_id"] == self.s["request_id"],
            "Different proposal",
        )
        self.pack(
            "03-proposal.zip",
            {"proposal.json": encode(p), "feed.json": encode(feed), "manifest.json": encode(self.s["manifest"])},
        )
        self.next("proposed", pin=p["pin"])

    def inspect(self, packet, stage, pin):
        self.write("incoming.json", packet)
        r = self.native(*EX, "inspect", "incoming.json", *self.ctx)
        require(r["pin"] == pin and r["stage"] == stage and r["within_window"], "Wrong pin, stage or expired order")
        o = r["order"]
        require(
            o["request_id"] == self.s["request_id"]
            and o["manifest"] == self.s["manifest"]
            and o["quote_sat"] == self.s["quote_sat"]
            and o["max_quote_sat"] == self.s["ceiling"]
            and o["expires_at"] == self.s.get("quote_expires", self.s["expires"]),
            "Order differs from quote",
        )
        return o

    def do_proposal(self, file, pin):
        f = self.incoming(file, ["proposal.json", "feed.json", "manifest.json"])
        require(
            parse(f["feed.json"]) == [self.read("request.json"), self.read("ad.json")]
            and parse(f["manifest.json"]) == self.s["manifest"],
            "Different signed listings",
        )
        p = parse(f["proposal.json"])
        self.inspect(p, "proposed", digest(pin))
        self.write("proposal.json", p)
        self.next("admit", pin=pin)

    def do_agree(self):
        args = ["--pin", self.pin, *self.ctx]
        jobs = self.ex("inbox")["orders"]
        if not jobs:
            self.ex(
                "import",
                "proposal.json",
                *args,
                "--min-quote-sat",
                self.s["quote_sat"],
                "--max-input-bytes",
                self.s["bytes"],
            )
        a = self.ex("export", "--pin", self.pin) if jobs and jobs[0]["state"] == "agreed" else self.ex("agree", *args)
        self.pack("04-agreement.zip", {"agreement.json": encode(a)})
        self.next("agreed")

    def do_agreement(self, file):
        a = parse(self.incoming(file, ["agreement.json"])["agreement.json"])
        self.inspect(a, "agreed", self.pin)
        self.write("agreement.json", a)
        self.next("agreement", agreement_sha256=sha(encode(a)))

    def do_approve(self):
        self.inspect(self.read("agreement.json"), "agreed", self.pin)
        self.next("approved")

    def do_authorize(self):
        require(sha(encode(self.read("agreement.json"))) == self.s["agreement_sha256"], "Agreement changed")
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            dst = Path(tmp) / "evidence"
            pilot._stage_evidence(self.root / "evidence", self.s["manifest"], dst)
            a = self.ex("export", "--pin", self.pin)
            if "authorization" not in a:
                a = self.ex("authorize", "agreement.json", "--pin", self.pin, *self.ctx)
            self.pack(
                "05-authorized.zip",
                {"authorization.json": encode(a), **{"evidence/" + p.name: p.read_bytes() for p in dst.iterdir()}},
            )
        self.next("authorized")

    def do_authorization(self, file):
        f = self.incoming(file, ["authorization.json"], True)
        a = parse(f["authorization.json"])
        self.inspect(a, "authorized", self.pin)
        data = {n: f["evidence/" + n] for n in self.s["manifest"]["files"]}
        require(
            sum(map(len, data.values())) == self.s["bytes"]
            and all(sha(v) == self.s["manifest"]["files"][k] for k, v in data.items()),
            "Wrong evidence length or digest",
        )
        ev = self.root / "evidence"
        ev.mkdir(mode=0o700, exist_ok=True)
        for n, v in data.items():
            atomic(ev / n, v)
        self.write("authorization.json", a)
        self.next("ready")

    def do_deliver(self):
        args = ["--pin", self.pin, *self.ctx]
        state = self.ex("inbox")["orders"][0]["state"]
        require(
            state in ("agreed", "accepted", "completed"), "Indeterminate or closed. Preserve journal. Do not retry."
        )
        if state == "agreed":
            self.ex("accept", "authorization.json", *args)
        if state != "completed":
            # Existing pilot sandbox stages only the approved evidence and trust.
            with tempfile.TemporaryDirectory() as tmp:
                d = Path(tmp).resolve()
                pilot._stage_evidence(self.root / "evidence", self.s["manifest"], d / "evidence")
                (d / "trust.json").write_bytes(encode(self.read("trust.json")))
                pilot._run_cli(BIN, self.home, ["exchange", "deliver", *args, "--evidence", "evidence"], d)
        packet = self.ex("export", "--pin", self.pin)
        self.write("delivery.json", packet)
        self.pack("06-delivery.zip", {"delivery.json": encode(packet)})
        self.next("delivered", report=packet["delivery"]["claim"]["report"])

    def do_verify(self, file):
        packet = parse(self.incoming(file, ["delivery.json"])["delivery.json"])
        self.write("delivery.json", packet)
        r = self.native(*EX, "verify", "delivery.json", *self.delivery[2:])
        require(
            r["recipient_replay_verified"]
            and r["predicate"] == self.s["required_true"]
            and r["evidence_sha256"] == self.s["evidence_sha256"],
            "Replay refused",
        )
        self.pack("verified-result.zip", {"delivery.json": encode(packet), "result.json": encode(r)})
        self.next("verified", report=r["report"])

    def do_review(self):
        if self.ex("inbox")["orders"][0]["state"] != "reviewed":
            self.ex("review", "delivery.json", *self.delivery[2:])
        log = self.native("service", "journal", local=True)
        require(
            [x["event"]["kind"] for x in log] == ["init", "register", "exchange/1", "exchange/1", "exchange/1"],
            "Use a dedicated one-order identity. Refusing unrelated journal export.",
        )
        head = self.ex("inbox")["head"]
        self.write("review.json", log)
        review = self.review_check(head)
        self.pack(
            "07-review.zip",
            {
                "registration.json": encode(self.read("registration.json")),
                "review.json": encode(log),
                "head.json": encode(head),
            },
        )
        self.next("reviewed", review_head=head, tick=review["customer_review_tick"])

    def review_check(self, head):
        return self.sr(
            "check-review", *self.delivery, "--customer-journal", "review.json", "--customer-journal-head", head
        )

    def do_receive_review(self, file):
        f = self.incoming(file, ["registration.json", "review.json", "head.json"], large=True)
        head = digest(parse(f["head.json"]))
        log = parse(f["review.json"])
        require(
            [e["event"]["kind"] for e in log] == ["init", "register", "exchange/1", "exchange/1", "exchange/1"]
            and log[1]["event"]["payload"] == parse(f["registration.json"]),
            "Expected this customer's dedicated review and matching registration",
        )
        self.write("review.json", log)
        r = self.review_check(head)
        self.write("customer.json", parse(f["registration.json"]))
        self.next("invoice", review_head=head, tick=r["customer_review_tick"])

    def recovered(self):
        if any(e["event"]["kind"] == "single-invoice-copy" for e in self.native("service", "journal", local=True)):
            return self.sr("recover", "--pin", self.pin, local=True)

    def do_invoice(self, rate):
        rate = integer(rate, 1000)
        saved = self.recovered()
        inv = (
            saved["invoice"]
            if saved
            else self.sr(
                "invoice",
                *self.delivery,
                "--customer-reg",
                "customer.json",
                "--customer-review-tick",
                self.s["tick"],
                "--customer-review-head",
                self.s["review_head"],
                "--fee-rate",
                rate,
                "--issued-at",
                self.at,
                "--expires-at",
                self.at + 3600,
                "--nonce",
                secrets.token_hex(32),
                "--min-confirmations",
                2,
                local=True,
            )
        )
        self.write("invoice.json", inv)
        self.pack("08-invoice.zip", {"invoice.json": encode(inv)})
        self.next(
            "invoiced",
            invoice_id=inv["invoice_id"],
            payment="Proposed · invoice only",
            payee=inv["body"]["payee_address"],
            rate=inv["body"]["fee_estimate"]["fee_rate_sat_vb"],
            invoice_expires=inv["body"]["invoice_expires_at"],
        )

    def do_inspect(self, file, payee):
        require(payee == self.s.get("invited_payee", payee), "Recipient differs from paired address")
        inv = parse(self.incoming(file, ["invoice.json"])["invoice.json"])
        self.write("invoice.json", inv)
        view = self.sr(
            "inspect-invoice", "--invoice", "invoice.json", *self.delivery, "--payee", address(payee), local=True
        )
        i = view["terms"]
        require(i["min_confirmations"] == 2, "This preview requires the two-block profile")
        self.next(
            "inspected",
            payment="Proposed · verified invoice",
            invoice_id=view["invoice_id"],
            payee=payee,
            rate=i["fee_estimate"]["fee_rate_sat_vb"],
            invoice_expires=i["invoice_expires_at"],
        )

    def do_estimate(self, outpoint, change, max_fee, max_rate):
        s = self.s
        require(re.fullmatch(r"[0-9a-f]{64}:(0|[1-9][0-9]{0,9})", outpoint), "Expected txid:index")
        require(address(change) not in (s["payee"], s["address"]), "Supply a separate wallet change address")
        require(observer("validateaddress", change)["isvalid"], "Invalid change address")
        tip = active()
        tx = observer("gettxout", *outpoint.split(":"), "true")
        require(
            tx
            and tx["bestblock"] == tip
            and tx["scriptPubKey"]["address"] == s["address"]
            and tx["confirmations"] >= 2
            and not tx["coinbase"],
            "Wrong, missing or immature customer funding",
        )
        total = int((Decimal(str(tx["value"])) * 100000000).to_integral_exact())
        rate = s["rate"]
        fee = rate * (153 if total == s["quote_sat"] + 153 * rate else 184)
        back = total - s["quote_sat"] - fee
        require(
            (back == 0 and fee == 153 * rate) or back >= 546,
            "Insufficient funds or dust change. Select a different output.",
        )
        mf, mr = integer(max_fee, 1000000), integer(max_rate, 1000)
        require(fee <= mf and rate <= mr, "Fee exceeds your limits")
        require(self.at < s["invoice_expires"], "Expired invoice")
        self.next(
            "estimate",
            outpoint=outpoint,
            funding_sat=total,
            change=change,
            change_sat=back,
            fee_sat=fee,
            max_fee=mf,
            max_rate=mr,
            observed_tip=tip,
        )

    def check_plan(self):
        s = self.s
        view = self.sr(
            "check-plan",
            *self.pair,
            "--psbt",
            "payment.psbt",
            *check_args(s),
            "--at",
            self.at,
            "--check-utxo",
            live=True,
        )
        require(
            view["invoice_id"] == s["invoice_id"]
            and view["terms"]["fee_sat"] == s["fee_sat"]
            and view["terms"]["change_sat"] == s["change_sat"],
            "Accepted plan differs from estimate",
        )
        return view

    def do_accept(self):
        s = self.s
        require(
            self.read("invoice.json")["invoice_id"] == s["invoice_id"] and self.at < s["invoice_expires"],
            "Invoice changed or expired",
        )
        saved = self.recovered()
        if not saved:
            tx = observer("gettxout", *s["outpoint"].split(":"), "true")
            require(
                tx
                and tx["confirmations"] >= 2
                and tx["scriptPubKey"]["address"] == s["address"]
                and int((Decimal(str(tx["value"])) * 100000000).to_integral_exact()) == s["funding_sat"],
                "Funding changed",
            )
            saved = self.sr(
                "accept",
                "--invoice",
                "invoice.json",
                *self.delivery,
                "--funding-outpoint",
                s["outpoint"],
                "--funding-sat",
                s["funding_sat"],
                "--change-address",
                s["change"],
                "--fee-rate",
                s["rate"],
                "--max-fee-sat",
                s["max_fee"],
                "--max-rate",
                s["max_rate"],
                "--accepted-at",
                self.at,
                local=True,
            )
        require(not saved.get("observe_only"), "Already attempted. Observe only.")
        self.write("acceptance.json", saved["acceptance"])
        atomic(self.root / "payment.psbt", saved["plan"]["psbt"].encode())
        view = self.check_plan()
        self.write("plan.json", view)
        self.next(
            "accepted",
            payment="Proposed · unsigned",
            commitment=view["receipt_commitment"],
            txid=view["txid"],
            psbt_sha256=view["psbt_sha256"],
        )

    def do_export(self):
        view = self.check_plan()
        require(
            view["psbt_sha256"] == self.s["psbt_sha256"] and view["txid"] == self.s["txid"], "Reviewed plan changed"
        )
        self.pack(
            "09-wallet.zip",
            {n: (self.root / n).read_bytes() for n in ("payment.psbt", "invoice.json", "acceptance.json", "plan.json")},
        )
        self.next("wallet", payment="Awaiting external wallet · unsigned")

    def do_signed(self, file):
        require(
            360 <= len(file) <= 550 and re.fullmatch(b"02000000000101[0-9a-f]+\n?", file),
            "Expected finalized transaction hex only",
        )
        self.check_plan()
        with tempfile.TemporaryDirectory(dir=self.root) as td:
            path = Path(td) / "signed.hex"
            path.write_bytes(file)
            chk = self.sr("check-signed", *self.pair, "--signed", path)
        require(
            chk["txid"] == self.s["txid"] and chk["receipt_commitment"] == self.s["commitment"], "Different payment"
        )
        atomic(self.root / "signed.hex", file)
        self.next("signed", payment="Signed · no submission recorded", actual_vbytes=chk["vsize"])

    def do_submit(self, txid):
        require(txid == self.s["txid"], "Type the exact transaction ID to submit once")
        if not self.recovered()["observe_only"]:
            self.check_plan()
            self.sr("submit", *self.pair, "--signed", "signed.hex", "--txid", txid, local=True, live=True)
        self.do_recover()

    def do_recover(self):
        r = self.recovered()
        require(
            r and r["observe_only"] and r["txid"] == self.s["txid"],
            "No recorded broadcast attempt. Check the wallet before proceeding.",
        )
        self.next(
            "pending",
            payment="Submitted · awaiting confirmation" if r["acknowledged"] else "Unknown submission · observe only",
            settled_sat=0,
        )

    def in_mempool(self):
        try:
            return bool(observer("getmempoolentry", self.s["txid"]))
        except subprocess.CalledProcessError:
            return False

    def do_observe(self):
        s = self.s
        tip = active()
        r = self.sr(
            "build-proof",
            *self.delivery,
            *self.pair,
            "--customer-journal",
            "review.json",
            "--customer-journal-head",
            s["review_head"],
            live=True,
        )
        require(r["tip"] == tip == active(), "Observer moved. Refresh evidence.")
        self.write("observation.json", {k: v for k, v in r.items() if k != "bundle"})
        status = r["status"]
        data = {"observation": status, "observed_tip": tip, "depth": r.get("payment_depth", 0), "settled_sat": 0}
        if status == "ready_for_offline_verify":
            self.write("candidate.json", r["bundle"])
            self.next("proof", payment="Depth met · offline verification required", **data)
        elif s.get("confirmed_block") and observer("getblockheader", s["confirmed_block"])["confirmations"] == -1:
            self.next("reversed", payment="Reversed at this tip · do not pay again", **data)
        elif status == "pending_or_unconfirmed" and not self.in_mempool():
            self.next("hold", payment="Expected transaction unobserved · check for a conflicting spend", **data)
        elif status.startswith("pending"):
            self.next("pending", payment="Pending · required depth not established", **data)
        else:
            self.next("hold", payment="Unresolved · reconcile with your node", **data)

    def verify_receipt(self, receipt, tip):
        s = self.s
        require(
            receipt["invoice"] == self.read("invoice.json")
            and receipt["delivery"] == self.read("delivery.json")
            and receipt["customer_journal_head"] == s["review_head"],
            "Different invoice, delivery or review",
        )
        self.write("candidate.json", receipt)
        r = self.sr(
            "verify",
            "candidate.json",
            "--pin",
            self.pin,
            "--trust",
            "trust.json",
            "--evidence",
            "evidence",
            "--tip",
            digest(tip),
            "--at",
            self.at,
            "--minimum-confirmations",
            2,
        )
        require(
            r["verified"]
            and r["accounting"]["receipt_settled_sat"] == s["quote_sat"]
            and r["invoice_id"] == s["invoice_id"]
            and r["txid"] == s.get("txid", r["txid"]),
            "Unreconciled receipt",
        )
        require(tip == active(), "Historical proof only. Request fresh evidence against the active tip.")
        block = observer("getrawtransaction", r["txid"], "true")["blockhash"]
        require(
            observer("getblockheader", block)["confirmations"] == r["payment_depth"] and active() == tip,
            "Node view changed. Recheck.",
        )
        self.write("verified.json", r)
        self.write("receipt.json", receipt)
        self.pack("10-receipt.zip", {"receipt.json": encode(receipt)})
        self.next(
            "confirmed",
            payment="Confirmed at the verified tip · regtest only",
            settled_sat=s["quote_sat"],
            confirmed_tip=tip,
            observed_tip=tip,
            confirmed_block=block,
            txid=r["txid"],
            depth=r["payment_depth"],
            commitment=r["receipt_commitment"],
        )

    def do_confirm(self, tip):
        self.verify_receipt(self.read("candidate.json"), tip)

    def do_reconcile(self, file, tip):
        receipt = parse(self.incoming(file, ["receipt.json"], large=True)["receipt.json"])
        self.verify_receipt(receipt, tip)

    def do_recheck(self):
        s = self.s
        tip = active()
        if tip == s["confirmed_tip"]:
            self.verify_receipt(self.read("receipt.json"), tip)
            return
        removed = observer("getblockheader", s["confirmed_block"])["confirmations"] == -1
        require(active() == tip, "Changing chain view. Recheck.")
        self.next(
            "reversed" if removed else "hold",
            payment="Reversed at this tip · do not pay again" if removed else "Tip changed · refresh receipt",
            settled_sat=0,
            observed_tip=tip,
            depth=0,
        )


def choices(s):
    stage = s["stage"]
    actions = {
        "pair": ["pair"],
        "draft": ["draft"],
        "request": ["request"],
        "inquiry": ["inquiry"],
        "quote": ["quote"],
        "requested": ["read_quote"],
        "quoted": ["proposal"],
        "review_quote": ["propose"],
        "admit": ["agree"],
        "proposed": ["agreement"],
        "agreement": ["approve"],
        "approved": ["authorize"],
        "agreed": ["authorization"],
        "ready": ["deliver"],
        "authorized": ["verify"],
        "verified": ["review"],
        "delivered": ["receive_review"],
        "invoice": ["invoice"],
        "reviewed": ["inspect"],
        "inspected": ["estimate"],
        "estimate": ["accept", "estimate"],
        "accepted": ["export"],
        "wallet": ["signed"],
        "signed": ["submit", "recover"],
        "invoiced": ["reconcile"],
        "pending": ["observe"],
        "proof": ["confirm", "observe"],
        "stopped": [],
    }
    if stage in ("confirmed", "hold", "reversed"):
        return (["recheck"] if stage == "confirmed" else []) + (["observe"] if s["role"] == "buyer" else ["reconcile"])
    result = actions[stage]
    if stage not in (
        "signed",
        "pending",
        "proof",
        "stopped",
        "invoiced",
        "delivered",
        "invoice",
        "authorized",
        "accepted",
        "wallet",
    ):
        result.append("stop")
    return result
