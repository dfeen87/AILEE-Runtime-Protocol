"""Private pilot bootstrap. Each side owns its keys. The relay sees no service offer."""
import secrets
import listing_link
from platform_support import customer_launcher
from datetime import datetime
from contextlib import closing
from http.server import ThreadingHTTPServer

from free import serve
from free_protocol import unpack, authenticate, exact, fingerprint, now, number, seal
from free_service import initial_state, peer, stage_choices
from premium import atomic, digest, encode, parse, require
from relay import RelayError, RelayStore, make_relay_handler
from transport import RelayHTTPClient, TransportKeys, compute_sas, open_envelope, seal_envelope

PROFILE = "calintio/private-free-pair/1"
TTL = 7200


class PrivateStore(RelayStore):
    """One pending introduction on a private forwarded port. No paid directory."""
    introduction = None
    incoming = None

    def post_message(self, caller_key, sid, raw_body, body):
        reply = super().post_message(caller_key, sid, raw_body, body)
        if (self.incoming and self.allowed_operators and not reply["duplicate"]
                and body["recipient_key"] in self.allowed_operators):
            # A local scheduling hint only. The endpoint still fetches and authenticates.
            self.incoming.set()
        return reply

    def list_operators(self, driver=None):
        card = self.introduction
        return {"operators": [card] if card and not driver and card["until"] > now() else []}

    def advertise_operator(self, *args):
        raise RelayError(403, "Use a signed private offer after pairing")

    def join_session(self, *args):
        raise RelayError(403, "Peer comparison required")


def write_local(folder, name, record, key):
    # Separate local records from all five signed protocol documents.
    atomic(folder / name, encode(seal(key, PROFILE + "/" + name, record)))


def read_local(folder, name, key):
    path = folder / name
    require(path.is_file() and not path.is_symlink(), "Restore the original case records.")
    return authenticate(parse(path.read_bytes()), key.sign_pub_hex, PROFILE + "/" + name)


def store_state(folder, cfg, state, key):
    write_local(folder, "state.json", dict(config=fingerprint(cfg), state=state), key)


def accepted(response):
    status, body = response
    require(status == 200, "Private relay unavailable. Preserve the case and check the route.")
    return body


def card(identity, keys):
    return dict(service=identity.sign_pub_hex, transport=keys.sign_pub_hex, enc=keys.enc_pub_hex)


def validate_card(c):
    exact(c, "service transport enc")
    for key in c.values():
        digest(key)
    require(len(set(c.values())) == 3, "Use distinct pairing keys.")


def compare_prompt(code):
    print("3 of 4   Compare all four groups in both terminals over a known channel.")
    print("Keep the code private. Each person must confirm separately. Stop both roles if any group differs.", flush=True)
    print("Pairing code", code, flush=True)
    return input("Type MATCH only if every group agrees. Anything else stops setup.\n").strip() == "MATCH"


def wait(stop, until, attempt):
    pause = (0.5, 1, 2, 4)[min(attempt, 3)]
    require(not stop.wait(min(pause, max(0, until-now()))) and now() < until,
            "Pairing stopped or expired. Preserve the original and use new folders for a new pair.")
    return attempt + 1


def bootstrap(root, role, port, custom, stack, stop, confirm=compare_prompt, incoming=None, link=None):
    folder = root / "endpoint"
    new = not folder.exists()
    if new:
        require(set(root.iterdir()) == {root / "lock"}, "Use an empty, dedicated case.")
        (folder / "identity").mkdir(mode=0o700, parents=True)
        keys = TransportKeys.load_or_create(folder)
        identity = TransportKeys.load_or_create(folder / "identity")
        setup = dict(role=role, port=port, local=card(identity, keys), started=now())
        if link:
            # Never persist the identity path or any signing secret in case settings.
            setup["selection"] = {"listing": link["listing"]} if role == "operator" else link
        if role == "operator":
            setup.update(session=secrets.token_hex(32), nonce=secrets.token_hex(32))
        else:
            setup["choices"] = stage_choices(folder, custom)
            for driver, choice in setup["choices"].items():
                files = unpack(choice, parse((folder / (driver + ".json")).read_bytes()))
                choice["sizes"] = {name: len(raw) for name, raw in files.items()}
        write_local(folder, "setup.json", setup, identity)
    else:
        require(not custom and not folder.is_symlink(), "Do not replace saved inputs or keys.")
        keys = TransportKeys.load(folder)
        identity = TransportKeys.load(folder / "identity")
        setup = read_local(folder, "setup.json", identity)
        require(setup["role"] == role and setup["port"] == port and
                setup["local"] == card(identity, keys), "Wrong role, relay port or local keys.")
    operator = role == "operator"
    if not new and link:
        require(setup.get("selection") == ({"listing": link["listing"]} if operator else link),
                "Cannot change the selected listing or trust of an existing case.")
    selection = setup.get("selection")
    if not operator and selection and selection["source"] == "published" and "peer" not in setup:
        require(link == selection, "Confirm the published lookup again before resuming this introduction.")
    url = f"http://127.0.0.1:{port}"
    client = RelayHTTPClient(url, keys, timeout=4)
    if operator:
        db = root / "relay.sqlite3"
        require(not db.is_symlink() and ("until" not in setup or db.is_file()),
                "Restore the original relay database.")
        store = PrivateStore(db, allowed_operators={keys.sign_pub_hex}, max_sessions=1, max_ttl_s=TTL)
        store.incoming = incoming
        serve(stack, ThreadingHTTPServer(("127.0.0.1", port), make_relay_handler(store)))
    if "paired" in setup:
        print("3 of 4   Checking your previously confirmed pair. No new code is needed.", flush=True)
        cfg = parse((folder / "config.json").read_bytes())
        require(fingerprint(cfg) == setup["paired"] and (folder / "state.json").is_file(),
                "Restore the paired configuration and state.")
        if operator and now() < cfg["until"]:
            batch = accepted(client.fetch(cfg["pins"]["session"]))
            require(batch["peer_joined"] and batch["expires_at"] == cfg["until"] and
                    batch["status"] == "open", "Restore the original paired relay.")
            state = read_local(folder, "state.json", identity)["state"]
            # A lost POST acknowledgement can leave one matching envelope on both sides.
            # Check continuity before allowing a restored operator to process the queue.
            with closing(store._connect()) as conn:
                rows = conn.execute(
                    "SELECT sender_key,seq,envelope_json FROM messages WHERE session_id=? ORDER BY cursor",
                    (cfg["pins"]["session"],)).fetchall()
            sent = {cfg["transport"]: 0, cfg["peer"]: 1}  # customer hello was a pending join
            acknowledged = state["seq"] - len(state["outbox"])
            for sender, seq, raw in rows:
                require(sender in sent and sent[sender] + 1 == seq, "Incomplete relay history.")
                sent[sender] = seq
                if sender == cfg["transport"] and seq > acknowledged:
                    require(seq == acknowledged + 1 and state["outbox"] and
                            state["outbox"][0] == parse(raw.encode()), "Restore matching operator state.")
            require(sent[cfg["transport"]] >= acknowledged and sent[cfg["peer"]] >= state["received"],
                    "Incomplete relay history. Preserve both cases.")
        return folder, url, True

    def save(**changes):
        setup.update(changes)
        write_local(folder, "setup.json", setup, identity)

    require(now() < setup["started"] + TTL, "Pairing expired. Use a new case.")
    if operator:
        sid = setup["session"]
        if "until" not in setup:
            ttl = TTL
            if selection:
                ttl = min(TTL, selection["listing"]["body"]["listing"]["entry"]["expires_at"] - now() - 2)
                require(ttl >= 60, "Listing expires too soon. Use a fresh case and listing.")
            result = accepted(client.create_session(sid, setup["nonce"], ttl, discoverable=True))
            require(result["status"] == "open" and result["session_id"] == sid, "Wrong relay session.")
            save(until=result["expires_at"])
        if "peer" not in setup:
            intro = dict(profile=PROFILE, session=sid, operator=setup["local"], until=setup["until"])
            if selection:
                if "introduction" not in setup:
                    require(link is not None, "Use the original listing and identity to complete setup.")
                    signed = listing_link.bind(intro, link)
                    selected = listing_link.select_customer(selection["listing"]["body"]["issuer_key"])
                    save(introduction=signed, directory=listing_link.verify(signed, selected))
                intro = setup["introduction"]
            store.introduction = intro
            launcher = customer_launcher()
            print("Waiting for the customer on private relay port", port, "· open", launcher, "now.", flush=True)
            attempt = 0
            while True:
                pending = accepted(client.list_pending_joins(sid))["pending_joins"]
                if pending:
                    break
                attempt = wait(stop, setup["until"], attempt)
            require(len(pending) == 1, "Ambiguous pairing. Stop and check the private route.")
            row = pending[0]
            msg = open_envelope(keys, row["hello_envelope"], session_id=sid,
                                expected_sender_tk=digest(row["customer_key"]))
            candidate = parse(msg["payload"])
            exact(candidate, "profile customer operator until")
            other = candidate["customer"]
            validate_card(other)
            require(candidate == dict(profile=PROFILE, customer=other, operator=setup["local"], until=setup["until"])
                    and msg["kind"] == "hello" and msg["seq"] == 1 and msg["expires_at"] == setup["until"]
                    and other["transport"] == row["customer_key"] and other["enc"] == row["customer_enc_key"],
                    "Pairing introduction mismatch.")
            store.introduction = None
            save(peer=other)
    else:
        if "peer" not in setup:
            attempt = 0
            while True:
                try:
                    listing = accepted(client.list_operators())["operators"]
                    if listing:
                        break
                    status = "Waiting for an available operator. Check both case folders and ports."
                except OSError:
                    status = "Offline. Start the operator and check the port. Retrying automatically."
                if not attempt or status != previous:
                    print(status, flush=True)
                previous = status
                attempt = wait(stop, setup["started"] + TTL, attempt)
            require(len(listing) == 1, "Start the operator first and check the private route.")
            entry = listing[0]
            if selection:
                require("endorsement" in entry, "Expected your selected provider. No unlisted fallback.")
                checked = listing_link.verify(entry, selection)
            else:
                require("endorsement" not in entry, "This operator uses a listing. Check their key independently and start a new listed customer case.")
                exact(entry, "profile session operator until")
            require(entry["profile"] == PROFILE, "Expected the private free service.")
            validate_card(entry["operator"])
            until = number(entry["until"], now() + TTL + 120, now() + 1)
            sid = digest(entry["session"])
            other = entry["operator"]
            hello = seal_envelope(keys, session_id=sid, recipient_tk=other["transport"],
                                  recipient_ek=other["enc"], seq=1, kind="hello", expires_at=until,
                                  payload=encode(dict(profile=PROFILE, customer=setup["local"],
                                                      operator=other, until=until)))[1]
            if selection:
                setup.update(directory=checked, introduction=entry)
            save(peer=other, session=sid, until=until, hello=hello)
        sid = setup["session"]
        accepted(client.request_join(sid, setup["hello"]))

    other = setup["peer"]
    until = setup["until"]
    parties = {role: setup["local"], peer(role): other}
    op, cu = parties["operator"], parties["customer"]
    require(now() < until and len(set(op.values()) | set(cu.values())) == 6, "Invalid or expired pair.")
    code = compute_sas(sid, op["service"], op["transport"], op["enc"],
                       cu["service"], cu["transport"], cu["enc"])
    transcript = dict(profile=PROFILE, session=sid, participants=parties, until=until)
    print("Pairing closes", datetime.fromtimestamp(until).astimezone().isoformat(timespec="seconds"), flush=True)
    if "confirmation" not in setup:
        require(confirm(code) is True, "Pairing stopped. Never proceed on a mismatch.")
        require(now() < until, "Pairing expired. Start a new pair with new folders.")
        proof = seal(identity, PROFILE, dict(transcript, role=role))
        ack = seal_envelope(keys, session_id=sid, recipient_tk=other["transport"], recipient_ek=other["enc"],
                            seq=1 if operator else 2, kind="hello_ack", payload=encode(proof), expires_at=until)[1]
        save(confirmation=ack)
    print("Waiting for both signed confirmations. Keep both terminals open.", flush=True)
    attempt = 0
    if operator:
        require(accepted(client.approve_join(sid, other["transport"]))["approved"] is True,
                "Pairing approval unavailable.")
    else:
        while accepted(client.request_join(sid, setup["hello"]))["status"] != "approved":
            attempt = wait(stop, until, attempt)
    ack = setup["confirmation"]
    require(accepted(client.post_envelope(sid, ack))["msg_id"] == ack["msg_id"], "Pair confirmation held.")
    attempt = 0
    while True:
        rows = accepted(client.fetch(sid))["messages"]
        if rows:
            break
        attempt = wait(stop, until, attempt)
    msg = open_envelope(keys, rows[0]["envelope"], session_id=sid, expected_sender_tk=other["transport"])
    require(msg["kind"] == "hello_ack" and msg["seq"] == (2 if operator else 1)
            and msg["expires_at"] == until and now() < until
            and authenticate(parse(msg["payload"]), other["service"], PROFILE) == dict(transcript, role=peer(role)),
            "Peer has not confirmed the matching session.")
    cfg = dict(role=role, pins=dict(session=sid, operator=op["service"], customer=cu["service"]),
               until=until, transport=keys.sign_pub_hex, enc=keys.enc_pub_hex,
               peer=other["transport"], peer_enc=other["enc"])
    if "directory" in setup:
        cfg["directory"] = setup["directory"]
    if not operator:
        cfg["choices"] = setup["choices"]
    state = initial_state(role)
    state.update(seq=ack["seq"], received=msg["seq"], cursor=rows[0]["cursor"])
    atomic(folder / "config.json", encode(cfg))
    store_state(folder, cfg, state, identity)
    save(paired=fingerprint(cfg))
    return folder, url, False
