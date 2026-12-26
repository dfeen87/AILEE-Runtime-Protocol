"""48C bounded adapters for existing v47 pull, native replay and sealed state."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from pilots.interchange import contract, importer, store, transport
from . import components as c, topology
from .components import require


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def secret(path, bound):
    return c.read_checked_file(path, bound, secret=True, code="ERR_SYNC_STATE")[0]


def read_route(directory, peer):
    root = directory / "tls" / peer["peer_id"]
    c.check_private_dir(directory / "tls")
    c.check_private_dir(root)
    tls = c._validate_edge_tls(
        side="client", endpoint=peer["endpoint"],
        server_ca_path=root / "server-ca.pem", client_ca_path=root / "client-ca.pem",
        leaf_cert_path=root / "client.pem", leaf_key_path=root / "client.key",
        **{k: peer[k] for k in topology._TLS_PINS},
    )
    files = {"ca_cert": tls["server_ca_raw"], "client_cert": tls["leaf_raw"],
             "client_key": tls["key_raw"]}
    bearer = root / "bearer.token"
    if bearer.is_symlink() or bearer.exists():
        files["bearer_token_file"] = secret(bearer, transport.MAX_BEARER_BYTES)
    return files


def inventory(directory):
    """Operator input to an out-of-band approval. This grants no permission."""
    cfg, digest = c.load_component_config(directory, expected_role="relying")
    raw = secret(directory / "topology.json", topology.MAX_BYTES)
    require(sha(raw) == cfg["topology_sha256"], "ERR_SYNC_CONFIG")
    doc = c.parse_strict_json(raw, max_bytes=topology.MAX_BYTES)
    peers = doc.get("peers")
    require(isinstance(peers, list) and len(peers) == 2 and all(
        isinstance(p, dict) and p.get("peer_id") in cfg["peer_ids"] for p in peers), "ERR_SYNC_CONFIG")
    c.check_private_dir(directory / "trust")
    trust = {pid: secret(directory / "trust" / (pid + ".cbor"), contract.MAX_TRUST_BYTES)
             for pid in cfg["peer_ids"]}
    c._parse_and_validate_topology_file(raw, trust, {p["peer_id"]: p.get("witness_key") for p in peers})
    require(cfg["node_id"] == doc["recipient_id"], "ERR_SYNC_CONFIG")
    db = directory / "store"
    _, pub = store._load_seal_key(db)
    with store._transaction(db) as conn:
        store._check_schema(conn)
        meta_raw, _, meta = store._load_meta(conn, pub)
        pins, _ = store._verify_all_rows(conn, pub, meta)
    require(len(pins) == 2 and sorted(t.hex() for t in meta["local_trust_sha256s"]) == cfg["local_trust_sha256s"],
            "ERR_SYNC_ENROLLMENT")
    for pin in cfg["local_trust_sha256s"]:
        require(sha(secret(directory / "local_trust" / (pin + ".cbor"), contract.MAX_TRUST_BYTES)) == pin,
                "ERR_SYNC_ENROLLMENT")
    routes = {}
    for p in peers:
        pid = p["peer_id"]
        snap = snapshot(directory, p)
        require(snap.pin["trust_cbor"] == trust[pid], "ERR_SYNC_ENROLLMENT")
        routes[pid] = {k: sha(v) for k, v in read_route(directory, p).items()}
    return dict(config_sha256=digest, generation=cfg["generation"], topology=doc,
                seal=pub.hex(), store_meta=sha(meta_raw), routes=routes)


def snapshot(directory, peer):
    snap = store.read_peer_snapshot(directory / "store", peer["trust_sha256"], peer["history_id"])
    require(snap.local_policy_sha256.hex() == c._expected_local_policy_sha(peer)
            and snap.pin["require_witness"] is True and snap.pin["witness_key_hex"] == peer["witness_key"],
            "ERR_SYNC_ENROLLMENT")
    return snap


def row(snap):
    s = snap.state
    return dict(version=snap.row_version, count=s["count"], head=s["head"].hex(),
                checkpoint=(s["checkpoint_cbor"] or b"").hex(), checkpoint_digest=s["checkpoint_digest"],
                policy=snap.local_policy_sha256.hex(), package=s["package_sha256"], decision=s["decision_sha256"])


def select_digest(doc, cursor):
    require(type(doc) is dict and doc.keys() == transport._INDEX_TOP_KEYS
            and doc["format"] == transport.INDEX_FORMAT and doc["metadata_is_untrusted"] is True
            and contract.is_strict_int(doc["max_packages"], 64, 64)
            and type(doc["packages"]) is list and len(doc["packages"]) <= 64,
            "ERR_TRANSPORT_RESPONSE")
    hashes = set()
    for item in doc["packages"]:
        require(type(item) is dict and type(item.get("history_profile")) is str, "ERR_TRANSPORT_RESPONSE")
        transport._validate_index_entry(item)
        hashes.add(item["package_sha256"])
    require(len(json.dumps(doc, separators=(",", ":")).encode()) <= transport.MAX_INDEX_BYTES,
            "ERR_TRANSPORT_RESPONSE")
    choices = sorted(hashes)
    return next((digest for digest in choices if digest > cursor), choices[0] if choices else None)


def fetch(peer, files, digest, budget):
    """All route material is from one checked local snapshot. One GET only."""
    with tempfile.TemporaryDirectory(prefix="ailee-pull-") as name:
        root = Path(name)
        args = dict(endpoint=peer["endpoint"], server_spki_sha256=peer["server_spki_sha256"],
                    max_retries=0, connect_timeout_s=5.0, read_timeout_s=5.0)
        for key, raw in files.items():
            c.atomic_write_new_mode(root / key, raw)
            args[key] = root / key
        budget(10)
        if digest is None:
            try:
                return transport.fetch_https_index(**args)
            except TypeError as exc:  # Non-scalar profile in a v47 index.
                raise c.OperatorError("ERR_TRANSPORT_RESPONSE") from exc
        path = root / "package"
        transport.fetch_https_package(**args, package_sha256=digest, out_path=path)
        return secret(path, contract.MAX_PACKAGE_BYTES)


def preflight(root, verifier, pkg, snap, budget):
    """The verifier has no network configuration, PATH, or peer-selected pins."""
    importer._check_pin_compatibility(pkg, snap)
    pin = snap.pin
    package = root / "candidate.cbor"
    c.atomic_write_new_mode(package, pkg.raw, 0o400)
    c.atomic_write_new_mode(root / "trust", pin["trust_cbor"], 0o400)
    cmd = [str(verifier), "verify-history-interchange", "--package", str(package),
           "--history-id", pin["history_id"], "--trust", str(root / "trust"),
           "--trust-sha256", pin["trust_sha256"], "--witness-key", pin["witness_key_hex"]]
    if snap.state["count"]:
        c.atomic_write_new_mode(root / "prior", snap.state["checkpoint_cbor"], 0o400)
        cmd.extend(["--previous", str(root / "prior"), "--previous-digest", snap.state["checkpoint_digest"]])
    budget(15)
    rc, stdout, stderr = c.run_scrubbed(cmd, cwd=root, env={"PATH": ""}, timeout_s=15)
    if rc:
        match = importer._NORMATIVE_ERR_RE.match(stderr.decode("utf8", "replace").strip())
        raise c.OperatorError(match[1] if match else "ERR_SYNC_VERIFIER")
    report = c.parse_strict_json(stdout, max_bytes=contract.MAX_VERIFIER_STDOUT_BYTES, code="ERR_SYNC_REPORT")
    expected = dict(package_sha256=pkg.package_sha256, checkpoint_digest=pkg.checkpoint_digest.hex(),
                    history_id=pin["history_id"], profile=pin["history_profile"], head=pkg.head.hex(),
                    trust_sha256=pin["trust_sha256"], policy_digest=pin["policy_digest"].hex(),
                    witness_key=pin["witness_key_hex"], witness_evidence="pinned_signature_matched",
                    replay="matched", authorization_scope="remote_peer_history_only",
                    interchange_format=contract.FORMAT_VERSION, mode="offline_operator")
    require(all(report.get(k) == v for k, v in expected.items())
            and contract.is_strict_int(report.get("count"), pkg.event_count, pkg.event_count)
            and report.get("replay_verified") is True and report.get("prefix_linked") is True
            and all(report.get(k) is False for k, v in c._base_epistemics().items()
                    if v is False and k not in ("admin_independence_proven", "physical_independence_proven")),
            "ERR_SYNC_REPORT")
    if pkg.event_count == snap.state["count"]:
        require(report.get("retained_relation") == "equal" and pkg.head == snap.state["head"], "ERR_SYNC_REPORT")
        target = row(snap)  # Changed bytes still go to v47 for its conflict decision.
    else:
        require(pkg.event_count > snap.state["count"] and
                report.get("retained_relation") == ("extension" if snap.state["count"] else "unpinned"),
                "ERR_SYNC_REPORT")
        verdict = importer._build_verdict(pkg, snap, report, event_index=None)
        target = dict(version=snap.row_version + 1, count=pkg.event_count, head=pkg.head.hex(),
                      checkpoint=pkg.checkpoint_raw.hex(), checkpoint_digest=pkg.checkpoint_digest.hex(),
                      policy=snap.local_policy_sha256.hex(), package=pkg.package_sha256,
                      decision=contract.decision_digest(verdict))
    require(c.read_checked_file(package, contract.MAX_PACKAGE_BYTES, allowed_modes={0o400})[0] == pkg.raw,
            "ERR_SYNC_CANDIDATE")
    return package, target
