"""Append and replay a bounded, externally fenced regtest observation journal."""
import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import re

if __name__ == "__main__":
    from pilots.network._sdk import isolated_sdk
    _sdk = isolated_sdk()

from pilots.network import components as op
from . import contract as b, inclusion as inc
from .contract import require
from .native import compact, sha

OBSERVATION = "ailee-bridge-regtest-observation/1"
ENTRY = "ailee-bridge-regtest-entry/1"
VIEW = "ailee-bridge-regtest-view/1"
START = "0" * 64
WINDOW = 8
MAX_ENTRIES = 16
MAX_SELECTION = 4096
MAX_ENTRY = 32768


def _active(observation):
    """Walk the selected Core tip backwards. The independent pin authenticates
    the tip and height. Parent links authenticate the bounded ancestry window.
    """
    selected = observation["tip"]
    headers = observation["recent_headers"]
    require(type(headers) is list, "ancestry")
    if selected is None:
        b.exact(observation, tip_sha256=None, recent_headers=[], attachment_sha256=None)
        return {}
    tip = inc.trusted_tip(compact(selected), observation["tip_sha256"])
    height, expected = tip["height"], tip["hash"]
    require(len(headers) == min(WINDOW, height), "ancestry window")
    active = {}
    for offset, header in enumerate(headers):
        require(inc.wire.is_hex(header, 160), "ancestry header")
        raw = bytes.fromhex(header)
        require(inc.display_hash(raw) == expected and expected not in active.values(), "ancestry link")
        active[height - offset] = expected
        expected = raw[4:36][::-1].hex()
    if height <= WINDOW:
        require(expected == inc.GENESIS, "genesis")
    return active


@dataclass
class _History:
    active: dict = field(default_factory=dict)
    detached: set = field(default_factory=set)
    selected: set = field(default_factory=set)
    anchor: tuple | None = None

    def advance(self, active):
        tip = active[max(active)]
        require(tip not in self.selected, "reused tip")
        require(not self.detached.intersection(active.values()), "detached branch")
        self.selected.add(tip)
        common = None
        if self.active:
            overlap = self.active.keys() & active.keys()
            same = {h for h in overlap if self.active[h] == active[h]}
            require(same, "no bounded common ancestor")
            common = max(same)
            require(all(h in same for h in overlap if h <= common), "inconsistent ancestor")
            self.detached.update(v for h, v in self.active.items() if h > common)
        self.active = active
        return common

    def project(self, reader, digest, stage, obs, proof):
        active = _active(obs)
        base = dict(version=VIEW, network="regtest", commitment=digest, stage_sha256=stage,
                    generation=obs["generation"], selection_sha256=sha(compact(obs)),
                    minimum_confirmations=reader.minimum, heartbeat="local_simulated",
                    tip_height=None, tip_hash=None, common_height=None,
                    confirmations=0, inclusion_verified=False, **inc.NONCLAIMS)
        if not active:
            return dict(base, status="unavailable")

        common = self.advance(active)
        base.update(common_height=common, tip_height=max(active), tip_hash=active[max(active)])
        if self.anchor is not None:
            height, block = self.anchor
            if height in active and active[height] != block:
                require(proof is None, "record orphaning before replacement")
                self.anchor = None
                return dict(base, status="orphaned", orphaned_block_hash=block, orphaned_height=height)
        if proof is None:
            return dict(base, status="unknown" if self.anchor is not None else "absent")

        # Approval and journal chain have been checked before any projection.
        verified = inc._assess(reader, digest, stage, proof, obs["tip"])
        height, block = verified["anchor_height"], verified["anchor_block_hash"]
        require(active.get(height) == block, "outside active window")
        require(self.anchor in (None, (height, block)), "ambiguous replacement")
        self.anchor = (height, block)
        return dict(verified, version=VIEW, generation=obs["generation"],
                    selection_sha256=base["selection_sha256"], common_height=common)


def _unpack(raw, generation, previous, digest, stage, minimum):
    entry = inc.canonical(raw, MAX_ENTRY)
    b.fields(entry, "version", "observation", "attachment")
    b.exact(entry, version=ENTRY)
    obs = entry["observation"]
    b.fields(obs, "version", "network", "commitment", "stage_sha256", "generation", "previous",
             "minimum_confirmations", "tip", "tip_sha256", "recent_headers", "attachment_sha256")
    b.exact(obs, version=OBSERVATION, network="regtest", commitment=digest, stage_sha256=stage,
            generation=generation, previous=previous, minimum_confirmations=minimum)
    selection = compact(obs)
    require(len(selection) <= MAX_SELECTION, "observation size")
    proof = None if entry["attachment"] is None else compact(entry["attachment"])
    b.exact(obs, attachment_sha256=None if proof is None else sha(proof))
    return sha(selection), obs, proof


def _read(path):
    return op.read_checked_file(path, MAX_ENTRY, allowed_modes=frozenset({0o400}))[0]


def _entries(directory):
    names = set()
    temporaries = 0
    with os.scandir(directory) as files:
        for count, entry in enumerate(files, 1):
            require(count <= MAX_ENTRIES + 4, "directory limit")
            if re.fullmatch(r"\.\d{2}\.json\.tmp-[a-f0-9]{16}", entry.name):
                # Incomplete private staging files have no generation or authority.
                temporaries += 1
                require(temporaries <= 4, "directory limit")
                require(entry.is_file(follow_symlinks=False), "unsafe temporary")
                continue
            names.add(entry.name)
    expected = [f"{n:02}.json" for n in range(1, len(names) + 1)]
    require(len(names) <= MAX_ENTRIES and set(expected) == names, "journal gap or extra file")
    return [_read(directory / name) for name in expected]


def reconcile(reader, directory, selection_sha256, observation=None, attachment=None):
    """Read under the latest independent selection, or CAS-append exactly that selection."""
    digest, stage = reader.verify_bridge()
    require(reader.minimum <= WINDOW, "minimum exceeds window")
    op._check_disjoint_paths([reader.bridge, directory], "settlement")
    candidate = None
    if observation is not None:
        selected = inc.canonical(observation, MAX_SELECTION)
        require(sha(observation) == selection_sha256, "selection pin")
        proof = None if attachment is None else inc.canonical(attachment, inc.MAX_PROOF)
        candidate = compact(dict(version=ENTRY, observation=selected, attachment=proof))
    else:
        require(attachment is None, "observation required")

    with op.directory_lock(directory, shared=candidate is None):
        records = _entries(directory)
        append = candidate is not None and (not records or candidate != records[-1])
        if append:
            records.append(candidate)
        require(1 <= len(records) <= MAX_ENTRIES, "generation limit")
        previous, inputs = START, []
        for n, raw in enumerate(records, 1):
            previous, obs, proof = _unpack(raw, n, previous, digest, stage, reader.minimum)
            inputs.append((obs, proof))
        require(previous == selection_sha256, "stale or incomplete journal")

        history = _History()
        for obs, proof in inputs:
            result = history.project(reader, digest, stage, obs, proof)
        if candidate is not None:
            path = directory / f"{len(records):02}.json"
            if append:
                op.atomic_write_new_mode(path, candidate, 0o400)
            else:
                op.sync_directory(directory)
            require(_read(path) == candidate, "uncertain publication")
        return result


def run():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=("record", "status"))
    inc.arguments(parser)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--selection-sha256", required=True)
    parser.add_argument("--observation", type=Path)
    parser.add_argument("--attachment", type=Path)
    args = parser.parse_args()
    require((args.action == "record") == (args.observation is not None), "wrong action")
    return reconcile(inc.reader_from(args), args.journal, args.selection_sha256,
                     inc.read(args.observation, MAX_SELECTION) if args.observation else None,
                     inc.read(args.attachment, inc.MAX_PROOF) if args.attachment else None)


if __name__ == "__main__":
    inc.main(run)
