"""Recover exact packages from a retained local measure.py run (trusted qualification input)."""
import json
from pathlib import Path
from pilots.mainnet import chain_view as cv
from . import interchange as i, model as m


def archived(file):
    for run in json.loads(file.read_bytes())["runs"]:
        v = run["vector"]
        raw = cv.canonical(v["plan"])
        plan = i.decode_plan(raw)
        h = cv.canonical(dict(terms=v["terms"], approvals=v["sigs"]))
        blob = i.MAGIC+len(h).to_bytes(4,"big")+h+bytes.fromhex(v["frame_hex"])
        pins = (v["policy_pin"], v["commitment"], i.review_pin(m.Terms(**v["terms"])))
        yield plan, pins, blob


def freeze(file, dest):
    for plan, pins, blob in archived(file):
        target = dest/str(len(plan.roster))
        target.mkdir(parents=True)
        (target/"plan.json").write_bytes(cv.canonical(m.asdict(plan)))
        (target/"package.bin").write_bytes(blob)
        (target/"package.sha256").write_text(cv.sha(blob))
        (target/"report.json").write_bytes(cv.canonical(i.verify_package(plan,*pins,blob)))


if __name__ == "__main__":
    import sys
    freeze(*map(Path, sys.argv[1:]))
