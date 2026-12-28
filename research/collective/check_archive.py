"""Offline consistency check of the lab's own saved vectors, never external trust."""
from dataclasses import asdict
import json
import sys

from pilots.mainnet import administration as admin, chain_view as cv
from . import measure, model as m


def check(data):
    cv.require(type(data) is bytes and 0 < len(data) <= 2000000, "archive size")
    runs = json.loads(data)["runs"]
    cv.require(len(runs) == 4, "runs")
    for n, run in enumerate(runs, 1):
        vec = run["vector"]
        doc = vec["plan"]
        plan = m.Plan(doc["round_id"], doc["generation"], tuple(m.Pin(**p) for p in doc["roster"]))
        frame = bytes.fromhex(vec["frame_hex"])
        result = measure.replay(plan, vec["policy_pin"], vec["commitment"], frame)
        cv.require(n == run["operators"] == len(plan.roster) and run["records"] == result.records == 4*n
                   and run["commitment"] == result.commitment == vec["terms"]["commitment"]
                   and n*len(frame) == run["batch_delivery_bytes"]
                   and run["unique_payloads"] == result.unique_payloads == 4
                   and run["fees"] == measure.charges(n, result.records, result.unique_payloads)
                   and run["quantiles"] == measure.summary(run["recipients"])
                   and run["scenarios"] == json.loads(json.dumps(measure.scenarios(n))), "result")
        for p, sig in zip(plan.roster, vec["sigs"], strict=True):
            admin.verify_sig(admin.public_key(p.key), sig, m.domain("consent"), vec["terms"])
        print(json.dumps(dict(operators=n, replay=asdict(result), live_authority=False)))


if __name__ == "__main__":
    check(sys.stdin.buffer.read(2000001))
