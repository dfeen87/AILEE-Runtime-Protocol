"""39H.2 synthetic fixture and adversarial, independently rehashed mutations."""
import copy
import json
import unittest
from pathlib import Path

from scripts.governed_graph import build, verify, EVENTS, NONCES, NET, expected_envelope_digest
from scripts.observatory import canonical, digest

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = json.loads((ROOT/"artifacts/v39/phase39h2_governed_graph_sample.json").read_text())
INPUTS = SAMPLE["payload"]["inputs"]
HEARTBEAT = INPUTS["heartbeat"]
FIXTURE_COMMIT = SAMPLE["payload"]["fixture_source"]["commit"]
R0 = "0x"+"0"*64

def wal_hash(rows):
    prev = ""
    lines = []
    for row in rows:
        row["prev_digest"] = prev
        row["record_digest"] = "0x"+digest(("WAL_V1|"+str(row["seq"])+"|"+row["event_type"]+"|"+prev+"|"+row["event_digest"]+"|"+canonical(row["payload"]).decode()).encode())
        prev = row["record_digest"]
        lines.append(canonical(row).decode())
    return "\n".join(lines)+"\n"


def fixture():
    return ([json.loads(line) for line in INPUTS["synthetic_accepted_wal"].splitlines()],
            copy.deepcopy(INPUTS["probe_summary"]),copy.deepcopy(INPUTS["synthetic_observation"]))

class GraphTests(unittest.TestCase):
    def setUp(self):
        self.rows,self.probe,self.dual=fixture()
    def build(self):
        return build(HEARTBEAT,wal_hash(self.rows),self.probe,self.dual,FIXTURE_COMMIT)
    def test_deterministic_graph_and_evidence_classes(self):
        b=self.build()
        r=verify(b)
        self.assertEqual(canonical(b),canonical(self.build()))
        self.assertFalse(r["authority_independently_verified"])
        self.assertFalse(r["on_chain_settled"])
        self.assertEqual(r["wal_records"],4)
        self.assertEqual(r["independent_envelope_digests"],4)
        self.assertEqual((r["vertices"],r["edges"]),(541,544))
        self.assertEqual(r["observation_records"],2)
        edges=b["payload"]["graph"]["edges"]
        for kind in ["SUPERSEDES","RECORDED_ENROLLMENT","RECORDED_REVOCATION","REPORTED_OBSERVED_IN","SAME_MODEL_COMMITMENT_BYTES"]:
            self.assertTrue(any(e["type"]==kind for e in edges))
        self.assertFalse(any(e["type"]=="AUTHORIZED_BY" for e in edges))

    def test_committed_executed_native_sample(self):
        self.assertEqual(verify(SAMPLE)["vertices"],541)
        self.assertEqual(verify(SAMPLE)["edges"],544)

    def test_rehashed_ledger_content_id(self):
        self.rows[0]["payload"]["entry"]["timestamp_utc"]+=1
        with self.assertRaisesRegex(ValueError,"ledger content ID mismatch"):
            self.build()

    def test_unrecognized_observer_data(self):
        self.dual["private_key_hex"]="a"*64
        with self.assertRaisesRegex(ValueError,"unexpected fields"):
            self.build()

    def test_rehashed_cross_epoch_nonce(self):
        self.rows[2]["payload"]["replay_key"]["epoch"]=1
        with self.assertRaisesRegex(ValueError,"Wrong synthetic"):
            self.build()

    def test_rehashed_missing_ledger_parent(self):
        self.rows[1]["payload"]["entry"]["parent_entry_id"]=R0
        with self.assertRaisesRegex(ValueError,"Ledger parent"):
            self.build()

    def test_rehashed_forged_envelope_context(self):
        self.rows[2]["event_digest"]=R0
        with self.assertRaisesRegex(ValueError,"envelope digest mismatch"):
            self.build()

    def test_rehashed_invalid_renewal_root(self):
        self.rows[1]["payload"]["epoch_hash"]=R0
        with self.assertRaisesRegex(ValueError,"Renewed epoch root"):
            self.build()

    def test_wal_corruption_and_truncation(self):
        wal=wal_hash(self.rows)
        for bad in [wal.replace("probe-op-1","probe-op-0"),"\n".join(wal.splitlines()[:3])+"\n"]:
            with self.assertRaises(ValueError): build(HEARTBEAT,bad,self.probe,self.dual,FIXTURE_COMMIT)

    def test_partial_observation_ancestry(self):
        self.dual["journal_tail"]=self.dual["journal_tail"][1:]
        with self.assertRaisesRegex(ValueError,"Missing full"):
            self.build()

    def test_bad_observation_hash(self):
        self.dual["journal_tail"][1]["entry_hash"]="0"*64
        with self.assertRaisesRegex(ValueError,"hash mismatch"):
            self.build()

    def test_false_checkpoint_settlement(self):
        self.dual["checkpoints"][0]["on_chain_settled"]=True
        with self.assertRaisesRegex(ValueError,"Unsupported settlement"):
            self.build()

    def test_false_same_run_match(self):
        self.dual["checkpoints"][0]["local_anchor_commitment"]=R0
        with self.assertRaisesRegex(ValueError,"same-model checkpoint"):
            self.build()

    def test_rehashed_fabricated_authority_edge(self):
        bundle=self.build()
        bundle["payload"]["graph"]["edges"][-1]["type"]="AUTHORIZED_BY"
        bundle["integrity_sha256"]=digest(canonical(bundle["payload"]))
        with self.assertRaisesRegex(ValueError,"independent reconstruction"):
            verify(bundle)

    def test_rehashed_identity_claim(self):
        bundle=self.build()
        bundle["payload"]["boundary"]["cross_run_identity_established"]=True
        bundle["integrity_sha256"]=digest(canonical(bundle["payload"]))
        with self.assertRaises(ValueError):
            verify(bundle)

    def test_private_fields_rejected(self):
        self.rows[2]["payload"]["key"]["private_key_hex"]="b"*64
        with self.assertRaisesRegex(ValueError,"unexpected fields"):
            self.build()
