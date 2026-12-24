import tempfile
import unittest
from pathlib import Path
from engine import Journal,initial,decide,POLICY,POLICY_HASH,GENESIS,sha
from qualify import sample,block,S,INTERVAL

class BoundedEngineTests(unittest.TestCase):
    def test_receipt_budget_holds_without_work(self):
        a,b=block('a',100,'f'),block('b',101,'a')
        prior=sample(0,a,'NO_COMPARABLE_PREVIOUS')
        current=sample(1,b,'REPORTED_DIRECT_EXTENSION')
        state=initial();state.update(head=a,last_record=prior,last_slot=prior['slot_ms'],
                                     evaluation_ms=prior['completed_at_ms'],receipt_count=POLICY['max_receipts'])
        event={'type':'OBSERVATION','policy_sha256':POLICY_HASH,'record':current,'evaluated_at_ms':current['completed_at_ms']}
        updated,decision,receipt=decide(state,event,{prior['slot_ms']:sha(prior)},{},set(),GENESIS)
        self.assertEqual(decision,'HOLD_RECEIPT_BUDGET');self.assertIsNone(receipt)
        self.assertTrue(updated['hold']);self.assertEqual(updated['receipt_count'],POLICY['max_receipts'])
    def test_overbound_storage_rejected_before_semantic_replay(self):
        with tempfile.TemporaryDirectory() as t:
            j=Journal(Path(t)/'lab.sqlite')
            try:
                # Synthetic corrupted over-limit journal, not a valid executed workload.
                j.db.executemany('INSERT INTO journal VALUES (?,?,?)',[(i,b'{}',str(i)) for i in range(1,514)])
                with self.assertRaisesRegex(ValueError,'finite domain'):j.export()
            finally:j.close()
    def test_wrong_policy_context_never_writes(self):
        j=Journal(':memory:')
        try:
            state=j.export();r=sample(0,block('a',100,'f'),'NO_COMPARABLE_PREVIOUS')
            with self.assertRaises(ValueError):j.append({'type':'OBSERVATION','policy_sha256':'0'*64,'record':r,'evaluated_at_ms':r['completed_at_ms']})
            self.assertEqual(j.export(),state)
        finally:j.close()

if __name__=='__main__':unittest.main()
