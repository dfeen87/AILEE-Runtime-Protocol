import copy
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from evidence_export import (ARTIFACTS, INTERVAL, MAX_AGE, MAX_CAPTURE, Scope, build_report,
                             canonical, decode, deployment_projection, epoch, sql_for, verify)
PLAN=json.loads((Path(__file__).resolve().parents[1]/'campaigns/phase40a-first-24h.json').read_text())
START,END=epoch(PLAN['start_utc']),epoch(PLAN['end_utc'])
FINISH=END+MAX_AGE+MAX_CAPTURE+1000
DEPLOYMENT=[{'created_on':'2026-12-24T16:32:16.722307Z','versions':[{'version_id':PLAN['worker_version'],'percentage':100}]}]


def sample(slot, outcome='TWO_SOURCES_AGREE', transition='NO_COMPARABLE_PREVIOUS', height=100):
    reports=[]
    for i,source in enumerate(('mempool.space','blockstream.info')):
        report={'source':source,'observed_at_ms':slot+55100,'ok':True,
                'block':{'hash':'a'*64,'height':height,'previous_hash':'b'*64,'block_timestamp_s':1700000000}}
        if outcome=='ONE_SOURCE_ONLY' and i==0 or outcome=='UNAVAILABLE':
            report.pop('block');report['ok']=False;report['error']='TIMEOUT_OR_NETWORK'
        elif outcome=='SOURCE_DISAGREEMENT' and i==1:
            report['block']['hash']='c'*64
        reports.append(report)
    return {'schema':'ailee-live-observation-v1','scope':Scope,'slot_ms':slot,'trigger_scheduled_at_ms':slot+55000,
            'started_at_ms':slot+55001,'completed_at_ms':slot+55200,'reports':reports,'agreement':outcome,'transition':transition}


def packet(records):
    return [{'success':True,'results':[{'slot_ms':r['slot_ms'],'record':json.dumps(r)} for r in records]}]


def ctx(now=FINISH):
    return {'schema':'ailee-live-capture-v1','query_started_at_ms':now,'query_finished_at_ms':now+100,'sql':sql_for(PLAN)}


def report(records,now=FINISH,before=DEPLOYMENT,after=DEPLOYMENT):
    return build_report(PLAN,packet(records),before,after,ctx(now))


class EvidenceTests(unittest.TestCase):
    def test_full_window_successful_coverage(self):
        rec=[sample(START)]+[sample(START+i*INTERVAL,transition='SAME_REPORTED_TIP') for i in range(1,288)]
        result=report(rec)
        self.assertEqual(result['qualification_status'],'COMPLETE_COVERAGE')
        self.assertEqual(result['expected_slots'],288);self.assertEqual(result['observed_slots'],288)
        self.assertEqual(result['closed_slot_coverage'],1)
        self.assertEqual(result['provider_outcomes']['blockstream.info']['success'],288)

    def test_gaps_and_all_provider_outcomes(self):
        rec=[sample(START-INTERVAL),sample(START,transition='SAME_REPORTED_TIP'),
             sample(START+INTERVAL,'ONE_SOURCE_ONLY','UNCLASSIFIED'),
             sample(START+2*INTERVAL,'SOURCE_DISAGREEMENT','UNCLASSIFIED'),
             sample(START+4*INTERVAL,'UNAVAILABLE','UNCLASSIFIED')]
        result=report(rec)
        self.assertEqual(result['qualification_status'],'COMPLETE_WITH_GAPS')
        self.assertEqual(result['observed_slots'],4);self.assertEqual(result['missing_closed_slots'],284)
        self.assertEqual(result['agreement_counts'],{'TWO_SOURCES_AGREE':1,'ONE_SOURCE_ONLY':1,'SOURCE_DISAGREEMENT':1,'UNAVAILABLE':1})
        self.assertTrue(result['predecessor_context_present'])
        self.assertEqual(result['provider_outcomes']['mempool.space']['TIMEOUT_OR_NETWORK'],2)
        self.assertEqual(result['provider_outcomes']['blockstream.info']['TIMEOUT_OR_NETWORK'],1)

    def test_no_future_slots_called_missing(self):
        result=report([],START+INTERVAL)
        self.assertFalse(result['window_complete']);self.assertEqual(result['closed_slots'],0)
        self.assertIsNone(result['closed_slot_coverage'])
        result=report([sample(START)],START+MAX_AGE+MAX_CAPTURE)
        self.assertEqual(result['closed_slots'],1);self.assertEqual(result['missing_closed_slots'],0)

    def test_mutation_rejection(self):
        original=[sample(START),sample(START+INTERVAL,transition='SAME_REPORTED_TIP')]
        for fn in (lambda r:r[0].update(agreement='ONE_SOURCE_ONLY'),
                   lambda r:r[1].update(transition='POSSIBLE_REORGANIZATION'),
                   lambda r:r[0].update(trigger_scheduled_at_ms=START-1),
                   lambda r:r[0].update(completed_at_ms=FINISH+1000),
                   lambda r:r[0].update(authority=True),
                   lambda r:r[0]['reports'][0]['block'].update(height=True),
                   lambda r:r.reverse(),
                   lambda r:r.append(copy.deepcopy(r[-1]))):
            with self.subTest(mutation=fn):
                r=copy.deepcopy(original);fn(r)
                with self.assertRaises(ValueError):report(r)
        with self.assertRaises(ValueError):decode(b'{"x":1,"x":2}')
        with self.assertRaises(ValueError):decode(b'{"x":NaN}')
        with self.assertRaises(ValueError):decode(b'{"x":1e999}')

    def test_redeployment_and_retention_fail_closed(self):
        after=DEPLOYMENT+[{'created_on':'2026-12-24T18:00:00Z','versions':[{'version_id':'a'*8+'-aaaa-aaaa-aaaa-'+'a'*12,'percentage':100}]}]
        self.assertEqual(report([],after=after)['qualification_status'],'VERSION_CONTEXT_UNQUALIFIED')
        self.assertEqual(report([],now=START+7*86400000)['qualification_status'],'PROVISIONAL_OR_RETENTION_EXCEEDED')
        self.assertNotIn('author_email',deployment_projection([dict(DEPLOYMENT[0],author_email='not retained')])[0])

    def test_query_is_bounded_and_read_only_with_real_sqlite(self):
        db=sqlite3.connect(':memory:');db.executescript((Path(__file__).resolve().parents[1]/'schema.sql').read_text())
        for slot in (START-2*INTERVAL,START-INTERVAL,START,END-INTERVAL,END):
            db.execute('INSERT INTO samples VALUES (?,?)',(slot,json.dumps(sample(slot))))
        self.assertEqual([r[0] for r in db.execute(sql_for(PLAN))],[START-INTERVAL,START,END-INTERVAL])
        self.assertEqual(db.execute('SELECT COUNT(*) FROM samples').fetchone()[0],5)

    def test_manifest_and_recomputation(self):
        data=[canonical(PLAN),canonical(packet([sample(START)])),canonical(DEPLOYMENT),canonical(DEPLOYMENT),canonical(ctx()),canonical(report([sample(START)]))]
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp)
            for f,b in zip(ARTIFACTS,data):(d/f).write_bytes(b)
            def manifest():
                (d/'manifest.json').write_bytes(canonical({'schema':'ailee-live-evidence-manifest-v1','sha256':{f:hashlib.sha256((d/f).read_bytes()).hexdigest() for f in ARTIFACTS}}))
            manifest();self.assertEqual(verify(d)['observed_slots'],1)
            r=json.loads((d/'report.json').read_text());r['observed_slots']=287
            (d/'report.json').write_bytes(canonical(r))
            with self.assertRaises(ValueError):verify(d)
            manifest()
            with self.assertRaises(ValueError):verify(d)

if __name__=='__main__':unittest.main()
