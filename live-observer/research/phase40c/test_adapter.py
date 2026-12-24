import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from adapter import HERE, INPUT_FILES, build, verify, digest, canonical, render, safe_output

INPUT=HERE/'inputs'
PIN=(HERE/'capture-pin.sha256').read_text().strip()
BASE=json.loads((INPUT/'governed-graph.json').read_text())
BUNDLE=json.loads((HERE/'composite.json').read_text())

def rehash(bundle):
    bundle['integrity_sha256']=digest(canonical(bundle['payload']))
    return bundle

class AdapterTests(unittest.TestCase):
    def test_exact_composition_and_independent_source_retention(self):
        actual=build(INPUT,PIN)
        self.assertEqual(canonical(actual),canonical(BUNDLE))
        report=verify(INPUT,PIN,actual)
        self.assertEqual((report['original_vertices'],report['original_relationships']),(541,544))
        self.assertEqual((report['observation_records'],report['provider_reports']),(12,24))
        self.assertEqual((report['composite_vertices'],report['composite_relationships']),(580,594))
        self.assertEqual(report['within_capture_transitions_checked'],11)
        self.assertEqual(report['agreement_counts'],{'ONE_SOURCE_ONLY':6,'TWO_SOURCES_AGREE':5,'UNAVAILABLE':1})
        p=actual['payload'];graph=p['graph']
        self.assertEqual([n['original'] for n in graph['nodes'] if n['domain']=='MODEL'],BASE['payload']['graph']['nodes'])
        self.assertEqual([e['original'] for e in graph['edges'] if e['domain']=='MODEL'],BASE['payload']['graph']['edges'])
        domains={n['id']:n['domain'] for n in graph['nodes']}
        self.assertFalse(any({domains[e['source']],domains[e['target']]}=={'MODEL','OBSERVATION'} for e in graph['edges']))
        self.assertEqual(len([n for n in graph['nodes'] if n.get('transition_check')=='PREDECESSOR_OUTSIDE_CAPTURE']),1)

    def test_self_consistent_adapter_mutations_rejected(self):
        def direct_edge(p):
            graph=p['graph'];obs=next(n for n in graph['nodes'] if n['kind']=='THIRD_PARTY_REPORTED_BUCKET')
            mod=next(n for n in graph['nodes'] if n['kind']=='RESEARCH_RUN')
            graph['edges'].append({'source':obs['id'],'target':mod['id'],'type':'AUTHORIZED_BY','domain':'CONTEXT'})
        def transplant(p):
            node=next(n for n in p['graph']['nodes'] if n['domain']=='MODEL')
            node['original']['provenance']='LIVE'
        def false_observation(p):
            next(n for n in p['graph']['nodes'] if n['kind']=='THIRD_PARTY_REPORTED_BUCKET' and n['agreement']!='TWO_SOURCES_AGREE')['agreement']='TWO_SOURCES_AGREE'
        # Mutations are rehashed: digest checking alone cannot detect these.
        changes=[direct_edge,transplant,false_observation,
          lambda p:p['boundary'].update(settlement=True),
          lambda p:p['boundary'].update(cross_run_identity_established=True),
          lambda p:p['boundary'].update(real_time_alignment_established=True),
          lambda p:p['boundary'].update(observation_authorizes_execution=True),
          lambda p:p['source_pins'].update(model_graph_integrity_sha256='a'*64),
          lambda p:p['graph']['nodes'].pop(),lambda p:p['summary'].update(observation_records=999),
          lambda p:next(n for n in p['graph']['nodes'] if n.get('transition_check')=='PREDECESSOR_OUTSIDE_CAPTURE').update(transition_check='RECONSTRUCTED_WITHIN_CAPTURE')]
        for change in changes:
            with self.subTest(change=change):
                candidate=copy.deepcopy(BUNDLE);change(candidate['payload'])
                self.assertNotEqual(canonical(candidate['payload']),canonical(BUNDLE['payload']))
                with self.assertRaises(ValueError): verify(INPUT,PIN,rehash(candidate))

    def test_raw_input_mutations_and_repinning(self):
        for kind in ('raw_digest','repinned_site_graph','false_freshness','false_live_authority','duplicate_bucket','false_transition','wrong_time','unknown_url','unexpected_file'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp)/'inputs';shutil.copytree(INPUT,d)
                capture=json.loads((d/'capture.json').read_text())
                live=json.loads((d/'live-state.json').read_text())
                if kind=='unexpected_file':(d/'extra.txt').write_text('extra')
                elif kind=='raw_digest':(d/'live-state.json').write_bytes(b'{}')
                elif kind=='repinned_site_graph':
                    graph=json.loads((d/'governed-graph.json').read_text());graph['payload']['boundary']['identity_verified']=True
                    (d/'governed-graph.json').write_bytes(canonical(rehash(graph)))
                elif kind=='unknown_url':capture['observation_url']='https://example.invalid/'
                elif kind=='false_freshness':live['freshness']='STALE'
                elif kind=='false_live_authority':live['authority']=True
                elif kind=='duplicate_bucket':live['history'][1]=copy.deepcopy(live['history'][0])
                elif kind=='false_transition':live['history'][0]['transition']='POSSIBLE_REORGANIZATION'
                elif kind=='wrong_time':live['history'][0]['trigger_scheduled_at_ms']-=300000
                if kind not in ('raw_digest','unexpected_file','repinned_site_graph','unknown_url'):
                    (d/'live-state.json').write_bytes(canonical(live))
                if kind=='raw_digest':candidate=PIN
                else:
                    capture['sha256']={name:digest((d/name).read_bytes()) for name in INPUT_FILES}
                    (d/'capture.json').write_bytes(canonical(capture));candidate=digest((d/'capture.json').read_bytes())
                with self.assertRaises(ValueError):build(d,candidate)

    def test_missing_bucket_and_empty_capture_are_not_fabricated(self):
        for empty in (False, True):
            with self.subTest(empty=empty),tempfile.TemporaryDirectory() as tmp:
                d=Path(tmp)/'inputs';shutil.copytree(INPUT,d)
                capture=json.loads((d/'capture.json').read_text())
                live=json.loads((d/'live-state.json').read_text())
                if empty:
                    live['history']=[];live['freshness']='UNAVAILABLE'
                else:
                    # Synthetic negative/edge case only: remove an interior observed bucket.
                    # The next available agreeing record must no longer claim a comparable predecessor.
                    del live['history'][1]
                    if live['history'][0]['agreement']=='TWO_SOURCES_AGREE':
                        live['history'][0]['transition']='NO_COMPARABLE_PREVIOUS'
                (d/'live-state.json').write_bytes(canonical(live))
                capture['sha256']['live-state.json']=digest((d/'live-state.json').read_bytes())
                (d/'capture.json').write_bytes(canonical(capture));pin=digest((d/'capture.json').read_bytes())
                result=build(d,pin);graph=result['payload']['graph'];summary=result['payload']['summary']
                self.assertEqual(summary['observation_records'],0 if empty else 11)
                gaps=[e for e in graph['edges'] if e['type']=='GAP_BETWEEN_RECORDED_BUCKETS']
                self.assertEqual(len(gaps),0 if empty else 1)
                if gaps:self.assertEqual(gaps[0]['missing_intermediate_buckets'],1)

    def test_safe_render_and_protected_inputs(self):
        page=render(BUNDLE)
        self.assertIn('Frozen read-only co-presentation',page)
        self.assertIn('default-src',page);self.assertNotIn('<script',page)
        self.assertNotIn('http://',page);self.assertNotIn('https://',page)
        self.assertEqual(page,(HERE/'inspection.html').read_text())
        with self.assertRaises(ValueError):safe_output(INPUT/'governed-graph.json',INPUT)

if __name__=='__main__':unittest.main()
