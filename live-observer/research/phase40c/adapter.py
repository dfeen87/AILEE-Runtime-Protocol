"""40C: offline co-presentation of independently scoped model and observer evidence.

No network access, deployment, authority action or modification of either input.
The supplied input pin file is a caller-selected checkpoint, not a signature.
"""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import html
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'live-observer'))
from scripts.governed_graph import verify as verify_governed
from scripts.observatory import canonical as model_canonical
from evidence_export import (decode, canonical, validate_record, expected_transition,
                             require, integer, iso, Scope, INTERVAL, MAX_AGE)

HERE=Path(__file__).resolve().parent
INPUT_FILES=('site-manifest.json','governed-graph.json','live-state.json')
SITE_DIGEST='24017bfb541366c84c6ed125e1ddfe1217586562a1916bb9a5fa98f1b673062b'
SITE_SNAPSHOT='22425fdd61c05dd3fac2d5c020aedde213379cd6d284a5823b375abee5f9c08f'
URLS={'site_manifest_url':'https://calintio-ailee-observatory.web.app/site-manifest.json',
      'graph_url':'https://calintio-ailee-observatory.web.app/evidence/governed-graph.json',
      'observation_url':'https://ailee-live-observer.ailee-live-observer.workers.dev/api/state'}
FLAGS={'authority':False,'settlement':False,'node_validated':False,'verified_execution':False}
BOUNDARY={**FLAGS,'producer_authenticated':False,'cross_run_identity_established':False,
          'real_time_alignment_established':False,'observation_authorizes_execution':False,
          'on_chain_inclusion_established':False,'placement':'CO_PRESENTATION_ONLY'}
LIMIT=2_000_000

def digest(raw):return hashlib.sha256(raw).hexdigest()

def read(path):
    require(path.is_file() and not path.is_symlink(),'invalid input file')
    with path.open('rb') as f:raw=f.read(LIMIT+1)
    require(len(raw)<=LIMIT,'oversized input file')
    return raw

def read_inputs(directory,pin):
    require(set(p.name for p in directory.iterdir())==set(INPUT_FILES)|{'capture.json'},'unexpected input inventory')
    capture_raw=read(directory/'capture.json')
    require(re.fullmatch(r'[0-9a-f]{64}',pin) and digest(capture_raw)==pin,'capture pin mismatch')
    capture=decode(capture_raw)
    require(set(capture)=={'schema','capture_scope','acquired_at_utc','site_payload_sha256','sha256',*URLS}
            and capture['schema']=='ailee-40c-frozen-inputs-v1' and capture['capture_scope']=='CLIENT_CAPTURE_OF_PUBLIC_READ_ONLY_EVIDENCE'
            and all(capture[k]==v for k,v in URLS.items()) and capture['site_payload_sha256']==SITE_DIGEST,
            'unexpected capture context')
    require(set(capture['sha256'])==set(INPUT_FILES),'invalid input inventory pins')
    raw={name:read(directory/name) for name in INPUT_FILES}
    require(all(digest(raw[name])==capture['sha256'][name] for name in INPUT_FILES),'input digest mismatch')
    manifest,graph,live=(decode(raw[name]) for name in INPUT_FILES)
    require(set(manifest)=={'payload','integrity_sha256'} and manifest['integrity_sha256']==SITE_DIGEST
            and digest(model_canonical(manifest['payload']))==SITE_DIGEST,'site manifest pin mismatch')
    mp=manifest['payload'];entry=mp['files']['evidence/governed-graph.json']
    require(mp['schema']=='ailee-observatory-site-v1' and mp['mode']=='QUALIFIED_STATIC_CANDIDATE'
            and mp['snapshot_digest']==SITE_SNAPSHOT and mp['same_workflow_context_checked'] is True
            and mp['boundary']=={'authority_independently_verified':False,'live_network':False,'on_chain_settled':False,'producer_authenticated':False},
            'site manifest boundary mismatch')
    require(entry=={'bytes':len(raw['governed-graph.json']),'sha256':digest(raw['governed-graph.json'])},'graph is not pinned site member')
    verdict=verify_governed(graph)
    require(verdict['verified_graph_consistency'] is True and verdict['authority_independently_verified'] is False
            and verdict['on_chain_settled'] is False and verdict['vertices']==541 and verdict['edges']==544,
            'base graph qualification mismatch')
    require(graph['payload']['boundary']['external_observation']=='SIMULATED','base graph is not bounded simulation')
    return capture,manifest,graph,live,verdict

def live_records(live,capture):
    require(set(live)=={'schema','scope','freshness','sample_interval_seconds','history','server_time_ms',*FLAGS}
            and live['schema']=='ailee-live-state-v1' and live['scope']==Scope
            and live['sample_interval_seconds']==300 and all(live[k] is False for k in FLAGS), 'invalid observation response')
    server=live['server_time_ms'];require(integer(server),'invalid response time')
    acquired=capture['acquired_at_utc'];require(isinstance(acquired,str) and acquired.endswith('Z'),'invalid acquisition timestamp')
    acquired_ms=int(datetime.fromisoformat(acquired.replace('Z','+00:00')).timestamp()*1000)
    require(abs(acquired_ms-server)<=60_000,'capture time mismatch')
    history=live['history'];require(isinstance(history,list) and len(history)<=12,'unbounded history')
    rows=list(reversed(history));prior=None
    for record in rows:
        require(isinstance(record,dict) and integer(record.get('slot_ms')),'invalid live record')
        validate_record(record,record['slot_ms'],server)
        if prior:
            require(record['slot_ms']>prior['slot_ms'],'duplicate/out-of-order observation bucket')
            require(record['transition']==expected_transition(prior,record),'false in-capture transition')
        prior=record
    fresh='UNAVAILABLE' if not rows else ('STALE' if server-rows[-1]['slot_ms']>MAX_AGE or server-rows[-1]['completed_at_ms']>MAX_AGE else 'RECENT_SAMPLE')
    require(live['freshness']==fresh,'false capture freshness')
    return rows

def build(directory,pin):
    capture,manifest,base,live,verdict=read_inputs(directory,pin)
    rows=live_records(live,capture)
    original=base['payload']['graph'];nodes=[];edges=[]
    def node(id_,kind,domain,**data):nodes.append({'id':id_,'kind':kind,'domain':domain,**data})
    def edge(src,dst,kind,domain,**data):edges.append({'source':src,'target':dst,'type':kind,'domain':domain,**data})
    node('view:root','READ_ONLY_CO_PRESENTATION','CONTEXT',classification='NO_AUTHORITY_OR_IDENTITY_TRANSFER')
    node('domain:execution','BOUNDED_EXECUTION_EVIDENCE','CONTEXT',original_integrity_sha256=base['integrity_sha256'],scope='SIMULATED_MODEL')
    node('domain:observation','FROZEN_PUBLIC_OBSERVATION_CAPTURE','CONTEXT',input_sha256=capture['sha256']['live-state.json'],
         scope=Scope,server_reported_at_ms=live['server_time_ms'],freshness_at_capture=live['freshness'])
    for domain in ('execution','observation'):
        edge('view:root','domain:'+domain,'PRESENTS_EVIDENCE_DOMAIN','CONTEXT')
    for n in original['nodes']:
        node('model:'+n['id'],n['kind'],'MODEL',original=n)
    for e in original['edges']:
        edge('model:'+e['source'],'model:'+e['target'],e['type'],'MODEL',original=e)
    root=[n for n in original['nodes'] if n['kind']=='RESEARCH_RUN']
    require(len(root)==1,'unexpected base graph root')
    edge('domain:execution','model:'+root[0]['id'],'PRESENTS_MODEL_ROOT','CONTEXT')
    prior=None
    for r in rows:
        slot=r['slot_ms'];oid='observation:bucket:'+str(slot)
        node(oid,'THIRD_PARTY_REPORTED_BUCKET','OBSERVATION',record_sha256=digest(canonical(r)),
             slot_ms=slot,trigger_scheduled_at_ms=r['trigger_scheduled_at_ms'],started_at_ms=r['started_at_ms'],
             completed_at_ms=r['completed_at_ms'],agreement=r['agreement'],reported_transition=r['transition'],
             transition_check='PREDECESSOR_OUTSIDE_CAPTURE' if prior is None else 'RECONSTRUCTED_WITHIN_CAPTURE')
        edge(oid,'domain:observation','REPORTED_IN_CAPTURE','CONTEXT')
        for i,report in enumerate(r['reports']):
            rid=oid+':provider:'+str(i)
            node(rid,'PUBLIC_PROVIDER_REPORT','OBSERVATION',record=report,
                 evidence_class='THIRD_PARTY_REPORT_NOT_NODE_VALIDATION')
            edge(rid,oid,'REPORT_FOR_BUCKET','OBSERVATION')
        if prior is not None:
            gap=(slot-prior['slot_ms'])//INTERVAL-1
            edge(oid,'observation:bucket:'+str(prior['slot_ms']),
                 'FOLLOWS_RECORDED_BUCKET' if gap==0 else 'GAP_BETWEEN_RECORDED_BUCKETS','OBSERVATION',missing_intermediate_buckets=gap)
        prior=r
    ids={n['id']:n['domain'] for n in nodes}
    require(len(ids)==len(nodes)<=600 and len(edges)<=650,'invalid composite size/identity')
    require(all(e['source'] in ids and e['target'] in ids for e in edges),'dangling composite edge')
    require(not any({ids[e['source']],ids[e['target']]}=={'MODEL','OBSERVATION'} for e in edges),'forbidden direct cross-domain edge')
    summary={'original_vertices':verdict['vertices'],'original_relationships':verdict['edges'],
             'observation_records':len(rows),'provider_reports':2*len(rows),'composite_vertices':len(nodes),
             'composite_relationships':len(edges),'agreement_counts':dict(sorted(Counter(r['agreement'] for r in rows).items())),
             'within_capture_transitions_checked':max(0,len(rows)-1),
             'no_direct_model_observation_edges':True}
    payload={'schema':'ailee-40c-evidence-view-v1','profile':'READ_ONLY_CO_PRESENTATION_OF_DISTINCT_EVIDENCE_DOMAINS',
             'source_pins':{'capture_file_sha256':pin,'input_sha256':capture['sha256'],
                 'site_payload_sha256':SITE_DIGEST,'site_snapshot_digest':manifest['payload']['snapshot_digest'],
                 'model_graph_integrity_sha256':base['integrity_sha256']},
             'boundary':BOUNDARY,'summary':summary,'graph':{'nodes':nodes,'edges':edges}}
    return {'payload':payload,'integrity_sha256':digest(canonical(payload))}

def verify(directory,pin,bundle):
    expected=build(directory,pin)
    require(isinstance(bundle,dict) and set(bundle)=={'payload','integrity_sha256'}
            and digest(canonical(bundle['payload']))==bundle['integrity_sha256'],'adapter payload digest mismatch')
    require(canonical(expected)==canonical(bundle),'adapter semantic reconstruction mismatch')
    return expected['payload']['summary']

def render(bundle):
    """Offline, script-free inspection surface. All values are escaped."""
    p=bundle['payload'];s=p['summary'];e=lambda x:html.escape(str(x),quote=True)
    samples=[n for n in p['graph']['nodes'] if n['kind']=='THIRD_PARTY_REPORTED_BUCKET']
    reports={n['id']:n['record'] for n in p['graph']['nodes'] if n['kind']=='PUBLIC_PROVIDER_REPORT'}
    cells=[]
    for r in samples:
        out=[]
        for i in range(2):
            source=reports[r['id']+':provider:'+str(i)]
            out.append(source['source']+': '+(str(source['block']['height']) if source['ok'] else source['error']))
        cells.append('<tr>'+''.join('<td>'+e(x).replace('_','_<wbr>')+'</td>' for x in (iso(r['slot_ms']).replace('T',' '),iso(r['trigger_scheduled_at_ms']).replace('T',' '),r['agreement'],r['reported_transition'],*out))+'</tr>')
    body=''.join(cells)
    return ('''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>AILEE 40C Evidence View</title><style>body{font:16px/1.5 system-ui,sans-serif;color:#e4edf6;background:#122035;margin:24px;max-width:1200px}h1,h2{color:#b8e3ff}.box{border:1px solid #426887;padding:16px;margin:16px 0;border-radius:8px}table{border-collapse:collapse;width:100%;min-width:1020px;font-size:13px}td,th{border:1px solid #426887;padding:9px;text-align:left;overflow-wrap:anywhere}th{background:#243953}.scroll{overflow-x:auto}code{overflow-wrap:anywhere;color:#b8e3ff}@media(max-width:600px){body{margin:12px}td,th{padding:6px}}</style>
<h1>AILEE · Phase 40C Evidence View</h1><p>Frozen read-only co-presentation; not live execution or settlement. No model-to-mainnet identity, clock alignment, authorization or inclusion is established.</p>'''
      +'<div class="box"><h2>Bounded model graph</h2><p>'+e(s['original_vertices'])+' model vertices · '+e(s['original_relationships'])+' relationships</p><code>'+e(p['source_pins']['model_graph_integrity_sha256'])+'</code></div>'
      +'<div class="box"><h2>Third-party reported observations</h2><p>'+e(s['observation_records'])+' frozen buckets · '+e(s['provider_reports'])+' provider reports. The oldest transition lacks its predecessor in this capture.</p><p>'+e(s['agreement_counts'].get('TWO_SOURCES_AGREE',0))+' two-source agreements · '+e(s['agreement_counts'].get('ONE_SOURCE_ONLY',0))+' one source only · '+e(s['agreement_counts'].get('SOURCE_DISAGREEMENT',0))+' disagreements · '+e(s['agreement_counts'].get('UNAVAILABLE',0))+' unavailable</p><code>'+e(p['source_pins']['input_sha256']['live-state.json'])+'</code></div>'
      +'<div class="scroll"><table><thead><tr><th>UTC bucket</th><th>Reported trigger UTC</th><th>Agreement</th><th>Reported transition</th><th>Provider A</th><th>Provider B</th></tr></thead><tbody>'+body+'</tbody></table></div>'
      +'<div class="box"><h2>Evidence integrity</h2><p>'+e(s['composite_vertices'])+' composite vertices · '+e(s['composite_relationships'])+' relationships. Only presentation context connects the domains.</p><code>'+e(bundle['integrity_sha256'])+'</code><p>Hash consistency does not authenticate producers.</p></div></html>')

def safe_output(path, inputs):
    require(not path.is_symlink() and not path.resolve().is_relative_to(inputs.resolve()), 'output must not overwrite frozen inputs')
    return path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['build','verify','render']);p.add_argument('--inputs',type=Path,required=True)
    p.add_argument('--capture-pin',required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--html',type=Path)
    a=p.parse_args()
    try:
        if a.action=='build':
            result=build(a.inputs,a.capture_pin);safe_output(a.bundle,a.inputs).write_bytes(canonical(result));summary=result['payload']['summary']
        else:
            result=decode(read(a.bundle));summary=verify(a.inputs,a.capture_pin,result)
            if a.action=='render':
                require(a.html is not None and a.html.resolve()!=a.bundle.resolve(),'distinct --html output required');safe_output(a.html,a.inputs).write_text(render(result),encoding='utf-8')
        print(json.dumps(summary,sort_keys=True))
        return 0
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,OverflowError,RecursionError) as e:
        print('ADAPTER_REJECTED:',str(e),file=sys.stderr);return 1

if __name__=='__main__':sys.exit(main())
