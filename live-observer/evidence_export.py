"""Operator-only, read-only capture and independent offline verifier.

No Worker deployment, credentials, write SQL, or public endpoint is added.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time

INTERVAL = 300_000
MAX_AGE = 900_000
MAX_CAPTURE = 30_000
RETENTION = 7 * 24 * 3600 * 1000
Scope = 'THIRD_PARTY_REPORTED_MAINNET_OBSERVATION_ONLY'
SOURCES = ('mempool.space', 'blockstream.info')
ERRORS = ('HTTP_ERROR', 'INVALID_RESPONSE', 'TIMEOUT_OR_NETWORK')
ARTIFACTS = ('campaign.json', 'd1-response.json', 'deployments-before.json',
             'deployments-after.json', 'capture.json', 'report.json')
MAX_FILE = 4 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    require(len(raw) <= MAX_FILE, 'oversized evidence input')
    def invalid_constant(value):
        raise ValueError('nonfinite JSON constant: ' + value)
    def finite_float(value):
        result = float(value)
        require(math.isfinite(result), 'nonfinite numeric value')
        return result
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant, parse_float=finite_float)


def canonical(data):
    return (json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def load(path):
    with path.open('rb') as stream:
        return decode(stream.read(MAX_FILE + 1))


def integer(value, low=0, high=10_000_000_000_000):
    return type(value) is int and low <= value < high


def epoch(value):
    require(isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', value), 'invalid UTC timestamp')
    return int(dt.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()) * 1000


def iso(value):
    return dt.datetime.fromtimestamp(value / 1000, dt.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def validate_plan(plan):
    require(set(plan) == {'schema','campaign_id','start_utc','end_utc','interval_ms','source_commit','worker_version'}
            and plan['schema'] == 'ailee-live-campaign-v1', 'invalid campaign schema')
    require(re.fullmatch(r'[a-z0-9-]{1,80}', plan['campaign_id']) is not None, 'invalid campaign ID')
    start, end = epoch(plan['start_utc']), epoch(plan['end_utc'])
    require(start % INTERVAL == 0 and end - start == 24*3600*1000 and plan['interval_ms'] == INTERVAL,
            'campaign must be exactly 288 aligned UTC buckets')
    require(re.fullmatch(r'[0-9a-f]{40}', plan['source_commit']) is not None, 'invalid source commit')
    require(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', plan['worker_version']) is not None,
            'invalid Worker version')
    return start, end


def sql_for(plan):
    start, end = validate_plan(plan)
    # An independently evaluated preceding record supplies context, not denominator.
    return ('SELECT slot_ms, record FROM samples WHERE slot_ms >= ' + str(start)
            + ' AND slot_ms < ' + str(end)
            + ' UNION ALL SELECT slot_ms, record FROM (SELECT slot_ms, record FROM samples'
            + ' WHERE slot_ms < ' + str(start)
            + ' ORDER BY slot_ms DESC LIMIT 1) ORDER BY slot_ms ASC LIMIT 290;')


def hash_text(x):
    return isinstance(x, str) and bool(re.fullmatch(r'[0-9a-f]{64}', x))


def agreement(reports):
    if not any(x['ok'] for x in reports):
        return 'UNAVAILABLE'
    if not all(x['ok'] for x in reports):
        return 'ONE_SOURCE_ONLY'
    return 'TWO_SOURCES_AGREE' if reports[0]['block'] == reports[1]['block'] else 'SOURCE_DISAGREEMENT'


def validate_record(r, slot, as_of):
    require(isinstance(r, dict) and set(r) == {'schema','scope','slot_ms','trigger_scheduled_at_ms',
        'started_at_ms','completed_at_ms','reports','agreement','transition'}, 'invalid record fields')
    require(r['schema']=='ailee-live-observation-v1' and r['scope']==Scope and integer(r['slot_ms']) and r['slot_ms']==slot,
            'wrong observation schema/scope/slot')
    trigger, start, end = (r[k] for k in ('trigger_scheduled_at_ms','started_at_ms','completed_at_ms'))
    require(all(integer(x) for x in (slot,trigger,start,end)) and slot % INTERVAL == 0
            and slot <= trigger < slot+INTERVAL and trigger <= start <= end <= as_of
            and start-slot <= MAX_AGE and end-start <= MAX_CAPTURE, 'invalid capture timing')
    require(isinstance(r['reports'], list) and len(r['reports']) == 2, 'invalid provider cardinality')
    for i, report in enumerate(r['reports']):
        require(isinstance(report,dict) and report.get('source')==SOURCES[i] and type(report.get('ok')) is bool,
                'invalid provider identity')
        require(integer(report.get('observed_at_ms')) and start <= report['observed_at_ms'] <= end,
                'invalid provider timestamp')
        if report['ok']:
            require(set(report)=={'source','observed_at_ms','ok','block'}, 'unexpected successful report fields')
            b=report['block']
            require(isinstance(b,dict) and set(b)=={'hash','height','previous_hash','block_timestamp_s'}
                    and hash_text(b['hash']) and hash_text(b['previous_hash'])
                    and integer(b['height'],0,100_000_001) and integer(b['block_timestamp_s'],0,10_000_000_000),
                    'invalid reported block')
        else:
            require(set(report)=={'source','observed_at_ms','ok','error'} and report['error'] in ERRORS,
                    'invalid failed report')
    require(r['agreement']==agreement(r['reports']), 'false agreement')
    require(r['transition'] in ('UNCLASSIFIED','NO_COMPARABLE_PREVIOUS','SAME_REPORTED_TIP',
        'REPORTED_DIRECT_EXTENSION','POSSIBLE_REORGANIZATION','GAP_OR_NONADJACENT_SAMPLE'), 'invalid transition label')
    require((r['transition']=='UNCLASSIFIED') == (r['agreement']!='TWO_SOURCES_AGREE'), 'false transition scope')
    return r


def expected_transition(prev, r):
    if r['agreement'] != 'TWO_SOURCES_AGREE':
        return 'UNCLASSIFIED'
    if prev is None or prev['agreement'] != 'TWO_SOURCES_AGREE' or r['slot_ms']-prev['slot_ms'] != INTERVAL:
        return 'NO_COMPARABLE_PREVIOUS'
    a,b=prev['reports'][0]['block'],r['reports'][0]['block']
    if a==b:return 'SAME_REPORTED_TIP'
    if b['height']==a['height']+1 and b['previous_hash']==a['hash']:return 'REPORTED_DIRECT_EXTENSION'
    if b['height']<=a['height']+1:return 'POSSIBLE_REORGANIZATION'
    return 'GAP_OR_NONADJACENT_SAMPLE'


def deployment_projection(data):
    # Privacy: retain only the deployment timestamp and version allocations,
    # never Wrangler's author_email and unrelated metadata.
    require(isinstance(data,list) and 0<len(data)<=1000, 'invalid deployment list')
    result=[]
    for d in data:
        when=d['created_on']
        require(isinstance(when,str) and when.endswith('Z'), 'invalid deployment timestamp')
        dt.datetime.fromisoformat(when.replace('Z','+00:00'))
        versions=d['versions']
        require(isinstance(versions,list) and 0<len(versions)<=10, 'invalid version allocation list')
        projection=[]
        for v in versions:
            require(isinstance(v['version_id'],str) and re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',v['version_id']), 'invalid deployment version')
            require(type(v['percentage']) in (int,float) and math.isfinite(v['percentage']) and 0<=v['percentage']<=100, 'invalid allocation')
            projection.append({'version_id':v['version_id'],'percentage':v['percentage']})
        result.append({'created_on':when,'versions':projection})
    return sorted(result,key=lambda x:dt.datetime.fromisoformat(x['created_on'].replace('Z','+00:00')))


def deployment_matches(plan, before, after, as_of):
    start,_=validate_plan(plan)
    before_p=deployment_projection(before);after_p=deployment_projection(after)
    require(before==before_p and after==after_p,'deployment projection contains unexpected fields/order')
    if before!=after:return False
    def t(x):return int(dt.datetime.fromisoformat(x['created_on'].replace('Z','+00:00')).timestamp()*1000)
    require(all(t(x)<=as_of+1000 for x in after),'future deployment context')
    candidates=[d for d in after if t(d)<=start]
    if not candidates:return False
    expected=[{'version_id':plan['worker_version'],'percentage':100}]
    return candidates[-1]['versions']==expected and all(d['versions']==expected for d in after if t(d)>start)


def build_report(plan, raw, before, after, capture):
    start,end=validate_plan(plan)
    require(set(capture)=={'schema','query_started_at_ms','query_finished_at_ms','sql'}
            and capture['schema']=='ailee-live-capture-v1' and capture['sql']==sql_for(plan), 'invalid capture context')
    begun,finished=capture['query_started_at_ms'],capture['query_finished_at_ms']
    require(integer(begun) and integer(finished) and begun<=finished, 'invalid collection time')
    require(finished-begun<=300_000, 'non-atomic capture interval too long')
    require(isinstance(raw,list) and len(raw)==1 and raw[0].get('success') is True
            and isinstance(raw[0].get('results'),list), 'D1 query was not successful')
    rows=raw[0]['results']
    require(len(rows)<=289,'too many D1 rows')
    context=None;records=[];prev_slot=-1
    for row in rows:
        require(isinstance(row,dict) and set(row)=={'slot_ms','record'} and integer(row['slot_ms'])
                and row['slot_ms']>prev_slot and row['slot_ms']<end and isinstance(row['record'],str)
                and len(row['record'].encode())<=8192, 'invalid D1 row/order')
        slot=row['slot_ms'];prev_slot=slot
        r=validate_record(decode(row['record'].encode()),slot,finished)
        if slot<start:
            require(context is None and not records,'multiple predecessor rows')
            context=r
        else:
            prior=records[-1] if records else context
            require(r['transition']==expected_transition(prior,r), 'journal transition mismatch')
            records.append(r)
    # A slot is closed only when its latest allowed start and capture duration have elapsed
    # at query start. No future or in-flight slot is classified as missing.
    expected=list(range(start,end,INTERVAL))
    closed=[x for x in expected if begun>=x+MAX_AGE+MAX_CAPTURE]
    observed={r['slot_ms'] for r in records}
    missing=[x for x in closed if x not in observed]
    complete=begun>=end+MAX_AGE+MAX_CAPTURE and finished<start+RETENTION
    version_match=deployment_matches(plan,before,after,finished)
    states={k:0 for k in ('TWO_SOURCES_AGREE','ONE_SOURCE_ONLY','SOURCE_DISAGREEMENT','UNAVAILABLE')}
    transitions={k:0 for k in ('UNCLASSIFIED','NO_COMPARABLE_PREVIOUS','SAME_REPORTED_TIP',
        'REPORTED_DIRECT_EXTENSION','POSSIBLE_REORGANIZATION','GAP_OR_NONADJACENT_SAMPLE')}
    providers={name:{'success':0,**{e:0 for e in ERRORS}} for name in SOURCES}
    for r in records:
        states[r['agreement']]+=1;transitions[r['transition']]+=1
        for x in r['reports']:providers[x['source']]['success' if x['ok'] else x['error']]+=1
    def stats(values):
        return {'count':len(values),'min':min(values) if values else None,
                'max':max(values) if values else None,'mean':sum(values)/len(values) if values else None}
    return {'schema':'ailee-live-operational-report-v1','scope':Scope,'campaign_id':plan['campaign_id'],
            'start_utc':plan['start_utc'],'end_utc':plan['end_utc'],'expected_slots':len(expected),
            'closed_slots':len(closed),'observed_slots':len(records),'missing_closed_slots':len(missing),
            'missing_closed_slot_utc':[iso(x) for x in missing],
            'closed_slot_coverage':(len(closed)-len(missing))/len(closed) if closed else None,
            'observed_window_coverage':len(records)/len(expected),'window_complete':complete,
            'deployment_history_matches_declared_version':version_match,
            'qualification_status':('COMPLETE_COVERAGE' if not missing else 'COMPLETE_WITH_GAPS') if complete and version_match else
                ('VERSION_CONTEXT_UNQUALIFIED' if not version_match else 'PROVISIONAL_OR_RETENTION_EXCEEDED'),
            'agreement_counts':states,'transition_counts':transitions,'provider_outcomes':providers,
            'timing_ms':{'trigger_within_bucket':stats([r['trigger_scheduled_at_ms']-r['slot_ms'] for r in records]),
                         'capture_delay_after_trigger':stats([r['started_at_ms']-r['trigger_scheduled_at_ms'] for r in records]),
                         'capture_elapsed':stats([r['completed_at_ms']-r['started_at_ms'] for r in records])},
            'predecessor_context_present':context is not None,'authority':False,'settlement':False,
            'node_validated':False,'verified_execution':False,
            'limitations':['Operator read-only D1 export and deployment-history observation, not authenticated execution attestation.',
                           'A missing slot is missing evidence, not proof of endpoint or provider outage.',
                           'Source agreement is not independent Bitcoin node validation. No claim of continuous availability or actual reorganization.']}


def verify(directory):
    require({p.name for p in directory.iterdir()}==set(ARTIFACTS)|{'manifest.json'}, 'unexpected evidence inventory')
    require((directory/'manifest.json').is_file() and not (directory/'manifest.json').is_symlink(), 'invalid manifest file')
    manifest=load(directory/'manifest.json')
    require(set(manifest)=={'schema','sha256'} and manifest.get('schema')=='ailee-live-evidence-manifest-v1' and set(manifest.get('sha256',{}))==set(ARTIFACTS), 'invalid manifest')
    for f in ARTIFACTS:
        p=directory/f
        require(p.is_file() and not p.is_symlink() and p.stat().st_size<=MAX_FILE, 'invalid evidence file')
        require(hashlib.sha256(p.read_bytes()).hexdigest()==manifest['sha256'][f], 'evidence digest mismatch: '+f)
    result=build_report(*(load(directory/f) for f in ARTIFACTS[:-1]))
    require(canonical(result)==(directory/'report.json').read_bytes(), 'recomputed report mismatch')
    return result


def capture(plan_path, directory, wrangler):
    require(not directory.exists(), 'refusing to overwrite evidence export')
    plan=load(plan_path);sql=sql_for(plan)
    def query(args):
        env=dict(os.environ,WRANGLER_SEND_METRICS='false',WRANGLER_HIDE_BANNER='true')
        return subprocess.run([wrangler,*args],cwd=Path(__file__).resolve().parent,
                              env=env,stdout=subprocess.PIPE,check=True,timeout=90).stdout
    begun=time.time_ns()//1_000_000
    before=deployment_projection(decode(query(['deployments','list','--name','ailee-live-observer','--json'])))
    raw=query(['d1','execute','ailee-live-observations','--remote','--json','--command',sql])
    after=deployment_projection(decode(query(['deployments','list','--name','ailee-live-observer','--json'])))
    finished=time.time_ns()//1_000_000
    context={'schema':'ailee-live-capture-v1','query_started_at_ms':begun,'query_finished_at_ms':finished,'sql':sql}
    report=build_report(plan,decode(raw),before,after,context)
    directory.mkdir(parents=True,exist_ok=False)
    data=[canonical(plan),raw,canonical(before),canonical(after),canonical(context),canonical(report)]
    for f,b in zip(ARTIFACTS,data):
        (directory/f).write_bytes(b)
    (directory/'manifest.json').write_bytes(canonical({'schema':'ailee-live-evidence-manifest-v1',
        'sha256':{f:hashlib.sha256(b).hexdigest() for f,b in zip(ARTIFACTS,data)}}))
    return verify(directory)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    c=sub.add_parser('capture');c.add_argument('--plan',type=Path,required=True)
    c.add_argument('--out',type=Path,required=True);c.add_argument('--wrangler',default='wrangler')
    v=sub.add_parser('verify');v.add_argument('directory',type=Path)
    a=p.parse_args()
    try:
        result=capture(a.plan,a.out,a.wrangler) if a.action=='capture' else verify(a.directory)
        print(json.dumps(result,indent=2,allow_nan=False))
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:
        print('EVIDENCE_REJECTED:',str(e),file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':
    sys.exit(main())
