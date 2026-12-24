"""Independent Phase 40B verification against declarative fixtures and raw observations."""
import argparse
import copy
import itertools
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from evidence_export import decode, validate_record, expected_transition, require

HERE=Path(__file__).resolve().parent
BOUNDARY={'authority':False,'settlement':False,'node_validated':False,'verified_execution':False}

def source_expected(p):
    if p['kind']!='block':
        return p['expected_error'],p['expected_requests'],None
    b=p['block']
    return 'OK',2,{'hash':b['id'],'height':b['height'],'previous_hash':b['previousblockhash'],'block_timestamp_s':b['timestamp']}

def validate(spec,evidence):
    require(spec['schema']=='ailee-live-fault-lab-spec-v1' and spec['scope']=='SYNTHETIC_OFFLINE_OBSERVER_FAULTS_ONLY',
            'wrong spec scope')
    require(evidence['schema']=='ailee-live-fault-lab-evidence-v1' and evidence['scope']==spec['scope'],'wrong evidence scope')
    require(spec['slot_steps']==[1,2] and len(spec['profiles'])==12,'altered finite campaign scope')
    profiles={x['id']:x for x in spec['profiles']};require(len(profiles)==12,'duplicate profile')
    cases=evidence['cases'];S=spec['baseline_slot_ms'];offset=spec['scheduler_offset_ms'];I=300000
    baseline=validate_record(evidence['baseline_record'],S,S+offset+10)
    require(baseline['trigger_scheduled_at_ms']==S+offset and baseline['agreement']=='TWO_SOURCES_AGREE'
            and baseline['transition']=='NO_COMPARABLE_PREVIOUS'
            and all(x['block']==source_expected(profiles['same_tip'])[2] for x in baseline['reports']),
            'invalid baseline')
    grid=list(itertools.product(spec['slot_steps'],profiles,profiles));require(len(cases)==len(grid),'incomplete case grid')
    tally={'agreement':{},'transition':{},'provider_outcomes':{},'case_count':0}
    for case,(steps,a,b) in zip(cases,grid):
        cid=f'{steps}:{a}:{b}';require(case['case_id']==cid and case['profiles']==[a,b] and case['slot_steps']==steps,'missing or misordered case')
        slot=S+steps*I;record=validate_record(case['record'],slot,slot+offset+10)
        require(record['trigger_scheduled_at_ms']==slot+offset and record['started_at_ms']==slot+offset+10,
                'invalid fixture clock')
        ref=[source_expected(profiles[x]) for x in (a,b)]
        for actual,(status,_,block) in zip(record['reports'],ref):
            require((actual['ok'] and status=='OK' and actual['block']==block)
                    or (not actual['ok'] and actual['error']==status and block is None),'provider fixture mismatch')
        successes=[x[0]=='OK' for x in ref]
        agreement=('TWO_SOURCES_AGREE' if ref[0][2]==ref[1][2] else 'SOURCE_DISAGREEMENT') if all(successes) else 'ONE_SOURCE_ONLY' if any(successes) else 'UNAVAILABLE'
        transition=expected_transition(baseline,record)
        table_transition=(profiles[a]['expected_transition'] if steps==1 else 'NO_COMPARABLE_PREVIOUS') if agreement=='TWO_SOURCES_AGREE' else 'UNCLASSIFIED'
        require(transition==table_transition==record['transition'] and agreement==record['agreement'],'false temporal classification')
        expected={'agreement':agreement,'transition':transition,'provider_outcomes':[x[0] for x in ref],
                  'requests':[x[1] for x in ref]}
        require(case['expected']==expected and case['observed']==expected,'unexpected measurement/outcome')
        require(case['storage_outcome']=='STORED' and case['duplicate_outcome']=='DUPLICATE_OR_SUPERSEDED'
                and case['stable_record'] is True and case['stored_rows']==2
                and set(case['boundary_flags'])==set(BOUNDARY) and all(case['boundary_flags'][k] is False for k in BOUNDARY)
                and case['passed'] is True,'storage or authority invariant failed')
        for k,val in [('agreement',agreement),('transition',transition)]+[('provider_outcomes',x[0]) for x in ref]:
            tally[k][val]=tally[k].get(val,0)+1
        tally['case_count']+=1
    require(evidence['counts']=={'cases':len(grid),'passed':len(grid),'discrepancies':0},'false aggregate counts')
    recovery=evidence['recovery_sequence'];planned=spec['recovery_sequence']
    require(len(recovery)==len(planned)==8,'missing recovery sequence')
    prev=None
    for item,entry in zip(planned,recovery):
        require(entry['step']==item['step'] and entry['profiles']==item['profiles'],'wrong recovery slot')
        slot=S+item['step']*I
        r=validate_record(entry['record'],slot,slot+offset+10)
        expected_requests=[]
        for source,pid in zip(r['reports'],item['profiles']):
            status,requests,block=source_expected(profiles[pid]);expected_requests.append(requests)
            require((source['ok'] and status=='OK' and source['block']==block) or
                    (not source['ok'] and source['error']==status and block is None),'recovery provider mismatch')
        require(r['agreement']==item['agreement'] and r['transition']==item['transition']==expected_transition(prev,r)
                and entry['storage_outcome']=='STORED' and entry['requests']==expected_requests,'false recovery sequence')
        prev=r
    require(evidence['recovery_rejections']=={'duplicate_old':'DUPLICATE_OR_SUPERSEDED','stale':'REJECTED_SCHEDULE',
             'future':'REJECTED_SCHEDULE','rows_before':8,'rows_after':8,'source_requests':[0,0]},'failed recovery rejection')
    require(evidence['within_age_missing_bucket_rejection']=={'outcome':'DUPLICATE_OR_SUPERSEDED','requests':[0,0],
             'stored_slots':[S+2*I,S]},'late synthetic backfill not excluded')
    tally['recovery_sequence_records']=len(recovery)
    tally['recovery_rejection_cases']=4
    return tally

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--evidence',type=Path,default=HERE/'fault-evidence.json');a=p.parse_args()
    spec=decode((HERE/'scenario-spec.json').read_bytes());evidence=decode(a.evidence.read_bytes())
    result=validate(spec,evidence)
    # Independent negative controls: do not merely accept a claimed pass or totals.
    mutations=[]
    for change in ('missing_case','false_success','false_time','false_transition','false_authority','false_total','false_provider','false_backfill','false_recovery'):
        mutant=copy.deepcopy(evidence)
        case=mutant['cases'][0]
        if change=='missing_case':mutant['cases'].pop()
        elif change=='false_success':case['duplicate_outcome']='STORED'
        elif change=='false_time':case['record']['trigger_scheduled_at_ms']-=60000
        elif change=='false_transition':case['record']['transition']='POSSIBLE_REORGANIZATION'
        elif change=='false_authority':case['boundary_flags']['settlement']=True
        elif change=='false_total':mutant['counts']['passed']-=1
        elif change=='false_provider':case['record']['reports'][0]['block']['hash']='1'*64
        elif change=='false_backfill':mutant['within_age_missing_bucket_rejection']['stored_slots'].insert(1,spec['baseline_slot_ms']+300000)
        elif change=='false_recovery':mutant['recovery_sequence'][4]['record']['transition']='REPORTED_DIRECT_EXTENSION'
        try:validate(spec,mutant)
        except ValueError:mutations.append(change)
        else:raise ValueError('negative control accepted: '+change)
    print(json.dumps({'scope':evidence['scope'],'independent_replay':result,'rejected_mutations':mutations},indent=2,sort_keys=True))

if __name__=='__main__':main()
