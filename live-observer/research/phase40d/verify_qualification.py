"""Independent case table and release-evidence manifest reconciliation."""
import copy
import json
from pathlib import Path
import tempfile
from publication_lab import HERE,SCOPE,catalog,build_package,canonical,decode,read,require

def verdict(outcome,active,pending=False):
    return {'outcome':outcome,'active':active,'pending':pending}

def expected():
    table={
        'successful_promotion':verdict('PUBLISHED_VERIFIED','NEW'),
        'identical_replay_noop':verdict('NOOP_IDENTICAL','NEW'),
        'superseded_prior_rejected':verdict('REJECTED','NEW'),
        'prior_release_preserved':{'previous_verified':True},
    }
    for label in ('future_capture','stale_capture','changed_input_bytes','extra_file','rehashed_false_settlement','wrong_capture_pin','corrupted_stage'):
        table[label]=verdict('REJECTED','OLD')
    states={
        'before_stage':('OLD',False,'NO_PENDING_RELEASE','OLD'),
        'after_stage':('OLD',False,'NO_PENDING_RELEASE','OLD'),
        'after_journal':('BLOCKED',True,'RESTORED_PREVIOUS','OLD'),
        'after_switch':('BLOCKED',True,'RESTORED_PREVIOUS','OLD'),
        'after_verify':('BLOCKED',True,'RESTORED_PREVIOUS','OLD'),
        'after_commit':('NEW',False,'NO_PENDING_RELEASE','NEW')}
    for phase,(initial,pending,recovery,end) in states.items():
        table['process_exit_'+phase]={'child_exit':91,'interim':initial,'pending_at_exit':pending,
                                       'recovery':recovery,'final':end,'pending_after_recovery':False}
    for label in ('post_switch_corruption','postverify_failure_rollback'):
        table[label]=verdict('RESTORED_PREVIOUS','OLD')
    table['recovery_idempotent']={'outcome':'NO_PENDING_RELEASE','active':'OLD'}
    for label in ('rollback_failure_quarantines','corrupted_backup_retry_fails_closed','malformed_journal_quarantines'):
        table[label]=verdict('QUARANTINED','BLOCKED',True)
    table['exclusive_writer_and_reader_barrier']={'concurrent_writer':'REJECTED','concurrent_reader':'BLOCKED','after_unlock':'OLD'}
    table['verified_retry_after_recovery']=verdict('PUBLISHED_VERIFIED','NEW')
    return table

def verify_report(report,releases):
    require(isinstance(report,dict) and set(report)=={'schema','scope','source_releases','admission_time_ms','counts','cases','limitations'},
            'incorrect qualification inventory')
    require(report['schema']=='ailee-40d-publication-qualification-v1' and report['scope']==SCOPE,'incorrect qualification scope')
    require(canonical(report['source_releases'])==canonical(releases),'source release mismatch')
    require(report['admission_time_ms']==releases[1]['payload']['acquired_at_ms']+1000,'invalid admission clock')
    table=expected();cases=report['cases'];require(len(cases)==len(table)==25,'incomplete qualification')
    seen=set()
    for c in cases:
        require(set(c)=={'case','expected','observed','matched'} and c['case'] in table and c['case'] not in seen,'unexpected or duplicate case')
        seen.add(c['case']);ref=table[c['case']]
        require(canonical(c['observed'])==canonical(ref) and canonical(c['expected'])==canonical(ref) and c['matched'] is True,'case outcome fails independent reference')
    require(seen==set(table) and report['counts']=={'cases':25,'matched':25,'discrepancies':0},'false aggregate counts')
    require(report['limitations']==['Cooperative local readers and atomic same-filesystem pointer updates; not a distributed transaction.',
                    'Child process exits at explicit checkpoints; no claim about power failure or cloud rollback.',
                    'Trusted local catalog and nonmalicious filesystem except named injected faults; no producer authentication.',
                    'No live site, D1, authority, DNS, billing or deployment changes.'],'changed research scope')
    return len(seen)

def main():
    trusted=catalog()
    with tempfile.TemporaryDirectory(prefix='ailee-40d-independent-') as tmp:
        d=Path(tmp);releases=[build_package(d/str(i),i,trusted) for i in (1,2)]
        report=decode(read(HERE/'qualification.json'));cases=verify_report(report,releases)
        rejected=[]
        for name in ('remove_case','duplicate_case','claim_rollback_succeeded','claim_early_visibility','false_count','false_authority','alter_source_pin','alter_admission_clock','false_scope_limitations'):
            v=copy.deepcopy(report)
            if name=='remove_case':v['cases'].pop()
            elif name=='duplicate_case':v['cases'][1]=copy.deepcopy(v['cases'][0])
            elif name in ('claim_rollback_succeeded','claim_early_visibility'):
                target='rollback_failure_quarantines' if name=='claim_rollback_succeeded' else 'process_exit_after_switch'
                c=next(x for x in v['cases'] if x['case']==target)
                if name=='claim_rollback_succeeded':c['expected']['active']=c['observed']['active']='OLD'
                else:c['expected']['interim']=c['observed']['interim']='NEW'
            elif name=='false_count':v['counts']['matched']-=1
            elif name=='false_authority':v['source_releases'][1]['payload']['authority']=True
            elif name=='alter_source_pin':v['source_releases'][0]['payload']['capture_pin']='a'*64
            elif name=='alter_admission_clock':v['admission_time_ms']+=1
            elif name=='false_scope_limitations':v['limitations'][0]='Distributed atomicity proved.'
            try:verify_report(v,releases)
            except ValueError:rejected.append(name)
            else:raise AssertionError('negative control accepted: '+name)
        print(json.dumps({'scope':SCOPE,'independently_reconciled_cases':cases,'rejected_mutations':rejected},sort_keys=True,indent=2))

if __name__=='__main__':main()
