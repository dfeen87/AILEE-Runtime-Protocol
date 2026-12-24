"""Independent Z3 5.5.0 arithmetic, structural and bounded state projection.

Lean proofs never call this solver. SMT models are falsification evidence,
not kernel proof terms. Raw countermodels vary; compare normalized outcomes.
"""
from pathlib import Path
import argparse
import json
import z3 as z
HERE=Path(__file__).resolve().parent
ART=HERE/'smt2_artifacts'
def need(b,m):
    if not b:raise ValueError(m)
def raw(x):return json.dumps(x,sort_keys=True,separators=(',',':'))+'\n'
def check(name,solver,expect,archive,results,trace=None):
    solver.set(timeout=20000)
    actual=str(solver.check());need(actual==expect,name+': '+actual)
    results[name]=actual
    if archive:
        ART.mkdir(exist_ok=True)
        (ART/(name+'.smt2')).write_text(solver.to_smt2())
        if actual=='sat' and trace:
            (ART/(name+'.model.json')).write_text(raw(trace(solver.model())))
def uniform(n,c,l,q):return z.And(q>0,q<=n,c<q,n+c<2*q,q+l<=n)
def arithmetic(archive,results):
    n,C,L,q=z.Ints('n C L q')
    nonneg=z.And(n>=0,C>=0,L>=0)
    s=z.Solver();s.add(nonneg,uniform(n,C,L,q),C+2*L>=n)
    check('uniform_necessity',s,'unsat',archive,results)
    s=z.Solver();s.add(nonneg,C+2*L<n,z.Not(uniform(n,C,L,n-L)))
    check('uniform_constructive_sufficiency',s,'unsat',archive,results)
    s=z.Solver();s.add(uniform(8,2,2,q),uniform(8,0,3,q))
    check('n8_no_common_threshold',s,'unsat',archive,results)
    for c,f,qq in [(2,0,6),(0,3,5)]:
        s=z.Solver();s.add(uniform(8,c,c+f,qq))
        check('n8_pointwise_'+str(c)+'_'+str(f),s,'sat',archive,results)
    # Explicit conjunctive selected-root model. A witness's failure is
    # activated iff its marked dependency rule sees every required root.
    for n,budget in [(8,2),(12,3),(16,4)]:
        a=[z.Bool(f'a{n}_{i}') for i in range(n)]
        roots=[z.Bool(f'root{n}_{j}') for j in range(budget)]
        active=[z.And(x,*roots) for x in a]
        c=z.Sum([z.If(x,1,0) for x in active]);threshold=(n+2)//3
        s=z.Solver();s.add(z.Not(z.And(*roots)),c>0)
        check(f'conjunctive_{n}_{budget}_proper_subset',s,'unsat',archive,results)
        s=z.Solver();s.add(*roots,3*c>=n,c<threshold)
        check(f'conjunctive_{n}_{budget}_lower_bound',s,'unsat',archive,results)
        s=z.Solver();s.add(*roots,3*c>=n,c==threshold)
        check(f'conjunctive_{n}_{budget}_minimal_witness',s,'sat',archive,results,
              lambda m:{'n':n,'required_roots':budget,'activated_witnesses':[i for i,x in enumerate(a) if z.is_true(m.eval(x,model_completion=True))],'proper_subsets_activate':0,'joint_minimum':threshold})
    # Independent finite symbolic D02: arbitrary relation matrix and arbitrary
    # F,A,T,X; a relation may already denote transitive reachability.
    for n in (8,12,16):
        R=[[z.Bool(f'r{n}_{i}_{j}') for j in range(n)] for i in range(n)]
        F,A,T,X=([z.Bool(f'{label}{n}_{i}') for i in range(n)] for label in ('F','A','T','X'))
        admissible=z.And(*[z.Implies(X[j],z.And(A[j],z.Not(F[j]))) for j in range(n)])
        old=[z.Or(*[z.And(R[i][j],F[j]) for j in range(n)]) for i in range(n)]
        union=[z.Or(*[z.And(R[i][j],z.Or(F[j],X[j])) for j in range(n)]) for i in range(n)]
        hits=[z.Or(*[z.And(X[j],R[i][j],A[j],z.Not(F[j])) for j in range(n)]) for i in range(n)]
        cut=z.And(admissible,*[z.Implies(T[i],union[i]) for i in range(n)])
        hit=z.And(admissible,*[z.Implies(z.And(T[i],z.Not(old[i])),hits[i]) for i in range(n)])
        s=z.Solver();s.add(z.Xor(cut,hit));check(f'd02_symbolic_cut_hit_{n}',s,'unsat',archive,results)
    # D14 exact joint support counterexample, independent of Lean's lists.
    outcomes=[(0,0),(0,1),(1,0),(1,1)]
    ja,jb=([z.Bool(f'{name}_{i}') for i in range(4)] for name in ('ja','jb'))
    s=z.Solver();s.add(z.Or(*ja),z.Or(*jb))
    for dim in (0,1):
        for bit in (0,1):
            s.add(z.Or(*[ja[i] for i,o in enumerate(outcomes) if o[dim]==bit])==
                  z.Or(*[jb[i] for i,o in enumerate(outcomes) if o[dim]==bit]))
    s.add(z.Not(ja[0]),jb[0])
    check('d14_equal_marginal_different_parallel',s,'sat',archive,results,lambda m:{'A':[list(o) for i,o in enumerate(outcomes) if z.is_true(m.eval(ja[i],model_completion=True))],'B':[list(o) for i,o in enumerate(outcomes) if z.is_true(m.eval(jb[i],model_completion=True))]})
    # CORC D05 randomized minimax arithmetic, separately from deterministic
    # Lean observation-class safety theorem.
    prob=z.Real('p_accept_common_observation');s=z.Solver();s.add(prob>=0,prob<=1,prob<z.Q(1,2),1-prob<z.Q(1,2))
    check('d05_minimax_lower_bound',s,'unsat',archive,results)
    s=z.Solver();s.add(prob==z.Q(1,2),prob==1-prob);check('d05_minimax_attained',s,'sat',archive,results)
    x,y,w=z.Ints('x y w')
    s=z.Solver();s.add(x>=0,x<4,y>=0,y<4,w==4*x+y,y!=(x+1)%4)
    check('d08_relation_not_semantics',s,'sat',archive,results,lambda m:{k:str(m.eval(v)) for k,v in [('x',x),('y',y),('w',w)]})
    t0,t1,d,t=z.Ints('t0 t1 d t')
    s=z.Solver();s.add(t0>=0,t0<d,t1>t0,t>=d,t<t1+(d-t0))
    check('d06_stale_relative_timer',s,'sat',archive,results,lambda m:{k:str(m.eval(v)) for k,v in [('check',t0),('after_await',t1),('deadline',d),('effect',t)]})
    s=z.Solver();s.add(t<d,t>=d);check('d06_absolute_recheck',s,'unsat',archive,results)

# Two grants, five candidate abstract key IDs, finite horizon. This bounded
# projection uses the same grant stages, guards, epoch and lifecycle as Lean;
# the complete abstract append list is represented as a fixed horizon vector.
UNUSED,INTENT,ARMED,SUCCESS,FAIL,HOLD=range(6)
ACTIVE,PENDING,QUARANTINE,EXIT,READY=range(5)
ACTS=['consume','arm','success','failure','hold_pre','hold_active','begin_publish','publish','quarantine','crash','exit_auth','pop','rotate']
def state(t,k):
    p=f's{t}_'
    return dict(mode=z.Int(p+'mode'),epoch=z.Int(p+'epoch'),active=z.Int(p+'active'),
                pending=z.Int(p+'pending'),retired=[z.Bool(p+'ret'+str(i)) for i in range(5)],ever=z.Bool(p+'ever'),
                status=[z.Int(p+'status'+str(i)) for i in range(2)],ge=[z.Int(p+'ge'+str(i)) for i in range(2)],
                dispatch=[z.Int(p+'d'+str(i)) for i in range(2)],commit=[z.Int(p+'c'+str(i)) for i in range(2)],
                loglen=z.Int(p+'loglen'),log=[z.Int(p+'log'+str(i)) for i in range(k)])
def sel(xs,g):return z.If(g==0,xs[0],xs[1])
def init(s):
    return [s['mode']==ACTIVE,s['epoch']==7,s['active']==1,s['pending']==-1,z.Not(s['ever']),s['loglen']==0,
            *[z.Not(x) for x in s['retired']],*[x==UNUSED for x in s['status']],*[x==-1 for x in s['ge']],
            *[x==0 for x in s['dispatch']+s['commit']],*[x==-1 for x in s['log']]]
def bmc(k,mutant):
    ss=[state(i,k) for i in range(k+1)];solver=z.Solver();solver.add(*init(ss[0]));actions=[];bad=[]
    for i,(s,t) in enumerate(zip(ss,ss[1:])):
        a,g,key,now,deadline,checked=z.Ints(f'a{i} g{i} key{i} now{i} deadline{i} checked{i}')
        eligible,binding,native,roles,clean,output,rec,proof,cert,pub,atomic,intent,armed,receipt,rename,persist=z.Bools(f'eligible{i} binding{i} native{i} roles{i} clean{i} output{i} recovery{i} proof{i} certified{i} pub{i} atomic{i} intent{i} armed{i} receipt{i} rename{i} persist{i}')
        actions.append(a);solver.add(a>=0,a<len(ACTS),g>=0,g<=1,key>=0,key<5,now>=0,deadline>=0)
        gt=sel(s['status'],g);ge=sel(s['ge'],g)
        auth=z.And(s['mode']==ACTIVE,now<deadline,checked==s['epoch'],eligible)
        succGuard=z.And(auth,ge==s['epoch'],binding,native,roles,clean,output)
        fresh=z.And(key!=s['active'],key!=2,*[z.Implies(key==j,z.Not(s['retired'][j])) for j in range(5)])
        guards=[
          z.And(gt==UNUSED,auth),
          z.And(z.Or(gt==INTENT,gt==ARMED) if mutant=='cached_replay' else gt==INTENT,auth,ge==s['epoch']),
          z.And(s['mode']==ACTIVE,ge==s['epoch'],binding,native,roles,clean,output,gt==ARMED) if mutant=='stale_effect' else z.And(gt==ARMED,succGuard),
          gt==ARMED,gt==INTENT,gt==ARMED,
          s['mode']==ACTIVE,z.And(s['mode']==PENDING,pub),z.BoolVal(True),z.BoolVal(True),
          z.And(s['mode']==QUARANTINE,fresh,rec),z.And(s['mode']==EXIT,key==s['pending'],fresh,proof),z.And(s['mode']==READY,key==s['pending'],fresh,cert)]
        solver.add(*[z.Implies(a==j,h) for j,h in enumerate(guards)])
        solver.add(atomic,intent,armed,rename,persist)
        if mutant=='skip_receipt_durable':solver.add(z.Implies(a!=2,receipt))
        else:solver.add(receipt)
        target=z.If(a==0,INTENT,z.If(a==1,ARMED,z.If(a==2,SUCCESS,z.If(a==3,FAIL,HOLD))))
        for j in range(2):
            next_status=z.If(z.And(a<6,g==j),target,s['status'][j])
            if mutant=='rotation_resets_spent':next_status=z.If(z.And(a==12,s['status'][j]==HOLD),UNUSED,next_status)
            solver.add(t['status'][j]==next_status,
                t['ge'][j]==z.If(z.And(a==0,g==j),s['epoch'],s['ge'][j]),
                t['dispatch'][j]==s['dispatch'][j]+z.If(z.And(a==1,g==j),1,0),
                t['commit'][j]==s['commit'][j]+z.If(z.And(a==2,g==j),1,0))
            bad.extend([t['dispatch'][j]>1,t['commit'][j]>1,z.And(s['status'][j]!=UNUSED,t['status'][j]==UNUSED),
                        z.And(s['status'][j]==HOLD,t['status'][j]!=HOLD)])
        next_mode=z.If(a==6,PENDING,z.If(z.Or(a==7,a==12),ACTIVE,z.If(a==8,QUARANTINE,z.If(a==9,ACTIVE if mutant=='crash_unblocks' else QUARANTINE,z.If(a==10,EXIT,z.If(a==11,READY,s['mode']))))))
        solver.add(t['mode']==next_mode,t['epoch']==s['epoch']+z.If(a==12,1,0),t['active']==z.If(a==12,key,s['active']),
            t['pending']==z.If(a==10,key,z.If(z.Or(a==8,a==9,a==12),-1,s['pending'])),
            t['ever']==z.Or(s['ever'],a==8,a==9))
        for j in range(5):solver.add(t['retired'][j]==z.Or(s['retired'][j],z.And(a==12,s['active']==j)))
        solver.add(t['loglen']==z.If(a==12,0,s['loglen']+1) if mutant=='truncate_log' else t['loglen']==s['loglen']+1)
        for j in range(k):
            solver.add(t['log'][j]==z.If(s['loglen']==j,a*10+g,s['log'][j]))
            bad.append(z.And(j<s['loglen'],t['log'][j]!=s['log'][j]))
        bad.extend([t['loglen']<s['loglen'],z.And(s['ever'],z.Not(t['ever'])),
            z.And(a==2,z.Not(z.And(succGuard,receipt))),z.And(a==9,t['mode']!=QUARANTINE),
            z.And(s['mode']!=ACTIVE,z.Or(a==1,a==2)),z.And(s['mode']==QUARANTINE,t['mode']!=QUARANTINE,t['mode']!=EXIT)])
    solver.add(z.Or(bad))
    def trace(m):
        def val(x):return str(m.eval(x,model_completion=True))
        return {'actions':[ACTS[m.eval(a).as_long()] for a in actions],
          'states':[{k:([val(x) for x in v] if isinstance(v,list) else val(v)) for k,v in s.items() if k!='log'} for s in ss]}
    return solver,trace

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
    need(z.get_version_string()=='5.5.0','Z3 version pin')
    results={};arithmetic(not a.check,results)
    # Independent bounded verification, not substituted for Lean induction.
    for k in (12,16):
        s,tr=bmc(k,None);check(f'continuity_{k}_base',s,'unsat',not a.check,results,tr)
    for mutant in ('rotation_resets_spent','stale_effect','skip_receipt_durable','truncate_log','crash_unblocks','cached_replay'):
        s,tr=bmc(12,mutant);check('continuity_mutant_'+mutant,s,'sat',not a.check,results,tr)
    data=raw(dict(schema='ailee-41e-z3-independent-v1',z3=z.get_version_string(),continuity_grants=2,horizons=[12,16],checks=results))
    target=HERE/'independent-results.json'
    if a.check:need(target.read_text()==data,'normalized solver outcomes changed')
    else:target.write_text(data)
    print(data,end='')
if __name__=='__main__':main()
