"""Verify every exported theorem's kernel dependency set, not just the build."""
import json
from pathlib import Path
import re
import subprocess
HERE=Path(__file__).resolve().parent
names=[]
for p in sorted((HERE/'Ailee41E').glob('*.lean')):
    text=p.read_text()
    if re.search(r'\b(sorry|admit)\b',re.sub(r'/--.*?-/', '', text, flags=re.S)):
        raise SystemExit('unproved declaration or admit token: '+p.name)
    names.extend(re.findall(r'^theorem (\w+)',text,re.M))
if len(names)!=len(set(names)):raise SystemExit('duplicate theorem names')
expected='import Ailee41E\n'+''.join('#print axioms Ailee41E.'+n+'\n' for n in names)
if (HERE/'AxiomAudit.lean').read_text()!=expected:raise SystemExit('axiom audit inventory differs')
p=subprocess.run(['lake','env','lean','AxiomAudit.lean'],cwd=HERE,capture_output=True,text=True,check=True)
rows={}
for line in p.stdout.splitlines():
    m=re.fullmatch(r"'Ailee41E\.(\w+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms|has no axioms)",line)
    if not m:raise SystemExit('unrecognized axiom output: '+line)
    a=[s.strip() for s in (m[2] or '').split(',') if s.strip()]
    if not set(a)<= {'propext','Classical.choice','Quot.sound'}:raise SystemExit('unapproved axiom: '+line)
    rows[m[1]]=a
if set(rows)!=set(names):raise SystemExit('missing axiom report')
print(json.dumps(dict(theorems=len(rows),axioms=rows),sort_keys=True,separators=(',',':')))
