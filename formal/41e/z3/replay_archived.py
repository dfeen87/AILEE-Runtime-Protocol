"""Read the retained SMT-LIB2 files and independently check all recorded verdicts."""
import json
from pathlib import Path
import z3
HERE=Path(__file__).resolve().parent
expected=json.loads((HERE/'independent-results.json').read_text())
if z3.get_version_string()!=expected['z3']:raise ValueError('solver version')
files={p.stem:p for p in (HERE/'smt2_artifacts').glob('*.smt2')}
if set(files)!=set(expected['checks']):raise ValueError('SMT artifact inventory mismatch')
for name,path in sorted(files.items()):
    solver=z3.Solver();solver.set(timeout=20000);solver.add(z3.parse_smt2_file(str(path)))
    if str(solver.check())!=expected['checks'][name]:raise ValueError(name+' archive replay failed')
print('SMT-LIB2 archive checks:',len(files))
