"""Independent subprocess differential gate. Only synthetic, public artifacts are retained."""
import argparse
from dataclasses import asdict, replace
import json
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time

from pilots.mainnet import administration as ad, chain_view as cv
from . import archive_vectors, lab, vectors, interchange as i, model as m
from . import peer_transport as peer


def split(blob):
    fields = []
    buf = blob[len(i.MAGIC):]
    while buf:
        n = int.from_bytes(buf[:4], "big")
        fields.append(buf[4:n+4])
        buf = buf[n+4:]
    return fields


def pack(fields):
    return i.MAGIC + b"".join(len(f).to_bytes(4, "big")+f for f in fields)


def malformed(plan, pins, blob):
    fields = split(blob)
    def change(j, data):
        return pack(fields[:j]+[data]+fields[j+1:])
    for j, role in enumerate(("policy","commitment","review")):
        yield "wrong-"+role, plan, pins[:j]+("ea"*32,)+pins[j+1:], blob
    for name, raw in {
        "length": i.MAGIC+b"\xff"*4+blob, "missing": pack(fields[:-1]),
        "order": pack(fields[:2]+fields[6:10]+fields[2:6]+fields[10:]),
        "double": pack(fields[:6]+fields[2:6]+fields[10:]),
        "mixed": change(1, fields[1].replace(b"simulation", b"mainnet")),
        "version": blob.replace(i.MAGIC, i.MAGIC[:-1]+b"\x02"),
        "unsigned-proof-index": change(5, fields[5].replace(b'"index":0', b'"index":false')),
        "swapped-proof": change(5, fields[9]),
        "siblings": change(5, cv.canonical(dict(json.loads(fields[5]), siblings=[]))),
        "duplicate-key": change(0,b'{"terms":{},'+fields[0][1:]),
        "whitespace": change(1,b" "+fields[1]), "trailing":blob+b"x",
        "long":change(0,b"x"*8193), "zero":change(4,b""),
        "depth":change(0,b"["*500+b"]"*500), "non-ascii":change(0,b"\xff"),
        "escaped":change(4,fields[4].replace(b'"member"', b'"\\u006dember"')),
    }.items():
        yield name, plan, pins, raw
    for j, label in ((0,"consent"),(4,"offer")):
        obj = json.loads(fields[j])
        sig = obj["signature"] if j else obj["approvals"][0]
        high = sig[:64]+f"{ad.ORDER-int(sig[64:],16):064x}"
        for name, value in [("high", high), ("zero", "0"*128), ("short",sig[:-2]),
                            ("other-key",json.loads(fields[8])["signature"])]:
            yield name+"-"+label, plan, pins, change(j,fields[j].replace(sig.encode(),value.encode()))
    for key, value in [("member","A"),("key","02"+"f"*64),("sequence",False),
                       ("previous","d"*64),("max_rate",2**64),("key",plan.roster[1].key)]:
        p = replace(plan,roster=(replace(plan.roster[0],**{key:value}),*plan.roster[1:]))
        yield "plan-"+key+("-duplicate" if value==plan.roster[1].key else ""), p, (
            m.digest("policy",asdict(p)),*pins[1:]), blob


def cpu():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((r.ru_utime+r.ru_stime)*1e9)


def run(cmd):
    before = cpu()
    start = time.perf_counter_ns()
    p = subprocess.run(cmd, env={"PATH":""},capture_output=True,timeout=15)
    elapsed = time.perf_counter_ns()-start
    return dict(code=p.returncode,wall_ns=elapsed,cpu_ns=cpu()-before,
                result=json.loads(p.stdout) if p.stdout else None,error=p.stderr.decode())


def compare(root, binary, name, plan, pins, blob, ok):
    dest = root/name
    dest.mkdir()
    raw = cv.canonical(asdict(plan))
    (dest/"plan.json").write_bytes(raw)
    (dest/"package.bin").write_bytes(blob)
    (dest/"pins.json").write_bytes(cv.canonical(dict(policy=pins[0],commitment=pins[1],
                                                    review=pins[2],package=cv.sha(blob))))
    args = ["--plan",dest/"plan.json","--package",dest/"package.bin","--policy-pin",pins[0],
            "--commitment-pin",pins[1],"--review-pin",pins[2]]
    py = run([sys.executable,"-B","-m","research.collective.interchange",*args])
    rs = run([binary,"verify-collective-package",*args,"--package-pin",cv.sha(blob)])
    record = dict(name=name,expected=ok,python=py,rust=rs,package_bytes=len(blob),plan_bytes=len(raw))
    if ok:
        record["proof_bytes"] = sum(len(f) for f in split(blob)[5::4])
    print(cv.canonical(record).decode(), flush=True)
    cv.require(py["code"] == rs["code"] == (0 if ok else 1)
               and cv.canonical(py["result"]) == cv.canonical(rs["result"])
               and (rs["result"] is not None) == ok and "panicked" not in rs["error"]
               and "Traceback" not in py["error"], name)
    return rs["result"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary",type=Path)
    parser.add_argument("dest",type=Path)
    parser.add_argument("runs",type=Path,nargs="+")
    a = parser.parse_args()
    root = a.dest.resolve()
    root.mkdir()
    for j, file in enumerate(a.runs,1):
        for p, pins, blob in archive_vectors.archived(file):
            compare(root,a.binary,f"archive-{j}-{len(p.roster)}",p,pins,blob,True)
    with tempfile.TemporaryDirectory() as td:
        folder = Path(td).resolve()
        case = lab.cohort(folder,4)
        slot = folder/"slot"
        slot.mkdir(mode=0o700)
        t = lab.consent(case,slot)[0]
        for rate in (1,2001,20000):
            p,pins,blob = vectors.issue(case,replace(t,rate=rate,ceiling=5000))
            r = compare(root,a.binary,f"fresh-{rate}",p,pins,blob,True)
            total = (234*rate+999)//1000
            cv.require(r["modeled_total_sat"] == total and list(r["modeled_shares_sat"].values())
                       == [total//4+(j < total%4) for j in range(4)], "rounding")
        for attack in vectors.NATIVE+vectors.SIGNED:
            compare(root,a.binary,"signed-"+attack,*vectors.issue(case,t,attack),False)
        for attack,q,expected,data in malformed(p,pins,blob):
            compare(root,a.binary,"invalid-"+attack,q,expected,data,False)
        # Separate process replays the exact immutable file delivered over a real loopback socket.
        from concurrent.futures import ThreadPoolExecutor
        from .test_peer_transport import configs, credentials
        server,client = configs(credentials(folder),"b")
        retained = folder/"received"
        with peer.listener() as sock,ThreadPoolExecutor(max_workers=1) as pool:
            f = pool.submit(peer.serve_one,sock,server,p,*pins,cv.sha(blob),blob)
            proof = peer.fetch(sock.getsockname()[1],client,p,*pins,cv.sha(blob),retain=retained)
            cv.require(f.result() and proof["package_retained"],"TLS")
        directory = root/"fresh-20000"
        args = [a.binary,"verify-collective-package","--plan",directory/"plan.json","--package",retained,
                "--package-pin",cv.sha(blob),"--policy-pin",pins[0],"--commitment-pin",pins[1],"--review-pin",pins[2]]
        out = run(args)
        cv.require(out["code"]==0 and out["result"]==r and retained.read_bytes()==blob,"retained file")
        (root/"tls.json").write_bytes(cv.canonical(dict(receipt=proof,rust=out)))


if __name__ == "__main__":
    main()
