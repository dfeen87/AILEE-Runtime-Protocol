"""Isolated synthetic review only. Each role uses a separate process on one computer."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ap = argparse.ArgumentParser()
ap.add_argument("--publisher-verifier", type=Path)
ap.add_argument("kit", type=Path)
ap.add_argument("directory", type=Path)
ap.add_argument("output", type=Path)
ap.add_argument("mode", choices=["desktop", "mobile", "custom", "setup"])
args = ap.parse_args()
assert __debug__
os.umask(0o077)
kit, directory, out = (p.resolve() for p in (args.kit, args.directory, args.output))
out.mkdir(exist_ok=True, parents=True)
sys.path.insert(0, str(kit / "pilot/tests"))
import pilot_process as pp
sys.path.insert(0, str(directory / "scripts"))
import build_directory as builder
cli = kit / "bin/ailee-verify"
op, cu = "operator", "customer"


def listing(folder, drivers):
    home, identity, ad = folder/"home", folder/"signing", folder/"listing.json"
    home.mkdir()
    env = dict(os.environ, HOME=str(home))
    env.pop("AILEE_HOME", None)
    answers = f"7\n1\n2\n{identity}\ntrial\n2\ncreate\n1\n1\n{drivers}\n1\n3\n{ad}\nexport\n0\n"
    run = subprocess.run([cli, "dashboard"], cwd=folder, env=env, input=answers.encode(), capture_output=True, check=True)
    assert b"FREE" in run.stdout and b"positive whole number" not in run.stdout and ad.is_file(), run.stdout[-1500:]
    assert not (home/".ailee-terminal").exists()
    doc = json.loads(ad.read_bytes())
    assert all(o["quote_sat"] == 0 for o in doc["body"]["listing"]["entry"]["offers"])
    key = json.loads(subprocess.check_output([cli, "operator-status"], env=dict(env,AILEE_HOME=str(identity))))["operator_public_key"]
    assert key == doc["body"]["issuer_key"]
    root = folder/"publisher"
    (root/"listings").mkdir(parents=True)
    for name in ("index.html", "status.js", ".nojekyll"):
        shutil.copyfile(directory/name, root/name)
    shutil.copyfile(ad,root/"listings/free.json")
    shutil.copyfile(directory/"tests/fixtures/provider.json",root/"listings/historical.json")
    site = out/(args.mode+"-directory")
    result = builder.build(root, site, args.publisher_verifier.resolve() if args.publisher_verifier else cli, int(time.time()), "0"*40)
    assert result["active_provider_listings"] == 1 and result["expired_or_opted_out"] == 1
    feed = site/"issuers"/(key+".json")
    assert json.loads(feed.read_bytes()) == [doc]
    print("PASS free dashboard export with no configuration save, real directory builder, prior listing authenticated and expired")
    return identity, ad, key, feed


def signature_checks(p, key, feed):
    setup = json.loads((p.root/op/"endpoint/setup.json").read_bytes())["body"]
    intro = setup["introduction"]
    signature = intro.pop("endorsement")
    path = p.root/"intro.json"
    path.write_text(json.dumps(intro))
    cmd = [cli, "service","pair-listing","--introduction",path,"--signature",signature,"--provider"]
    def check(k, f):
        return subprocess.run([*cmd, k, "--feed", f],capture_output=True).returncode
    assert not check(key, feed)
    assert check("a"*64, feed) and check(key, directory/"feed.json")
    for alt in [dict(until=int(time.time())-1),dict(session="a"*64),
                dict(operator=dict(intro["operator"],service="1"*64))]:
        path.write_text(json.dumps(dict(intro,**alt)))
        assert check(key,feed)
    print("PASS wrong key, wrong issuer feed, expired introduction, changed session and changed service key refused")


def custom_input(folder):
    target = folder/"inputs"
    files = target/"evidence"
    files.mkdir(parents=True)
    shutil.copyfile(kit/"pilot/fixtures/reuse/snapshot",files/"snapshot")
    m = json.loads((kit/"pilot/catalog.json").read_bytes())["reuse"]["manifest"]
    m["pins"]["chunk"] = "8192"
    receipt = subprocess.check_output([cli,"compute-web","--snapshot",files/"snapshot",
        "--chunk-bytes","8192","--expected-sha256",m["pins"]["body"]])
    (files/"receipt").write_bytes(receipt)
    m["files"]["receipt"] = hashlib.sha256(receipt).hexdigest()
    pp.dump(target/"manifest.json",m)
    return target


def customer_start(port, provider):
    sys.path.insert(0, str(kit/"pilot"))
    from customer_start import select
    def open_tab(url):
        subprocess.run(["node",Path(__file__).with_name("customer_start.cjs")],
                       input=json.dumps(dict(url=url,key=provider,folder=str(out))).encode(),
                       timeout=45,check=True)
        return True
    assert select(port,open_tab) == (port,provider,False)
    print("PASS local Calintio form, explicit private selection, public option disclosure and no other origin")


with tempfile.TemporaryDirectory() as raw:
    folder = Path(raw).resolve()
    identity, ad, key, feed = listing(folder, "reuse" if args.mode=="custom" else "web,history,custody,reuse,collective")
    original = {f.name:f.read_bytes() for f in identity.iterdir() if f.is_file()}
    if args.mode == "setup":
        customer_start(18787,key)
        sys.exit()
    custom = custom_input(folder) if args.mode=="custom" else None
    original_trial = pp.trial
    old_launch = pp.Pilot.launch
    old_ready = pp.Pilot.ready
    def ready(self, role, proc):
        if role==op and custom and not hasattr(self,"started"):
            self.started = True
            pp.read(proc,"Operator ready")
            live = json.loads((self.root/role/".pilot-session").read_bytes())
            self.links[role] = "http://127.0.0.1:"+str(live["port"])+"/#"+live["token"]
        else:
            old_ready(self,role,proc)

    def launch(self, role, resume=False):
        if resume:
            return old_launch(self, role, resume)
        port = self.forward.remote if role == op else self.forward.server_address[1]
        cmd = [kit/"ailee-verify", "pilot", role, "--port", str(port), "--case", self.root/role, "--no-open"]
        if role == op:
            if custom:
                cmd = [kit/"ailee-verify","serve","--port",str(port),"--case",self.root/role]
            else:
                cmd += ["--listing", ad, "--identity", identity]
        elif args.mode=="desktop":
            # Inject only the browser opener in this disposable customer process.
            # Pipe the ephemeral link to the headless test browser and never log it.
            helper = ("import sys,runpy,webbrowser; sys.path.insert(0,sys.argv.pop(1)); "
                      "webbrowser.open_new_tab=lambda url: print('Browser '+url,flush=True) or True; "
                      "runpy.run_module('connect',run_name='__main__')")
            cmd = [sys.executable,"-EB","-c",helper,kit/"pilot",*cmd[2:],"--calintio"]
        else:
            cmd += ["--provider", key,"--feed",feed]
            if custom:
                cmd += ["--input",custom]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,bufsize=0)
        self.proc[role] = proc
        if role == op:
            if custom:
                pp.read(proc,"Start  |")
                proc.stdin.write(f"4\n{ad}\n{identity}\n".encode())
            pp.read(proc,"Type LINK")
            proc.stdin.write(b"LINK\n")
        elif args.mode=="desktop":
            url=pp.read(proc,"Browser ")
            subprocess.run(["node",Path(__file__).with_name("customer_start.cjs")],
                input=json.dumps(dict(url=url,key=key,folder=str(out))).encode(),timeout=35,check=True)
            print("PASS live private route chosen through Calintio before pairing")
        return proc

    @contextmanager
    def linked():
        with original_trial() as p:
            signature_checks(p,key,feed)
            for role in (op,cu):
                state = p.ctl(role,"status")
                assert state["directory"]["provider"]==key
                assert state["directory"]["source"]==("private listing" if role==op or args.mode=="desktop" else "saved issuer feed")
                assert not state["offer"] and not state.get("attempts")
            print("PASS private introduction matched the operator test pin before any request. Customer source:",state["directory"]["source"])
            yield p

    with patch.object(pp.Pilot,"launch",launch),patch.object(pp.Pilot,"ready",ready),patch.object(pp,"trial",linked):
        if not custom:
            pp.browser(out,args.mode=="mobile")
        else:
            with linked() as p:
                limits = ("--jobs","1","--budget","150000","--limit","125000")
                p.do(op,"enable","--driver","web",*limits,refuse=True)
                p.do(op,"enable","--driver","reuse",*limits)
                s = p.until(cu,"available")
                assert list(s["choices"]) == ["reuse"] and not s["choices"]["reuse"]["example"]
                p.do(cu,"request","--driver","reuse")
                job = p.until(op,"review")
                initial=p.ctl(cu,"status")
                assert initial["request"]==job["request"] and initial["stage"]=="requested"
                dest=out/"custom"
                dest.mkdir()
                pp.dump(dest/"pins.json",initial["pins"])
                pp.dump(dest/"request.json",dict(request=initial["request"],source="customer status before acceptance"))
                p.do(cu,"release",refuse=True)
                p.do(op,"run",refuse=True)
                assert not p.ctl(op,"status")["attempts"]
                p.do(op,"accept")
                p.until(cu,"accepted")
                p.forward.online=False
                p.do(cu,"release",refuse=True)
                p.forward.online=True
                p.do(cu,"release")
                ready=p.until(op,"ready")
                assert not ready["attempts"]
                p.stop(op,True)
                p.launch(op,True)
                assert p.until(op,"ready")["request"]==job["request"]
                p.do(op,"run")
                end=p.until(cu,"verified")
                assert end["result"]["locally_replayed"]
                p.do(op,"run",snapshot=ready,refuse=True)
                a,b=[p.ctl(role,"compare") for role in (op,cu)]
                assert len(a["receipts"])==1 and a["set_sha256"]==b["set_sha256"]
                pin=end["request"]
                assert initial["request"]==pin and initial["pins"]==end["pins"]
                pp.dump(dest/"comparison.json",[a,b])
                receipt=p.ctl(cu,"receipt","--request",pin)
                assert receipt == p.ctl(op,"receipt","--request",pin)
                pp.dump(dest/"reuse.receipt.json",receipt)
                report=p.ctl(cu,"report","--request",pin,json_output=False)
                (dest/"reuse.report.json").write_bytes(report)
                shutil.copytree(custom,dest/"inputs")
                p.close()
                pp.dump(dest/"resources.json",p.measure())
            cmd=[sys.executable,"-B",kit/"pilot/free_protocol.py",dest/"reuse.receipt.json",
                 dest/"inputs/evidence","--request",pin,"--report-format","json"]
            for k,v in end["pins"].items():
                cmd+=["--"+k,v]
            assert subprocess.check_output(cmd,env={"HOME":str(folder),"PATH":""},cwd=folder)==report
            print("PASS fresh 8192-byte computation profile, custom input, separate approvals, offline release blocked, restart, duplicate refusal, matching receipt sets, detached byte-identical replay")
    assert all((identity/n).read_bytes()==v for n,v in original.items())
    print("PASS signing identity files unchanged")
