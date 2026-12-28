"""Gate B. Core signs only from newly generated, temporary regtest wallets."""
import concurrent.futures
import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
from economy import Lab, save, read, require

def race(fn):
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        results=list(pool.map(lambda _:fn(),range(2)))
    require(sorted(p.returncode for p in results)==[0,1],[(p.returncode,p.stderr) for p in results])
    return json.loads(next(p.stdout for p in results if p.returncode==0))

class Settlement(Lab):
    def sign(self, plan):
        processed=self.call("walletprocesspsbt",plan["psbt"],wallet="customer")
        require(processed["complete"],"not signed")
        raw=self.call("finalizepsbt",processed["psbt"])["hex"]
        require(self.call("decoderawtransaction",raw)["txid"]==plan["txid"],"txid")
        return raw

    def gate_b(self,output):
        r=self.root
        g=self.grant_path
        args=[g,*self.opts]
        def wallet(*a,**kw):
            return self.run("customer","wallet",*a,**kw)
        def policy(fee):
            wallet("policy","--max-fee-sat",fee,"--max-debit-sat",100000,"--max-rate",5,"--min-depth",2)
        def submit(plan,raw,*extra,**kw):
            path=r/plan["txid"]
            if not path.exists():
                path.write_text(raw)
            return wallet("submit",*args,*extra,"--signed",path,"--txid",plan["txid"],**kw)
        def balance(who="alice"):
            return self.run(who,"rewards","balance",offline=True)
        def claim(who,**kw):
            return self.run(who,"rewards","claim",*args,**kw)
        status=wallet("status")
        require(status["network"]=="regtest" and not status["control_proven"],status)
        wallet("register",self.addr["customer"][:-1]+"!",fail="bad address")
        self.run("local","service","init","local","--network","mainnet")
        self.run("local","wallet","register",self.addr["bob"],fail="wrong network")
        wallet("prove","AA==",fail="invalid wallet proof")
        require(balance()["net_sat"]==0,"premature income")
        claim("alice",fail="unanchored claim")
        policy(350)
        wallet("prepare",*args,fail="local fee ceiling")
        policy(1000)
        anchor=wallet("prepare",*args)
        require(anchor["fee_sat"]==400,"anchor fee")
        signed=self.sign(anchor)
        wrong=r/"bad"
        wrong.write_text(signed[:-12]+"ff"+signed[-10:])
        wallet("submit",*args,"--signed",wrong,"--txid",anchor["txid"],fail="wrong signature")
        submit(anchor,signed)
        submit(anchor,signed,fail="duplicate anchor")
        self.mine(1)
        claim("alice",fail="shallow claim")
        self.mine(1)
        claims=[race(lambda:claim("alice",raw=True)),claim("bob"),claim("carol")]
        self.checks.append("concurrent claims")
        claim("alice",fail="duplicate claim")
        require(balance()["pending_sat"]==38400 and balance()["confirmed_sat"]==0,"pending")
        bogus=copy.deepcopy(claims)
        bogus[0]["signature"]="00"*64
        wallet("prepare",*args,"--claims",save(r/"bogus",bogus),fail="unauthorized claim")
        extra=["--claims",save(r/"claims",claims)]
        payout=wallet("prepare",*args,*extra)
        require(payout["fee_sat"]==600 and payout["stage"]=="settlement",payout)
        raw=self.sign(payout)
        # A forwarding client kills the process after Core accepts but before the acknowledgement.
        shim=r/"interrupt"
        shim.write_text("#!/bin/sh\n"+self.cli+' "$@" || exit 1\ncase "$*" in *sendrawtransaction*) kill -9 $PPID;; esac\n')
        shim.chmod(0o700)
        p=submit(payout,raw,*extra,env={"AILEE_CORE_CLI":str(shim)},raw=True)
        require(p.returncode==-9 and payout["txid"] in self.call("getrawmempool"),(p.returncode,p.stderr))
        self.checks.append("process killed after broadcast")
        submit(payout,raw,*extra,fail="interrupted broadcast retry")
        def sync(who="alice"):
            return self.run(who,"rewards","sync",*args)
        require(sync()["state"]=="pending","mempool")
        blocks=self.mine()
        require(sync("customer")["state"]=="confirmed","restart recovery")
        require(sync()["state"]=="confirmed" and balance()["confirmed_sat"]==38400,"first confirmation")
        first=wallet("proof",*args,*extra)
        self.call("invalidateblock",blocks[0])
        require(sync()["state"]!="confirmed" and balance()["confirmed_sat"]==0,"reorg")
        submit(payout,raw,*extra,fail="reorg retry")
        self.mine(3)
        tip=self.call("getbestblockhash")
        def verify(proof,fail=None):
            return self.run(None,"verify-settlement",save(r/"proof",proof),*self.opts,
                            "--tip",tip,offline=True,fail=fail)
        verify(first,"orphaned inclusion")
        proof=wallet("proof",*args,*extra)
        checked=verify(proof)
        for name in ["funding","anchor","settlement"]:
            bad=copy.deepcopy(proof)
            bad[name]["merkle"]="00"*100
            verify(bad,"damaged "+name+" proof")
        require(checked["confirmed"] and checked["payout_sat"]==96000,checked)
        actual={}
        for who,amount in [("alice",38400),("bob",38400),("carol",19200),("auditor",2000)]:
            require(sync(who)["state"]=="confirmed","recovery")
            actual[who]=round(self.call("getreceivedbyaddress",self.addr[who],1,wallet=who)*1e8)
            require(actual[who]==amount and balance(who)["confirmed_sat"]==amount,(actual,who,balance(who)))
        for doc,expected in [(anchor,400),(payout,600)]:
            tx=self.call("gettransaction",doc["txid"],wallet="customer")
            require(round(-tx["fee"]*1e8)==expected and tx["confirmations"]>=2,"fee or depth")
        hist=self.run("alice","rewards","history",offline=True)
        graph=self.run("alice","service","graph",offline=True)
        require(graph["earned_sat"]==38400 and len(hist["events"])>=5,"reward history")
        save(r/"graph",graph["dual_clock"])
        self.run(None,"verify-dual-clock","--bundle",r/"graph",offline=True)
        if output:
            output.mkdir()
            shutil.copytree(self.files,output/"inputs")
            save(output/"settlement.json",proof)
            save(output/"pins.json",dict(pin=self.pin,tip=tip))
            save(output/"history.json",hist)
            save(output/"graph.json",graph)
        print(json.dumps(dict(gate="B",checks=self.checks,proof=checked,received_sat=actual,
             funding_fee_outside_budget_sat=self.funding_fee,participant_cost_sat=99000+self.funding_fee)))

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp, Settlement(Path(tmp)) as lab:
        lab.setup()
        lab.gate_a()
        lab.gate_b(Path(os.environ["EVIDENCE"]) if "EVIDENCE" in os.environ else None)
