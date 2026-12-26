"""Local v50B process-isolation qualification with existing native clock.

Usage: python -m pilots.mainnet.tests.qualify_clock_isolation CLOCK SHA256.
The intentionally blocked disposable child cannot claim any Bitcoin evidence.
The native heartbeat runs independently in SIMULATED mode under a private
temporary state directory. This is not production integration or timing proof.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from pilots.mainnet.observer import run_isolated


def main():
    source=Path(sys.argv[1]).resolve()
    pin=sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp).resolve()
        clock=root/"ailee_dual_clock"
        shutil.copyfile(source,clock)
        clock.chmod(0o500)
        assert hashlib.sha256(clock.read_bytes()).hexdigest()==pin
        marker=root/"observer-started"
        result={}
        command=[sys.executable,"-B","-c",
                 "from pathlib import Path; import sys,time; Path(sys.argv[1]).touch(); time.sleep(15)",
                 str(marker)]
        waiter=threading.Thread(target=lambda:result.update(run_isolated(command,timeout_s=5)),daemon=True)
        waiter.start()
        deadline=time.monotonic()+2
        while not marker.exists() and time.monotonic()<deadline:
            time.sleep(.01)
        assert marker.exists() and waiter.is_alive()
        reports=[]
        for i in range(2):
            run=subprocess.run([str(clock),"--mode","SIMULATED","--fast-ticks","60","--required-confs","3",
                                "--state-dir",str(root/"clock-state")],env={"PATH":""},capture_output=True,
                               timeout=3,check=True)
            assert not run.stderr
            reports.append(json.loads(run.stdout))
        assert waiter.is_alive(), "observer did not remain blocked during both clock samples"
        assert [v["fast_tick_index"] for v in reports]==[60,120]
        assert reports[1]["completed_epochs"]==2
        assert all(not cp["on_chain_settled"] for report in reports for cp in report["checkpoints"])
        waiter.join(timeout=6)
        assert not waiter.is_alive() and result["status"]=="hold_deadline"
        assert result["view"] is None and result["settlement_verified"] is False
        print("V50B_ISOLATION_GATE_PASS",json.dumps({"heartbeat_ticks":[60,120],"completed_epochs":2,
            "blocked_observer":"hold_deadline","settlement_verified":False},sort_keys=True))


if __name__=="__main__":
    main()
