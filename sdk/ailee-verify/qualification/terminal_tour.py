"""First-use walkthrough in a disposable macOS PTY. Arguments as for guided_terminal.py.
Run from a private working folder. Writes a transcript without credentials or case links.
"""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
from guided_terminal import Screen, kit, unused


def tour(home):
    cli=kit/"ailee-verify"
    env=dict(PATH=os.environ["PATH"],HOME=str(home),LANG="en_US.UTF-8")
    s=Screen(cli,home,unused(),env)
    s.capture=[]
    result="H Help  X Exit: "
    menu="Select: "
    def see(marker, *need):
        block=s.expect(marker)
        for text in need:
            assert text in block,(text,block)
        return block
    def step(key, marker, *need):
        s.send(key)
        return see(marker,*need)
    def back(key="0"):
        block=step(key,menu,"Operator dashboard")
        assert "Enter to return" not in block
    try:
        first=see(menu,"No identity selected")
        assert sorted(map(int,re.findall(r"^ *(\d+)\.",first,re.M)))==list(range(1,13))
        assert max(map(len,first.splitlines()))<=80
        assert "Operator dashboard" not in step("",menu)
        assert "Operator dashboard" not in step("bad",menu,"Choose 1-12")
        step("H",result,"Where to start")
        assert "Operator dashboard" not in step(1,result,"Operator status","directory not checked")
        assert not select.select([s.fd],[],[],.35)[0]
        step(4,result,"Payment research","wallet balance: unknown")
        step(6,result,"To renew","Private availability")
        step(7,"Identity (0 Back): ","Choose 2","free checks")
        back("B")
        step(10,"Customer choice: ","CUSTOMER SERVICES")
        step(1,result,"regtest requester")
        step("C","Customer choice: ")
        step(2,"role file: ","order.pin")
        back("Cancel")
        step(11,"Inbox action: ","SERVICE INBOX","Replay a receipt")
        step("H","Inbox action: ","Start with 1")
        for n in (1,2,3,4,5):
            if n>1: step("I","Inbox action: ")
            marker="Local order pin: " if n==4 else "Signed message path: "
            step(n,marker)
            if n==1: step("H",marker,"local path")
            back(["0","B","Cancel",":back",""][n-1])
        print("PASS grouped twelve choices, blank and invalid input, held status, direct navigation, C/I and all five Inbox actions")
        step(8,"Evidence choice: ")
        step(2,"Saved web snapshot")
        back()
        step(8,"Evidence choice: ")
        step(1,result,"PASS: snapshot bytes","Receipt SHA-256","Bitcoin anchoring")
        step(9,"Open (0 Back): ","Verified pilot files","pilot operator","window")
        step(4,"Absolute kit or pilot folder")
        back()
        step(12,"Start  |","Guided operator")
        step(2,"Start  |","history","collective","custody","reuse","web","262,144")
        step(3,"Start  |","Recovery")
        step("X",result,"Back at the operator dashboard")
        assert not (home/"Library/Application Support/AILEE Private Pilot").exists()
        print("PASS offline example, verified kit selection, catalog and recovery without a case")
        step(2,"Identity choice: ","Create in ~/.ailee")
        step("9","Identity choice: ","Choose 1-3")
        step(3,"Operator name")
        step("Bad name","Operator name","invalid operator name")
        step("orchard","Network (regtest")
        step("regtest","Type create")
        back("Cancel")
        assert not (home/".ailee").exists()
        step(2,"Identity choice: ")
        step(3,"Operator name")
        step("orchard","Network (regtest")
        step("regtest","Type create")
        step("create","Selection (0 Back)","Operator: orchard")
        step(2,result,"Saved the verified identity")
        step(1,result,"Operator: orchard")
        step(7,"Choose 1 or 2", "Free verification")
        step(1,"Comma-separated drivers")
        step("web","job slots")
        step(1,"lifetime in hours")
        step(3,"New local output file")
        step("~/free.json","Type export","Required fee 0 sat")
        step("export",result,"No listing published")
        assert json.loads((home/"free.json").read_bytes())["body"]["listing"]["entry"]["offers"] == [dict(driver="web",quote_sat=0)]
        step(7,"Choose 1 or 2")
        step(2,"Comma-separated drivers")
        step("web,web","Comma-separated drivers","invalid or duplicate driver")
        step("web","Indicative satoshis")
        step("-1","Indicative satoshis","Use a whole number")
        step("12","job slots")
        step(1,"lifetime in hours")
        step(1,"New local output file")
        step("~/listing.json","Type export","Review:")
        step("export",result,"No listing published")
        listing=json.loads((home/"listing.json").read_bytes())
        identity=json.loads(subprocess.check_output([cli,"operator-status"],env=env))
        trust=dict(version="ailee-discovery-trust/1",network="regtest",requesters=[],providers=[identity["operator_public_key"]])
        (home/"keys.json").write_text(json.dumps(trust))
        (home/"feed.json").write_text(json.dumps([listing]))
        step(3,"Trusted keys file","Public directory")
        step("keys.json","Fetch directory now?")
        back("B")
        step(5,"Trusted keys file","Saved directory")
        step("keys.json","Saved signed feed")
        step("feed.json","Check expiry")
        step("now",result,"Authenticated listings (including expired): 1","No work authorized")
        step(1,result,"last signature check succeeded")
        step(5,"Trusted keys file")
        step("missing.json",result,"Cannot read trusted role keys")
        step(1,result,"last offline catalog check failed","No verified observation retained")
        step("",menu,"Operator dashboard")
        step(2,"Identity choice: ","Review")
        back()
        s.close()
        print("PASS setup cancellation and confirmed practice creation, saved identity, signed local export, cancelled public request, offline archive verified at now, missing trust handled")
    finally:
        s.cleanup()
        transcript="".join(s.capture).replace(str(home),"[disposable home]").replace(str(kit),"[kit]")
        Path("tour.txt").write_text(transcript)
    assert "/absolute/path" not in transcript and "http://127.0.0.1" not in transcript


if __name__=="__main__":
    assert __debug__
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="Tour ") as folder:
        tour(Path(folder).resolve())
