"""One-Mac fresh-shell acceptance. Arguments: extracted Guided kit, published native 2.7.0.
Requires Python with cryptography and Node with Playwright + local Chrome.
Only test fixtures and disposable identities. No recorded terminal tokens.
"""
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

kit, baseline = [Path(x).resolve() for x in sys.argv[1:]]
sys.path.insert(0, str(kit/"pilot/tests"))
from pilot_process import read, unused


class Screen:
    def __init__(self, cli, home, port, env):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(home)
            os.execve(cli, [str(cli), "dashboard", "--port", str(port)], env)
        self.buf = b""
        self.capture = None

    def expect(self, marker, missing=None):
        end = time.monotonic()+18
        while marker.encode() not in self.buf:
            if not select.select([self.fd], [], [], max(0,end-time.monotonic()))[0]:
                raise TimeoutError(marker)
            raw = os.read(self.fd, 32768)
            assert raw, marker
            self.buf += raw
        seen, self.buf = self.buf.split(marker.encode(),1)
        if self.capture is not None:
            self.capture.append((seen.decode()+marker).replace("\r",""))
        if missing:
            assert missing.encode() not in seen, missing
        return seen.decode()

    def send(self, value=""):
        os.write(self.fd, (str(value)+"\n").encode())

    def ack(self):
        self.expect("Enter to return to dashboard")
        assert b"Operator dashboard" not in self.buf
        assert not select.select([self.fd],[],[],.25)[0]
        self.send()
        self.expect("Select: ")

    def close(self):
        self.send("0")
        # Drain terminal echo as well as program output before waiting. macOS may
        # otherwise hold a foreground PTY child in exit while bytes are pending.
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if select.select([self.fd], [], [], .1)[0]:
                try:
                    os.read(self.fd, 32768)
                except OSError:
                    pass
            child, status = os.waitpid(self.pid, os.WNOHANG)
            if child:
                self.pid = None
                os.close(self.fd)
                assert status == 0
                return
        raise TimeoutError("terminal exit")

    def cleanup(self):
        if self.pid:
            os.close(self.fd)
            try:
                os.killpg(self.pid,signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            os.waitpid(self.pid,0)


# Read a real graphical tab for the same disposable case. No other origins.
CHECK = """
const {chromium}=require('playwright');
(async()=>{
 const {link, pin}=JSON.parse(require('fs').readFileSync(0,'utf8'));
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
  const page=await browser.newPage();
  await page.route('**/*',r=>new URL(r.request().url()).origin===new URL(link).origin?r.continue():r.abort());
  await page.goto(link);
  await page.locator('[data-do=inbox]:visible').first().click();
  await page.getByText(pin,{exact:true}).first().waitFor();
  await page.locator('[data-do=accept]:visible').first().waitFor();
  if(new URL(page.url()).hash) throw Error();
 }finally{await browser.close()}
})().catch(()=>process.exit(1))
"""


def run(home):
    port = unused()
    identity = home/"existing operator"
    cli = home/"tools"/"bin"/"ailee-verify"
    cli.parent.mkdir(parents=True)
    shutil.copy2(kit/"bin/ailee-verify",cli)
    env = dict(PATH=os.environ["PATH"], HOME=str(home), LANG="en_US.UTF-8", BROWSER="/usr/bin/true %s")
    assert subprocess.check_output([baseline,"--version"],env=env).strip()==b"ailee-verify 2.7.0"
    subprocess.run([baseline,"service","init","cedar","--network","regtest"],
                   env=dict(env,AILEE_HOME=str(identity)),stdout=subprocess.DEVNULL,check=True)

    def original():
        return [hashlib.sha256((identity/name).read_bytes()).digest() for name in ("operator","book.sqlite")]
    before = original()
    def ctl(role, action="status", *args):
        raw = subprocess.check_output([kit/"ailee-verify","pilot","control",action,"--case",role,*args],
                                      env=env, timeout=30)
        return json.loads(raw)
    def until(role, stage):
        end=time.monotonic()+15
        while time.monotonic()<end:
            view=ctl(role)
            if view["stage"]==stage:
                return view
            time.sleep(.2)
        raise TimeoutError(stage)
    screen = Screen(cli, home, port, env)
    customer = None
    try:
        s=screen
        s.expect("No identity selected")
        s.expect("Select: ")
        s.send(2)
        s.expect("Identity choice")
        s.send(1)
        s.expect("Absolute folder")
        s.send(identity)
        s.expect("Operator: cedar (regtest)")
        s.expect("Selection (0 Back)")
        s.send(2)
        s.expect("Saved the verified identity")
        s.ack()
        s.send(9)
        s.expect("Absolute kit or pilot folder")
        s.send(kit)
        s.expect("Verified pilot files")
        s.expect("Open (0 Back)")
        s.send(5)
        s.expect("Saved companion location")
        s.expect("Open (0 Back)")
        s.send(0)
        s.expect("Select: ", "Enter to return")
        s.close()
        assert before==original()
        assert json.loads(subprocess.check_output([cli,"operator-status"],env=env))["operator"]=="cedar"
        print("PASS separate tool and kit directories, existing 2.7.0 identity selected and remembered, settings survive process exit")

        screen = s = Screen(cli,home,port,env)
        s.expect("Resumed the saved identity")
        s.expect("Select: ")
        s.send(1)
        s.expect("Operator: cedar (regtest)")
        s.ack()
        for key in ["0","Cancel","B","missing.json"]:
            s.send("I")
            s.expect("Inbox action:")
            s.send(1)
            s.expect("Signed message path:")
            s.send(key)
            s.expect("Unverified message" if key=="missing.json" else "Cancelled. No change.","Independent role trust file")
            if key == "missing.json":
                s.ack()
            else:
                s.expect("Select: ", "Enter to return")
        print("PASS fresh PTY without AILEE_HOME, status held until acknowledgement, Inbox 0/Cancel/B and early file validation")
        s.send(9)
        s.expect("Open (0 Back)")
        s.send(3)
        s.expect("Keep both links private.")
        s.expect("customer http://")
        os.write(s.fd,b"\x03")
        s.expect("Back at the operator dashboard")
        s.ack()
        s.send(9)
        s.expect("Open (0 Back)")
        s.send(1)
        s.expect("Waiting for the customer")
        cu=home/"customer"
        customer=subprocess.Popen([kit/"ailee-verify","pilot","customer","--case",cu,"--port",str(port),"--no-open"],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,env=env,bufsize=0)
        s.expect("Pairing code ")
        code=s.expect("\r\n")
        assert len(code)==19 and code==read(customer,"Pairing code ")
        s.send("MATCH")
        customer.stdin.write(b"MATCH\n")
        s.expect("operator ready")
        read(customer,"customer ready")
        op=next((home/"Library/Application Support/AILEE Private Pilot/operator").glob("case-*"))
        assert until(op,"off")["offer"] is None
        os.write(s.fd,b"\x03")
        s.expect("Back at the operator dashboard")
        s.ack()
        assert not (op/".pilot-session").exists()
        print("PASS option 9 legacy window and paired pilot operator separately launched and stopped, both returned to same dashboard")
        s.send(9)
        s.expect("Open (0 Back)")
        s.send(1)
        s.expect("Case number or N")
        s.send("H")
        s.expect("original folder for recovery")
        s.send("Cancel")
        s.expect("Setup stopped")
        s.expect("Back at the operator dashboard")
        s.ack()
        assert not (op/".pilot-session").exists()
        print("PASS paired graphical case picker Help and Cancel return without starting another session")
        s.capture = []
        s.send("S")
        s.expect("Start  |")
        s.send(1)
        s.expect("Case number or N")
        s.send(1)
        s.expect("Reopened saved case")
        s.expect("Choose 1–6")
        for key, marker in [(1,"Services by number"),("A","Type ENABLE"),("B","Choose 1–6"),
                            (1,"Services by number"),(1,"Checks (1"),(1,"Bytes per check"),("","Total bytes"),("","Type ENABLE")]:
            s.send(key)
            s.expect(marker)
        assert ctl(op)["offer"] is None
        s.send("ENABLE")
        s.expect("Saved decision: enable")
        v=until(cu,"available")
        ctl(cu,"request","--driver","web","--revision",str(v["revision"]),"--consent")
        s.expect("Incoming request")
        pin=until(op,"review")["request"]
        live=json.loads((op/".pilot-session").read_bytes())
        link=f"http://127.0.0.1:{live['port']}/#{live['token']}"
        subprocess.run(["node","-e",CHECK],input=json.dumps(dict(link=link,pin=pin)).encode(),timeout=45,check=True)
        s.send(2)
        s.expect("Request "+pin)
        s.expect("Request choice")
        s.send(1)
        s.expect("Type ACCEPT")
        s.send("ACCEPT")
        s.expect("Saved decision: accept")
        v=until(cu,"accepted")
        assert until(op,"accepted")["attempts"]==0
        ctl(cu,"release","--request",pin,"--revision",str(v["revision"]),"--consent")
        s.expect("Files released")
        s.send(2)
        s.expect("Released evidence")
        s.expect("Request "+pin)
        s.expect("Request choice")
        s.send(1)
        s.expect("Type RUN")
        s.send("RUN")
        s.expect("Saved decision: run | status: delivered")
        v=until(cu,"verified")
        assert v["result"]["locally_replayed"]
        assert not v["result"]["payment_verified"] and not v["tip"]
        chain=ctl(cu,"receipt","--request",pin)
        assert len(chain)==5 and chain==ctl(op,"receipt","--request",pin)
        assert chain[-1]["body"]["report"]==v["result"]["report"]
        s.send(3)
        s.expect("Report number")
        s.send(1)
        s.expect("Report commitment")
        s.expect(v["result"]["report"])
        s.expect("Receipt digest")
        s.expect("1 Read redacted report")
        s.send(1)
        s.expect("Saved redacted report")
        s.expect("WHAT WAS CHECKED")
        s.expect("Enter Next page")
        s.send()
        s.expect("Enter Next page")
        s.send("B")
        s.expect("Choose 1–6")
        s.send(4)
        s.expect("tips switched off")
        s.expect("Choose 1–6")
        s.send(5)
        s.expect("Type OPEN")
        s.send("Cancel")
        s.expect("Choose 1–6")
        s.send(6)
        s.expect("Recovery  /")
        s.expect("Choose 1–6")
        s.send(1)
        s.expect("Allowance exhausted")
        s.expect("Use 2 for any existing request")
        s.expect("Choose 1–6")
        s.send("X")
        s.expect("Back at the operator dashboard")
        s.ack()
        s.send(1)
        s.expect("Operator: cedar (regtest)")
        s.ack()
        s.close()
        if destination := os.environ.get("GUIDED_SCREEN_LOG"):
            transcript="".join(s.capture).replace(str(home),"[disposable home]").replace(str(kit),"[kit]")
            assert all(secret not in transcript for secret in (live["token"],code,"http://127.0.0.1"))
            Path(destination).write_text(transcript)
        assert before==original() and not (op/".pilot-session").exists()
        print("PASS same full request pin visible in Chrome and terminal, explicit enable/accept/release/run, matching five-document signed delivery and customer replay")
        print("PASS returned to originating PTY dashboard and shell, unchanged operator and book.sqlite, no tip, no payment")
    finally:
        try:
            if customer:
                customer.terminate()
                customer.wait(timeout=12)
        finally:
            screen.cleanup()


if __name__=="__main__":
    assert __debug__
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="Fresh terminal ") as temp:
        run(Path(temp).resolve())
