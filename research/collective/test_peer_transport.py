"""Actual loopback TLS 1.3 sessions, ephemeral synthetic PKI, no wallets."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import ipaddress
import socket
import ssl
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
import pytest

from pilots.mainnet import chain_view as cv
from . import interchange as i, lab, model as m


def credentials(root):
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Collective test CA")])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
          .sign(ca_key,hashes.SHA256()))
    ca_path=root/"ca.pem"
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    leaves={}
    for actor in ("server","b","c","d","intruder","both"):
        key=ec.generate_private_key(ec.SECP256R1())
        leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,actor)]))
              .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if actor=="server" else
                                                      ExtendedKeyUsageOID.CLIENT_AUTH]+([ExtendedKeyUsageOID.SERVER_AUTH] if actor=="both" else [])),critical=False)
              .sign(ca_key,hashes.SHA256()))
        cert=root/(actor+".pem"); cert.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        secret=root/(actor+".key")
        secret.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        secret.chmod(0o600)
        leaves[actor]=(ca_path,cert,secret,cv.sha(leaf.public_bytes(serialization.Encoding.DER)))
    return leaves


@pytest.fixture(scope="module")
def case(tmp_path_factory):
    root=tmp_path_factory.mktemp("peer")
    plan,batch,keys=lab.cohort(root,4)
    slot=root/"slot";slot.mkdir(mode=0o700)
    terms,approvals,_=lab.consent((plan,batch,keys),slot)
    blob=i.export_package(plan,batch,terms,approvals)
    return plan, (m.policy(plan),terms.commitment,i.review_pin(terms),cv.sha(blob)),blob,credentials(root)


def configs(leaves,guest):
    from . import peer_transport as p
    server=leaves["server"]; client=leaves[guest]
    return p.TLS(*server[:3],client[3]),p.TLS(*client[:3],server[3])


def exchange(case,guest="b",client_change=None,server_change=None,pin_change=None):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,client=configs(leaves,guest)
    if client_change:client=client_change(client,leaves)
    if server_change:server=server_change(server,leaves)
    expected=pin_change(pins) if pin_change else pins
    with p.listener() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(p.serve_one,listener,server,plan,*pins,blob,timeout=2)
        try:
            result=p.fetch(listener.getsockname()[1],client,plan,*expected,timeout=2)
        except (cv.ViewRefused,OSError,ssl.SSLError):
            result=None
        try:
            served=future.result(timeout=4)
        except (cv.ViewRefused,OSError,ssl.SSLError):
            served=None
    return result,served


@pytest.mark.parametrize("guest",["b","c","d"])
def test_exact_collective_replayed_by_authenticated_recipient(case,guest):
    result,served=exchange(case,guest)
    assert served is True
    assert result["modeled_savings_sat"]==1404
    assert result["unique_payloads"]==4
    assert result["transport_peer_authenticated"] is True
    assert result["operational_authority"] is False
    assert result["independent_administration_verified"] is False
    assert result["freshness_verified"] is False


def test_wrong_server_certificate_even_when_ca_trusted(case):
    result,served=exchange(case,client_change=lambda c,l:replace(c,peer_cert_sha256=l["d"][3]))
    assert result is None and served is None


def test_wrong_client_certificate_even_when_ca_trusted(case):
    result,served=exchange(case,server_change=lambda s,l:replace(s,peer_cert_sha256=l["intruder"][3]))
    assert result is None and served is None


@pytest.mark.parametrize("index",range(4))
def test_recipient_pin_change_blocks_serving(case,index):
    def tamper(pins):
        out=list(pins);out[index]="ab"*32;return tuple(out)
    result,served=exchange(case,pin_change=tamper)
    assert result is None and served is None


def test_bad_local_package_is_never_served(case):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,_=configs(leaves,"b")
    with p.listener() as listener:
        with pytest.raises(cv.ViewRefused):
            p.serve_one(listener,server,plan,*pins,blob[:-1],timeout=1)


def test_nonloopback_bind_is_refused(case):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,_=configs(leaves,"b")
    with socket.socket() as listener:
        listener.bind(("0.0.0.0",0)); listener.listen(1)
        with pytest.raises(cv.ViewRefused):
            p.serve_one(listener,server,plan,*pins,blob,timeout=1)


def test_stalled_client_bounded_by_deadline(case):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,_=configs(leaves,"b")
    with p.listener() as listener,ThreadPoolExecutor(max_workers=1) as pool:
        start=time.monotonic()
        f=pool.submit(p.serve_one,listener,server,plan,*pins,blob,timeout=.3)
        with socket.create_connection(listener.getsockname(),timeout=1):
            with pytest.raises((cv.ViewRefused,OSError,ssl.SSLError)):
                f.result(timeout=2)
        assert time.monotonic()-start<2


@pytest.mark.parametrize("attack",["nonce","oversize","truncated","digest","trailing","second","abrupt"])
def test_malicious_authenticated_peer_refused(case,attack):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,client=configs(leaves,"b")
    def malicious(listener):
        end=time.monotonic()+2
        with listener.accept()[0] as raw, p.context(server,True).wrap_socket(raw,server_side=True) as tls:
            request=cv.closed(p.recv_frame(tls,2048,end),2048,p.REQUEST_FIELDS)
            header={"profile":p.PROFILE,"nonce":request["nonce"],"package":pins[3]}
            if attack=="nonce":header["nonce"]="ef"*32
            if attack=="digest":header["package"]="ef"*32
            p.send_frame(tls,cv.canonical(header),2048,end)
            if attack=="oversize":tls.sendall((i.MAX_PACKAGE+1).to_bytes(4,"big"))
            elif attack=="truncated":tls.sendall((len(blob)).to_bytes(4,"big")+blob[:50])
            else:
                p.send_frame(tls,blob+(b"x" if attack=="trailing" else b""),i.MAX_PACKAGE,end)
                if attack=="second":p.send_frame(tls,blob,i.MAX_PACKAGE,end)
    with p.listener() as listener,ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(malicious,listener)
        with pytest.raises((cv.ViewRefused,OSError,ssl.SSLError)):
            p.fetch(listener.getsockname()[1],client,plan,*pins,timeout=2)
        try:future.result(timeout=3)
        except (OSError,ssl.SSLError):pass


def test_two_process_recipient_retains_exact_package(case,tmp_path):
    from dataclasses import asdict
    import json
    import os
    import select
    import subprocess
    import sys
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    provider=tmp_path/"provider";provider.mkdir(mode=0o700)
    recipient=tmp_path/"recipient";recipient.mkdir(mode=0o700)
    source=provider/"package.bin";source.write_bytes(blob)
    for directory in (provider,recipient):
        (directory/"plan.json").write_bytes(cv.canonical(asdict(plan)))
    def args(role,directory,cfg):
        return [sys.executable,"-B","-m","research.collective.peer_transport",role,
                "--plan",str(directory/"plan.json"),"--ca",str(cfg.ca_file),
                "--cert",str(cfg.cert_file),"--key",str(cfg.key_file),
                "--peer-cert-pin",cfg.peer_cert_sha256,"--policy-pin",pins[0],
                "--commitment-pin",pins[1],"--review-pin",pins[2],"--package-pin",pins[3],
                "--timeout","4"]
    server,client=configs(leaves,"b")
    retained=recipient/"received.bin"
    env={**os.environ,"PATH":""}
    with subprocess.Popen(args("serve",provider,server)+["--package",str(source)],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env) as process:
        try:
            assert select.select([process.stdout],[],[],3)[0]
            port=json.loads(process.stdout.readline())["loopback_port"]
            out=subprocess.run(args("fetch",recipient,client)+["--port",str(port),"--retain",str(retained)],
                               capture_output=True,env=env,timeout=6)
            assert out.returncode==0,out.stderr
            result=json.loads(out.stdout)
            assert result["package_retained"] and result["modeled_savings_sat"]==1404
            stdout,stderr=process.communicate(timeout=5)
            assert process.returncode==0,stderr
            assert json.loads(stdout)["served"] is True
        finally:
            if process.poll() is None: process.kill()
    assert retained.read_bytes()==blob and retained.stat().st_mode&0o777==0o400
    assert i.verify_package(plan,*pins[:3],retained.read_bytes())["modeled_savings_sat"]==1404
    # A recipient refuses to overwrite retained evidence.
    from pilots.network import components as files
    with p.listener() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(p.serve_one,listener,server,plan,*pins,blob,timeout=3)
        with pytest.raises(files.OperatorError):
            p.fetch(listener.getsockname()[1],client,plan,*pins,timeout=3,retain=retained)
        assert future.result(timeout=4)
    assert retained.read_bytes()==blob


def test_dual_role_leaf_refused(case):
    assert exchange(case,guest="both") == (None,None)


def test_second_request_cannot_complete(case):
    from . import peer_transport as p
    plan,pins,blob,leaves=case
    server,client=configs(leaves,"b")
    with p.listener() as listener,ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(p.serve_one,listener,server,plan,*pins,blob,timeout=2)
        end=time.monotonic()+2
        with socket.create_connection((p.LOOPBACK,listener.getsockname()[1]),timeout=2) as raw:
            with p.context(client,False).wrap_socket(raw,server_hostname=p.LOOPBACK) as tls:
                req=cv.canonical(p.request_fields(*pins,"ab"*32))
                tls.sendall((len(req).to_bytes(4,"big")+req)*2)
                p.recv_frame(tls,p.CONTROL,end)
                assert p.recv_frame(tls,i.MAX_PACKAGE,end)==blob
        with pytest.raises((OSError,cv.ViewRefused)):
            future.result(timeout=3)
