"""Opt-in read-only, single-request TLS 1.3 lab transport.

Each endpoint is locally provisioned with a CA, private certificate and an
exact peer certificate pin. Both sides independently replay the package.
No public listener, automatic discovery, remote writes or signing authority.
"""
import argparse
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
from dataclasses import dataclass
import math
import os
from pathlib import Path
import socket
import ssl
import sys
import time

from pilots.mainnet import administration as ad, chain_view as cv
from pilots.network import components as files
from . import interchange as i, model as m

PROFILE = "collective-peer/1"
LOOPBACK = "127.0.0.1"
CONTROL = 2048
REQUEST_FIELDS = {"profile", "nonce", "policy", "commitment", "review", "package"}
RESPONSE_FIELDS = {"profile", "nonce", "package"}


@dataclass(frozen=True)
class TLS:
    ca_file: Path
    cert_file: Path
    key_file: Path
    peer_cert_sha256: str


def context(config, server):
    cv.require(type(config) is TLS and type(server) is bool
               and ad.digest_pin(config.peer_cert_sha256), "TLS policy")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    if not server:
        ctx.check_hostname = True
    ctx.load_verify_locations(cafile=os.fspath(config.ca_file))
    ctx.load_cert_chain(certfile=os.fspath(config.cert_file), keyfile=os.fspath(config.key_file),password=b"")
    return ctx


def deadline(timeout):
    cv.require(type(timeout) in (int,float) and math.isfinite(timeout)
               and .05 <= timeout <= 30, "timeout")
    return time.monotonic()+timeout


def remaining(end):
    left=end-time.monotonic()
    cv.require(left>0,"peer deadline")
    return left


def recv_exact(sock,length,end):
    cv.require(type(length) is int and 0<length<=i.MAX_PACKAGE,"read size")
    data=bytearray()
    while len(data)<length:
        sock.settimeout(remaining(end))
        part=sock.recv(min(65536,length-len(data)))
        cv.require(bool(part),"unexpected EOF")
        data.extend(part)
    return bytes(data)


def recv_frame(sock,maximum,end):
    length=int.from_bytes(recv_exact(sock,4,end),"big")
    cv.require(0<length<=maximum<=i.MAX_PACKAGE,"frame size")
    return recv_exact(sock,length,end)


def send_frame(sock,raw,maximum,end):
    m.bounded(raw,maximum)
    cv.require(maximum<=i.MAX_PACKAGE,"frame cap")
    # sendall's socket timeout bounds the entire call; use the same
    # monotonic deadline across header, body and every preceding operation.
    for part in (len(raw).to_bytes(4,"big"),raw):
        sock.settimeout(remaining(end))
        sock.sendall(part)


def verify_peer(sock,config):
    cert=sock.getpeercert(binary_form=True)
    cv.require(sock.version()=="TLSv1.3" and type(cert) is bytes
               and cv.sha(cert)==config.peer_cert_sha256,"peer certificate pin")


    leaf = x509.load_der_x509_certificate(cert)
    role = EKU.CLIENT_AUTH if sock.server_side else EKU.SERVER_AUTH
    try:
        ext = leaf.extensions.get_extension_for_class
        cv.require(not ext(x509.BasicConstraints).value.ca
                   and list(ext(x509.ExtendedKeyUsage).value) == [role], "peer role")
    except (x509.ExtensionNotFound, x509.DuplicateExtension):
        raise cv.ViewRefused("peer role") from None


def finish(tls, end):
    # Do not accept a valid prefix followed by a second application frame.
    cv.require(tls.pending() == 0, "extra peer data")
    tls.settimeout(remaining(end))
    tls.unwrap().close()
    remaining(end)


def request_fields(policy,commitment,review,package,nonce):
    cv.require(all(ad.digest_pin(x) for x in (policy,commitment,review,package,nonce)),
               "request pins")
    return dict(profile=PROFILE,nonce=nonce,policy=policy,commitment=commitment,
                review=review,package=package)


def listener():
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.bind((LOOPBACK,0))
        sock.listen(1)
    except BaseException:
        sock.close()
        raise
    return sock


def serve_one(sock,config,plan,policy,commitment,review,package,blob,*,timeout=5):
    """Serve a single prequalified immutable blob to one specifically pinned peer."""
    end=deadline(timeout)
    cv.require(sock.family==socket.AF_INET and sock.getsockname()[0]==LOOPBACK,
               "loopback only")
    m.bounded(blob,i.MAX_PACKAGE)
    cv.require(ad.digest_pin(package) and cv.sha(blob)==package,"local package pin")
    i.verify_package(plan,policy,commitment,review,blob)
    ctx=context(config,True)
    sock.settimeout(remaining(end))
    raw,peer=sock.accept()
    with raw:
        cv.require(peer[0]==LOOPBACK,"loopback peer")
        raw.settimeout(remaining(end))
        with ctx.wrap_socket(raw,server_side=True) as tls:
            verify_peer(tls,config)
            req=cv.closed(recv_frame(tls,CONTROL,end),CONTROL,REQUEST_FIELDS)
            expected=request_fields(policy,commitment,review,package,req["nonce"])
            cv.require(req==expected,"request scope")
            response=cv.canonical(dict(profile=PROFILE,nonce=req["nonce"],package=package))
            send_frame(tls,response,CONTROL,end)
            send_frame(tls,blob,i.MAX_PACKAGE,end)
            finish(tls,end)
    return True


def fetch(port,config,plan,policy,commitment,review,package,*,timeout=5,retain=None):
    """Request one exact package, then verify it anew under recipient trust."""
    end=deadline(timeout)
    cv.require(cv.strict_int(port,1,65535) and m.policy(plan)==policy,"recipient policy")
    nonce=os.urandom(32).hex()
    req=request_fields(policy,commitment,review,package,nonce)
    ctx=context(config,False)
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as raw:
        raw.settimeout(remaining(end))
        raw.connect((LOOPBACK,port))
        raw.settimeout(remaining(end))
        with ctx.wrap_socket(raw,server_hostname=LOOPBACK) as tls:
            verify_peer(tls,config)
            send_frame(tls,cv.canonical(req),CONTROL,end)
            response=cv.closed(recv_frame(tls,CONTROL,end),CONTROL,RESPONSE_FIELDS)
            cv.require(response==dict(profile=PROFILE,nonce=nonce,package=package),
                       "response scope")
            blob=recv_frame(tls,i.MAX_PACKAGE,end)
            cv.require(cv.sha(blob)==package,"received package pin")
            finish(tls,end)
    result=i.verify_package(plan,policy,commitment,review,blob)
    remaining(end)
    if retain is not None:
        cv.require(isinstance(retain,Path),"retention path")
        with files.directory_lock(retain.parent,timeout=0,deadline=end):
            remaining(end)
            files.atomic_write_new_mode(retain,blob,0o400)
            saved = files.read_checked_file(retain,i.MAX_PACKAGE,allowed_modes={0o400})[0]
            cv.require(saved == blob,"retention changed")
    remaining(end)
    return dict(result,transport_profile=PROFILE,transport_peer_authenticated=True,
                transport_peer_certificate_sha256=config.peer_cert_sha256,
                package_sha256=package,received_bytes=len(blob),package_retained=retain is not None)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("serve","fetch"))
    for name in ("plan","ca","cert","key"):
        parser.add_argument("--"+name,required=True,type=Path)
    for name in ("policy-pin","commitment-pin","review-pin","package-pin","peer-cert-pin"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--package",type=Path)
    parser.add_argument("--port",type=int)
    parser.add_argument("--retain",type=Path)
    parser.add_argument("--timeout",type=float,default=5.)
    args=parser.parse_args()
    try:
        plan=i.decode_plan(i.read_file(args.plan,m.LIMIT))
        pins=(args.policy_pin,args.commitment_pin,args.review_pin,args.package_pin)
        cfg=TLS(args.ca,args.cert,args.key,args.peer_cert_pin)
        if args.mode=="serve":
            cv.require(args.package is not None and args.port is None and args.retain is None,
                       "serve arguments")
            blob=i.read_file(args.package,i.MAX_PACKAGE)
            with listener() as sock:
                # Port announcement is not a positive verification result.
                print(cv.canonical(dict(loopback_port=sock.getsockname()[1])).decode(),flush=True)
                serve_one(sock,cfg,plan,*pins,blob,timeout=args.timeout)
            print('{"served":true}')
        else:
            cv.require(args.package is None and args.port is not None,"fetch arguments")
            result=fetch(args.port,cfg,plan,*pins,timeout=args.timeout,retain=args.retain)
            print(cv.canonical(result).decode())
    except (cv.ViewRefused,files.OperatorError,OSError,ValueError,TypeError,RecursionError):
        print("REFUSED: collective peer exchange did not complete",file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    raise SystemExit(main())
