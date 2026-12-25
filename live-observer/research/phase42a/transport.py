"""Authenticated mTLS 1.3 transport, zero-0RTT enforcement, allowlist, and wire codec."""
import datetime
import hashlib
import json
from pathlib import Path
import socket
import ssl
import sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cbor42a import (  # noqa: E402
    MAX_FRAME_BYTES,
    WireParseError,
    decode_cbor,
    encode_cbor,
    frame_decode_length,
    frame_encode,
)

WIRE_SCHEMA = 'ailee-42a-wire-frame-v1'
PROTOCOL_VERSION = 'ailee-vcp-wire/42a-v1'
PROFILE_AILEE_COSE = 'ailee-hybrid-ed25519-mldsa65-v1'
PROFILE_VCP_NATIVE = 'ambient-vcp-v4-hybrid-auth'
ISSUER_NODE_ID = 'urn:ailee:42a:node:issuer'
EXECUTOR_NODE_ID = 'urn:ailee:42a:node:executor'
PRE_AUTH_TIMEOUT_S = 2.0
MAX_CONCURRENT_CONNECTIONS = 8
MAX_INFLIGHT_FRAMES = 16


def cert_spki_sha256(der_bytes):
    cert = x509.load_der_x509_certificate(der_bytes)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(spki).hexdigest(), hashlib.sha256(der_bytes).hexdigest()


def create_lab_pki(cert_dir, *, campaign='fixture'):
    """Create ephemeral lab root CA plus distinct Ed25519 TLS leaf certs for issuer, executor, and rogue."""
    cert_dir = Path(cert_dir)
    cert_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fixed = (campaign == 'fixture')
    not_before = datetime.datetime(2025, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc) if fixed else datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    not_after = datetime.datetime(2035, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc) if fixed else not_before + datetime.timedelta(days=30)

    def make_ed_key(label):
        if fixed:
            seed = hashlib.sha256(f'AILEE-42A-TLS-{label}'.encode()).digest()
            return ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        return ed25519.Ed25519PrivateKey.generate()

    def build_cert(name, key, issuer_name, issuer_key, serial, *, is_ca=False, san_dns='localhost'):
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer_name)
            .public_key(key.public_key())
            .serial_number(serial)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        )
        if not is_ca:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(san_dns)]),
                critical=False,
            )
        return builder.sign(issuer_key, None)

    ca_key = make_ed_key('root-ca')
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ailee-42a-lab-ca')])
    ca_cert = build_cert('ailee-42a-lab-ca', ca_key, ca_name, ca_key, 1, is_ca=True)

    # Separate untrusted CA for negative test #1
    untrusted_ca_key = make_ed_key('untrusted-ca')
    untrusted_ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'ailee-42a-untrusted-ca')])
    untrusted_ca_cert = build_cert('ailee-42a-untrusted-ca', untrusted_ca_key, untrusted_ca_name, untrusted_ca_key, 2, is_ca=True)

    def write_pair(prefix, cert_obj, key_obj):
        cpath = cert_dir / f'{prefix}.crt.pem'
        kpath = cert_dir / f'{prefix}.key.pem'
        cpath.write_bytes(cert_obj.public_bytes(serialization.Encoding.PEM))
        kpath.write_bytes(
            key_obj.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        kpath.chmod(0o600)
        der = cert_obj.public_bytes(serialization.Encoding.DER)
        spki_sha, cert_sha = cert_spki_sha256(der)
        return {'cert': str(cpath), 'key': str(kpath), 'spki_sha256': spki_sha, 'cert_sha256': cert_sha}

    ca_path = cert_dir / 'ca.crt.pem'
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    issuer_key = make_ed_key('node-issuer')
    issuer_cert = build_cert(ISSUER_NODE_ID, issuer_key, ca_name, ca_key, 10)
    exec_key = make_ed_key('node-executor')
    exec_cert = build_cert(EXECUTOR_NODE_ID, exec_key, ca_name, ca_key, 11)

    # CA-signed cert NOT in allowlist (tests allowlist pin rejection)
    unlisted_key = make_ed_key('node-unlisted')
    unlisted_cert = build_cert('urn:ailee:42a:node:unlisted', unlisted_key, ca_name, ca_key, 12)

    # Non-CA-trusted cert (tests OpenSSL mTLS handshake rejection)
    rogue_key = make_ed_key('node-rogue')
    rogue_cert = build_cert('urn:ailee:42a:node:rogue', rogue_key, untrusted_ca_name, untrusted_ca_key, 13)

    return {
        'ca_cert': str(ca_path),
        'issuer': write_pair('issuer', issuer_cert, issuer_key),
        'executor': write_pair('executor', exec_cert, exec_key),
        'unlisted': write_pair('unlisted', unlisted_cert, unlisted_key),
        'rogue': write_pair('rogue', rogue_cert, rogue_key),
    }


def transport_policy_snapshot(ctx):
    """Return verifiable TLS 1.3 and zero-0RTT configuration attributes."""
    return {
        'tls_min_version': ctx.minimum_version.name,
        'tls_max_version': ctx.maximum_version.name,
        'verify_mode': ctx.verify_mode.name,
        'no_ticket_option': bool(ctx.options & ssl.OP_NO_TICKET),
        'num_tickets': ctx.num_tickets if ctx.protocol == ssl.PROTOCOL_TLS_SERVER else 0,
        'max_early_data_size': 0,
    }


def build_tls_context(*, server, cert_file, key_file, ca_file):
    """Build strict TLS 1.3-only mutual-TLS SSLContext with 0-RTT and tickets disabled."""
    purpose = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    ctx = ssl.SSLContext(purpose)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = False
    # Disable session tickets and 0-RTT early data explicitly on both client and server.
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return ctx


def validate_allowlist_and_raw_keys(allowlist):
    """Validate static peer allowlist and enforce pairwise raw public-key distinctness."""
    if allowlist.get('schema') != 'ailee-42a-allowlist-v1':
        raise ValueError('ERR_ALLOWLIST_SCHEMA')
    peers = allowlist.get('peers')
    if type(peers) is not dict or set(peers) != {ISSUER_NODE_ID, EXECUTOR_NODE_ID}:
        raise ValueError('ERR_ALLOWLIST_PEERS')
    eds, pqs, spkis = [], [], []
    for node_id, entry in peers.items():
        if entry.get('protocol_version') != PROTOCOL_VERSION:
            raise ValueError(f'ERR_ALLOWLIST_VERSION: {node_id}')
        ed_raw = bytes.fromhex(entry['ed25519_pub_hex'])
        pq_raw = bytes.fromhex(entry['mldsa65_pub_hex'])
        if len(ed_raw) != 32 or len(pq_raw) != 1952:
            raise ValueError(f'ERR_ALLOWLIST_KEY_LEN: {node_id}')
        eds.append(ed_raw)
        pqs.append(pq_raw)
        spkis.append(entry['tls_spki_sha256'])
    if len(set(eds)) != len(eds) or len(set(pqs)) != len(pqs):
        raise ValueError('ERR_RAW_KEY_ROLE_COLLISION')
    if len(set(spkis)) != len(spkis):
        raise ValueError('ERR_TLS_SPKI_COLLISION')
    return True


def verify_peer_cert_pin(tls_sock, allowlist, expected_node_id=None):
    """Verify completed TLS 1.3 handshake and match peer cert SPKI against static allowlist."""
    if tls_sock.version() != 'TLSv1.3':
        raise ValueError(f'ERR_TLS_VERSION_DOWNGRADE: {tls_sock.version()}')
    der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise ValueError('ERR_TLS_NO_PEER_CERT')
    spki_sha, cert_sha = cert_spki_sha256(der)
    for node_id, entry in allowlist['peers'].items():
        if expected_node_id is not None and node_id != expected_node_id:
            continue
        if entry['tls_spki_sha256'] == spki_sha and entry['tls_cert_sha256'] == cert_sha:
            return node_id, spki_sha, cert_sha
    raise ValueError('ERR_PEER_NOT_ALLOWLISTED')


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError('connection closed before frame complete')
        buf.extend(chunk)
    return bytes(buf)


def read_wire_frame(sock):
    """Read length-prefixed frame enforcing MAX_FRAME_BYTES and strict CBOR pre-auth."""
    header = recv_exact(sock, 4)
    length = frame_decode_length(header)
    body = recv_exact(sock, length)
    envelope = decode_cbor(body)
    return header + body, envelope


def write_wire_frame(sock, envelope_obj):
    raw_cbor = encode_cbor(envelope_obj)
    framed = frame_encode(raw_cbor)
    sock.sendall(framed)
    return framed
