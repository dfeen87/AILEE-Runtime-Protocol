# Phase 40J — Hybrid post-quantum COSE receipt and witness evidence

**Scope: OFFLINE_HYBRID_COSE_EVIDENCE_QUALIFICATION_ONLY.** The laboratory
adds a conjunctive application profile over two independently bound
COSE_Sign1 messages, not a new registered composite algorithm, a
post-quantum Bitcoin protocol, or a production authorization system.

## Normative wire references

- [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html): ML-DSA-65
  algorithm -49; AKP key type 7; mandatory algorithm; public bytes
  exactly 1952, signature bytes exactly 3309; empty context and pure
  ML-DSA (not HashML-DSA). Public AKP COSE_Key rejects private field -2.
- [RFC 9679](https://www.rfc-editor.org/rfc/rfc9679.html): SHA-256
  thumbprints from deterministic CBOR of the essential key parameters.
  AKP includes kty, alg and pub; Ed25519 OKP includes kty, crv and x.
- [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html),
  [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html): tagged
  COSE_Sign1 and the fully specified Ed25519 algorithm -19.
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html),
  [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html),
  [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.html): existing
  receipt array (394), VDS (395), proof map (396), inclusion type -1,
  and detached signed Merkle root. The receipt structure is unchanged.

## Application profile and trust separation

The roles of issuer, transparency service and witness have **distinct
classical/PQ public keys** and derived thumbprints. Raw-key reuse across
roles is rejected. The bound profile, pair identifier, companion
thumbprint, and logical epoch are critical protected parameters;
inclusion receipts also protect tree size and leaf index. Both signed
messages must match the independently supplied expected payload and
key/role context. This is local application policy, not a claim that
RFC 9964 defines the hybrid composition. No classical-only fallback.

The two historical 40H evidence identifiers each receive a *new* paired
Ed25519 and ML-DSA-65 SCITT-style statement (four registered entries).
Each signed statement has a pair of actual COSE receipt signatures,
both over the same verified RFC9162 detached root and entry-specific
context. Each outer transparent statement carries both receipts in
header 394; an expected pair must satisfy both issuer signatures and
both receipt signatures **for each statement**. Two historical 40I
checkpoint identifiers also receive paired COSE_Sign1 endorsements
with distinct witness keys and epochs. These are new references to
frozen evidence, not retroactive PQ authentication of the original
historical witness/issuer keys.

The four bounded positive controls accept evidence only. Neither
algorithm, paired signature, valid registration, nor witness
endorsement automatically grants execution authority. The experiment
does not implement a threshold witness quorum or independent physical
trust domains. Production key custody, deployment, full external
SCITT conformance, Bitcoin settlement, VCP dispatch, physical execution
and actual quantum-adversary security are not qualified.

## Cross-implementation qualification

Node emits deterministic CBOR and Ed25519 signatures. A separate,
locked Rust `fips204 = 0.5.1` helper produces genuine FIPS 204
ML-DSA-65 signatures. The small isolated Rust helper does not change the
core dependency graph. The Python verifier uses its own CBOR and
iterative Merkle implementation (from 40H) and pinned
`cryptography==48.0.0`, which includes an independently maintained
OpenSSL-backed ML-DSA implementation. It independently derives the
fixture public keys and verifies the actual wire bytes, then
re-executes all adversarial mutations (no import of the Node/Rust
generator). The hashed wheel requirements are scoped to this lab,
avoiding reliance on the runner's potentially too-old system OpenSSL.

The byte-stable fixture uses public deterministic **test-only** seeds
and a fixed ML-DSA signing randomizer. A separate freshly generated
disposable role-key campaign uses random 32-byte ML-DSA seeds and
randomized signing material, and verifies the four controls again in
Python against the separately supplied local test key configuration.
The fresh output is temporary, not used as byte-identical fixture data.
No real private key or seed is archived or printed.

| Observation | Result |
|---|---:|
| Fixed fixture local hybrid evidence controls | 4 accepted |
| Fixed fixture Ed25519 signatures verified independently | 8 |
| Fixed fixture ML-DSA-65 signatures verified independently | 8 |
| Fresh-key controls (hedged ML-DSA signatures) | 4 accepted |
| Fresh Ed25519 and ML-DSA-65 signatures verified | 8 each |
| Node/Rust mutations rejected | 33 |
| Same 33 mutations re-executed independently in Python | 33 rejected |

The mutations include stripping either half of either witness or
transparency receipt, splicing valid signatures from another checkpoint,
wrong epoch, signature/truncation/size/CBOR faults, wrong retained root,
key type/algorithm/thumbprint/length/private parameters, raw public key
reuse, nonempty ML-DSA context, signing a prehashed message, and actual
valid HashML-DSA mode rejected by the pure profile (its positive control
is verified in the Rust test-only path; Python verifies pure-mode refusal).
Six independently verified negative controls carry otherwise valid
signatures with incorrect context, inputs, protected parameters, or a
jointly signed false authority payload. All are rejected under the
required bound evidence policy. No mutation-control denominators are
combined with positive-signature counts.

## Reproduction

Node 24+, Rust stable, Python 3.10+ and the isolated hashed wheels:

```sh
python3 -m venv /tmp/ailee-40j-venv
/tmp/ailee-40j-venv/bin/python -m pip install --only-binary=:all: --require-hashes -r requirements.txt
cargo build --locked --manifest-path rust/Cargo.toml --target-dir /tmp/ailee-40j-rust
export AILEE_MLDSA_BIN=/tmp/ailee-40j-rust/debug/ailee-phase40j-pq-lab
node qualify.mjs --check --fresh-output /tmp/ailee-40j-fresh.json
/tmp/ailee-40j-venv/bin/python verify.py --fresh /tmp/ailee-40j-fresh.json > /tmp/ailee-40j-independent.json
cmp /tmp/ailee-40j-independent.json independent-replay.json
```

No network service is called by qualification. Dependency installation
and the GitHub workflow checkout are separate setup operations. The
live Phase 40A campaign, prior evidence files, and VCP remain unchanged.
