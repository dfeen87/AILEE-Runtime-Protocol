# Collective checkpoint lab

A detached, one-round experiment on the runtime and verifier source at
`cdf8635edb8b635a7f88d5c75920320eca11dd0d`. Start with [the architecture
decision](DECISION.md) and [the contract](CONTRACT.md). Everything here
uses synthetic operator identities, disposable directories and local replay.
No install, integration, release version, wallet or Bitcoin transaction.

## Run from the checkout root

Use Python 3.11, the V50 pilot dependencies including the installed
`sdk/ailee-interop` 1.1.0, and the repository's native build prerequisites.
The commands below use a fresh sibling build directory. On the qualification
Mac, CMake also received `-DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3`.
Select and check the executable independently before retaining its hash.

```sh
umask 077
cmake -S . -B ../build -DCMAKE_BUILD_TYPE=Release -DAILEE_USE_RUST_PROVER=OFF -DBUILD_TESTS=ON
cmake --build ../build --target ailee_dual_clock dual_clock_tests --parallel 5
ctest --test-dir ../build -V -R '^DualClockTests$'
export BRIDGE_CLOCK="$(cd ../build && pwd -P)/ailee_dual_clock"
export BRIDGE_CLOCK_SHA256="$(shasum -a 256 "$BRIDGE_CLOCK" | cut -d ' ' -f1)"
python -B -m pytest -o addopts='' -p no:cacheprovider -q -ra research/collective
python -B -m research.collective.measure > ../measurement.json
python -B -m research.collective.check_archive < ../measurement.json
```

The three measured arms have different recipients. In `self`, each process
verifies its own standalone evidence. In `separate`, each verifies all N
standalone sets. In `batch`, each verifies all N histories inside one
manifest. There is no cross-call cache. Samples include signature, prefix
and proof verification. CPU is process time. Wall time excludes startup,
IPC, setup, consent and recording. The archive carries all public inputs
for consistency checking. Its bundled pins cannot establish independent
trust. Do not accept pickled IPC or local fixture data as external messages.

`chain_trial.py` is a separate opt-in. It requires the pinned V49 verifier
1.3.0, bridge fixture and Core 30.2 environment from the qualification
instructions. It only uses the existing wallet-free V51 lab, applies a
rollback to its disposable loopback chain and replays a separate archived
V50E journal after shutdown. Never supply an existing node or data directory.

## Interpreting the result

The canonical object is the ordered set of signed immutable prefixes. The
simulator repeats identical native payloads in different scopes. The primary
fee estimate divides by the deduplicated state/anchor pairs. The disjoint
workload is hypothetical. No evidence here gives a fee per confirmed
execution, a live observation, an identity guarantee or a reusable permit.

## Portable collective checkpoint interchange (research only)

The `collective-interchange/1` framing carries the existing exact replay
frame plus each member's historical signed terms. It never includes the
recipient's trust policy. A receiving process must retain its own canonical
plan and independently obtain **three exact pins**: the policy digest,
aggregate commitment and reviewed terms digest. Do not derive trusted pins
from the same untrusted package. The signed review binds the modeled fee,
ceiling, candidate, view, generation, nonce, expiry and slot, but offline
verification establishes neither freshness nor authority to use the slot.

A lab application can create the byte string with
`interchange.export_package(plan, batch, terms, approvals)`. Transfer only
those bytes. The receiver uses its local plan:

```sh
python -B -m research.collective.interchange \
  --package received.bin --plan retained-plan.json \
  --policy-pin "$POLICY_SHA" --commitment-pin "$COMMITMENT_SHA" \
  --review-pin "$REVIEW_SHA"
```

The output shows aggregate and separate-carrier modeled fees, exact rounded
voluntary per-member shares, deduplicated underlying payload count and explicit
non-claims for freshness, Bitcoin inclusion, execution, administrative
independence and authority. The package remains capped at four synthetic
operators; it does not establish a live network or an actual Bitcoin spend.
The fee estimate uses the same historical 234-vByte carrier size in both
arms. The output never means the market fee rate itself was reduced. Changing
the terms requires a new independently retained review pin and every member's
signature, not a re-interpretation of a previous package.

This is an **offline research recipient**, not the released Rust verifier.
Its trust policy, membership limit, and native checkpoint model are unchanged.
