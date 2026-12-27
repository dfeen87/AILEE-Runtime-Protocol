# Ignite Evidence Beacon v1

1.8H adds signed CI report nodes and a detached connection to an existing
[web evidence graph](WEB_GRAPH_V1.md). A heartbeat is a publisher statement
about a finite, simulated run. The receipt replay belongs to the separately
verified [web package](WEB_PACKAGE_V1.md). An optional Bitcoin proof binds
only its chosen digest. No link transfers identity, verification, execution,
settlement or authority between these evidence types.

## Publisher and recipient trust

The added `ignite-evidence` job in `.github/workflows/ci.yml` requires
successful `build-and-test`, `heartbeat-ignite` and
`verify-observatory-promotion` jobs. It restricts repository, repository
and owner IDs, non-fork status, main ref, matching workflow revision and
push, schedule or manual dispatch events. It has read-only permissions.
The runner checks out the exact SHA, downloads the same attempt's log and
qualification, replays the heartbeat log, compares the report bytes and
checks the signed artifact before the upload step. The job has no graph
publication or deployment step. Existing, separately gated jobs are unchanged.

Each export generates an ephemeral Ed25519 key in memory from OS randomness.
The upload is one run-attempt file with overwrite disabled. A separate step
prints the public pin only after successful upload. The pin is absent from
the artifact. There is no long-lived key, OIDC credential, transparency log,
remote signing service or GitHub-issued attestation in this profile.

**Recipient policy is essential.** Before going offline, obtain the pin
independently from the final step of the exact successful job through an
authenticated GitHub session, or from a trusted custodian who verified it.
Use the [workflow job logs](https://docs.github.com/en/rest/actions/workflow-jobs)
and [run coordinates](https://docs.github.com/en/actions/reference/workflows-and-actions/variables)
to check the intended repository and numeric IDs, reviewed workflow at the
exact commit, main ref, event, run ID, number, attempt and successful gates.
Reject missing, conflicting or stale pins. Retain the JSON separately.
A log quoted by the artifact sender is insufficient. Obtain the expected
web and connection commitments independently as well.

The offline verifier authenticates the signed statement relative to that
specific job key and context. It cannot establish the pin's source, authenticate
GitHub offline, or certify the latest run. Environment variables alone can
be simulated. Reusing a superseded pin permits historical verification.
Treat the run-number and attempt policy as recipient-held state. A successful
signature establishes neither test truth nor physical execution.

The job accepts a retained predecessor through the optional repository
variable `IGNITE_PREDECESSOR` in the form `TARGET_RUN_NUMBER:RECORD_SHA256`.
Set it only from an independently checked record for that target. A stale
setting stops staging. Empty means an explicit unlinked record. No history
is fetched or inferred. Standalone verification checks the signed pointer
as data and reports `predecessor_link_verified=false`. Only graph verification
checks the other endpoint. There is no global append-only head.

## Formats and bounds

* Context and pin files are each bounded to 4,096 bytes. Use closed JSON
  objects. See the [fixture context](tests/fixtures/ignite-v1/context-98765.json).
  A production context requires `dfeen87/AILEE-Runtime-Protocol`,
  repository ID 1112431576 and owner ID 158860247. Test-only input requires
  `fixture/ignite`, IDs zero and event `synthetic`. The pin has version
  `ailee-ignite-pin/1`, exact `context`, `record_sha256` and `public_key`.
* The 131,072-byte maximum envelope contains `record`, `signature`,
  `heartbeat_base64`, `qualification_base64` in order. Artifacts are the
  exact heartbeat verification and H.5 qualification reports, at most
  4,096 and 65,536 decoded bytes. Use standard padded base64. H.5 uses
  compact key-sorted JSON with one terminal LF. No file paths or executable
  members are interpreted. The verifier checks selected report consistency,
  the 500-tick and 10-epoch profile, both controls, all 23 mutation outcomes,
  and both regtest results. The snapshot, site and JUnit report digests are
  signed references. Their underlying files are outside this envelope.
* The record uses compact JSON in the declared `Record` and `Context`
  field order in `src/ignite.rs`. All digests, keys and signatures are
  lowercase hex. The record ID is SHA-256 over ASCII `ailee-ignite-beacon/1`,
  one NUL and the exact canonical record. Ed25519 signs ASCII
  `ailee-ignite-provenance/1`, one NUL and the 64 ASCII hex digits of the
  record ID. Fixed inputs reproduce the ID. Ephemeral keys and signatures
  change. Verification checks the independently pinned key, reconstructs
  the record from the two decoded artifacts and compares every field.
* In a trusted private directory, staged bytes are synced before an exclusive
  hard link installs `ignite-RUN-ATTEMPT.json`. Existing paths are refused.
  A crash can strand a hidden temporary file. Never upload it. A missing
  final pin or failed job leaves an unusable artifact. Different runs never
  update a shared pointer. This does not guarantee storage durability,
  administrative independence or detection of all competing histories.
* The connection is at most 4,096 bytes of compact sorted-key JSON.
  `links` contains the current-to-previous `predecessor` followed by the
  previous and current `associated_web_package` edges to one named package.
  Each edge hashes its `relation`, `source_record_sha256`, `target_sha256`
  and `web_node` (null for the predecessor) before adding `link_sha256`.
  Use SHA-256 with the prefix `ailee-ignite-link/1` and one NUL. The manifest
  also contains version `ailee-ignite-graph/1` and `web_graph_sha256`. Its
  commitment uses that version and one NUL before the exact manifest bytes.
  Recipients reconstruct the only supported connection byte-for-byte.
* This deliberately finite profile requires an unlinked first record,
  a signed direct successor, distinct job keys and run IDs, the same
  repository and increasing workflow run number. Workflow numbers can
  include other events. The profile cannot prove that no run was omitted.
  A rerun requires a new attempt pin and cannot count as a second run.
  Associations are the graph author's comparison choices. CI never signs
  a claim that it ran the linked web computation. Strict 1.8G verification
  checks every package. Any failure refuses the connection and SQL rows.

## Reproduce locally

From the crate directory, use fresh paths. Only the Rust binary is needed
after compilation. These test reports use the existing synthetic H.5
fixture and simulated JUnit input. No live regtest or CI run is implied.
For this exercise the local publisher's stdout simulates the separate pin
channel. Production recipients must acquire the pins independently.

```sh
cargo build --release --locked
BIN=target/release/ailee-verify
H=tests/fixtures/ignite-v1
F=tests/fixtures/web-observation-v1
G=tests/fixtures/web-graph-v1
set -eC
mkdir -m 700 trial
"$BIN" export-ignite-beacon --fixture-context "$H/context-98765.json" \
  --heartbeat "$H/heartbeat.json" --qualification "$H/qualification.json" \
  --directory trial > trial/previous.pin
"$BIN" export-ignite-beacon --fixture-context "$H/context-98766.json" \
  --heartbeat "$H/heartbeat.json" --qualification "$H/qualification-98766.json" \
  --directory trial > trial/current.pin
"$BIN" verify-ignite-beacon --beacon trial/ignite-98766-1.json --pin trial/current.pin
"$BIN" export-web-package --snapshot "$F/synthetic-snapshot.json" \
  --receipt "$F/byte-profile-256-receipt.json" --chunk-bytes 256 --output trial/origin.aweb
"$BIN" export-web-package --snapshot "$G/mirror-snapshot.json" \
  --receipt "$F/byte-profile-256-receipt.json" --chunk-bytes 256 --output trial/mirror.aweb
set -- --pins "$G/pins.json" --package origin=trial/origin.aweb --package mirror=trial/mirror.aweb
"$BIN" export-web-graph "$@" --link origin:mirror --output trial/web.json
set -- "$@" --graph trial/web.json --web-node origin \
  --expected-graph-sha256 bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece \
  --previous trial/ignite-98765-1.json --previous-pin trial/previous.pin \
  --current trial/ignite-98766-1.json --current-pin trial/current.pin
"$BIN" export-ignite-graph "$@" --output trial/links.json
set -- verify-ignite-graph "$@" --connection trial/links.json \
  --expected-connection-sha256 9b52ace8bab428eb386921a5373b4ef32ee77d7348c2346fefb69dea2d9c5cd1
"$BIN" "$@"
"$BIN" query --sql 'SELECT b.run_number,l.relation,n.url,n.receipt_replay_verified
  FROM ignite_links l JOIN ignite_beacons b ON b.record_sha256=l.source_record_sha256
  LEFT JOIN web_graph_nodes n ON n.node_id=l.web_node AND n.package_sha256=l.target_sha256
  ORDER BY b.run_number,l.relation' -- "$@"
```

Expect web associations for runs 40 and 41 with the origin URL and replay
flag 1, plus one predecessor row with null web fields. Query results are
derived. Read the separate native `graph_report` for verified scope.
Run `cargo test --locked --test ignite --test ignite_graph` for the
multi-process exchange and refusal cases.
