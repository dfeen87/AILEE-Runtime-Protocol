# Verifiable web evidence graph v1

1.8G is an offline research profile over [1.8F packages](WEB_PACKAGE_V1.md).
Each node names one exact package. Each undirected link asks the recipient
to compare two nodes. The verifier computes the comparison only after
independently verifying both packages. A verified link reports four
separate comparisons for URL, body, observation and receipt equality.
A result of false for every equality is a valid comparison.

A graph can describe material from multiple URLs or contributors. IDs are
labels. They authenticate neither the operator nor independent administration.
No link establishes a hyperlink, chronology, causation, endorsement or
transitive relation. A graph with three links authorizes no additional
inferences about other pairs.

## Run the fixed two-URL example

From the crate directory, use fresh output paths. These two synthetic
snapshots name different hosts and contain the same bytes. The commands
read local files only. The public pins are for this example alone.

```sh
cargo build --release --locked
BIN=target/release/ailee-verify
F=tests/fixtures/web-observation-v1
G=tests/fixtures/web-graph-v1
"$BIN" export-web-package --snapshot "$F/synthetic-snapshot.json" \
  --receipt "$F/byte-profile-256-receipt.json" --chunk-bytes 256 --output origin.aweb
"$BIN" export-web-package --snapshot "$G/mirror-snapshot.json" \
  --receipt "$F/byte-profile-256-receipt.json" --chunk-bytes 256 --output mirror.aweb
"$BIN" export-web-graph --pins "$G/pins.json" --package origin=origin.aweb \
  --package mirror=mirror.aweb --link origin:mirror --output graph.json
```

The transferable files are `graph.json`, `origin.aweb` and `mirror.aweb`.
In a real exchange the recipient obtains the expected graph commitment,
package and body digests, and any applicable tip pins through independent
authenticated channels. Choose the workload, parameters and anchor policy
locally. A pins file supplied by the sender cannot establish that independence.

```sh
ROOT=bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece
set -- verify-web-graph --graph graph.json --expected-graph-sha256 "$ROOT" \
  --pins "$G/pins.json" --package origin=origin.aweb --package mirror=mirror.aweb
"$BIN" "$@"
"$BIN" query --sql 'SELECT a.url, b.url, e.same_body, e.same_observation, e.same_receipt
  FROM web_graph_links e
  JOIN web_graph_nodes a ON e.left_id = a.node_id
  JOIN web_graph_nodes b ON e.right_id = b.node_id
  WHERE e.link_verified = 1' -- "$@"
"$BIN" "$@" --explore
```

The SQL row should contain `https://mirror.example.org/`,
`https://example.org/`, `1`, `0`, `1`. The expected link commitment is
`98b52e002415456b5d1983335c32844c2462b71dabccc6e10a175c84d39b1661`.

## Local policy and bounds

See [the complete example](tests/fixtures/web-graph-v1/pins.json). The
closed JSON object has version `ailee-web-graph-pins/1` and a `nodes`
array of objects with `id` and `policy`. Supply exactly one policy and
one explicit `--package ID=FILE` for every graph node. Paths come only
from the local CLI. The graph and pins contain no path references. The
verifier never searches for files, follows a recorded URL or runs package
content. Select trusted parent directories for all local inputs and outputs.

* Require `expected_package_sha256`, `expected_sha256` (body),
  `workload` equal to `ailee-web-byte-profile/1`, and a power-of-two
  `chunk_bytes` from 256 through 65,536 for each node.
* For a proof also require `anchor_target` equal to `observation` or
  `receipt`, `minimum_confirmations` from 1 through 10,000 and
  `trusted_mainnet_tip` in display order. Only for a single easy-target
  test header, substitute `expected_synthetic_tip` with minimum 1. A
  synthetic proof can never qualify for mainnet. Omit all anchor fields
  for an unanchored package. Unknown, duplicate or null fields are refused.
* Use 2–16 nodes with distinct package commitments and 1–32 distinct
  comparison links. IDs match `[a-z][a-z0-9_-]{0,31}`. Repeating a package
  under another ID is refused. Different encodings of the same observation
  can have distinct package commitments. A count of packages therefore says
  nothing about the number of independent observations.
* Limit the graph to 16 KiB, local pins to 32 KiB and each 1.8F package
  to 2,393,102 bytes including framing. Each body is at most 1 MiB.
  Graph export verifies all inputs before exclusive file creation. Existing
  paths are refused. An interrupted write can leave an incomplete file.

## Canonical graph and link commitments

The detached manifest is compact UTF-8 JSON with the exact field order
shown below. The display newline is excluded. Require literal ASCII,
lowercase 64-character hex digests and no whitespace, escape substitutions,
extra fields or duplicate keys.

```json
{"version":"ailee-web-graph/1","nodes":[{"id":"mirror","package_sha256":"0ce04a77cdc6a952bdee2362d0025ce0a87afbea0e0048293a7090d95444ff18"},{"id":"origin","package_sha256":"2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78"}],"links":[{"left":"mirror","right":"origin","link_sha256":"98b52e002415456b5d1983335c32844c2462b71dabccc6e10a175c84d39b1661"}]}
```

1. Sort nodes by ascending ASCII ID. Each `package_sha256` is the
   domain-separated 1.8F manifest commitment covering every exact member.
2. For each pair require `left < right` and both IDs in the node set.
   Sort links by the ordered tuple `(left, right)`. Export accepts either
   direction and normalizes it. Verification requires canonical order.
3. Compute `link_sha256` over ASCII `ailee-web-comparison/1`, one zero byte,
   then the compact JSON array of the two complete node objects in that
   order, using SHA-256. The pair includes both IDs and both commitments.
4. Compute `graph_sha256` over ASCII `ailee-web-graph/1`, one zero byte,
   then the exact canonical manifest bytes, using SHA-256. The manifest
   commits to the full membership including isolated nodes and the exact
   link set. It contains neither its own root nor any comparison result.

Verification checks the independent graph pin, canonical bytes, exact
local ID set and all link commitments. Each package must then match both
its graph entry and its independently chosen policy. The verifier rehashes
the snapshot, replays the full receipt and checks any supplied proof
through the same 1.8F path. No cache result replaces this check.

## Reading results and isolating changes

A successful verification exits 0 with `graph_verified=true`. By default
any package failure stops verification with no report or SQL rows. Use
`--diagnose` explicitly to inspect remaining members. A partial diagnostic
exits **3**, including after a SQL query or normal explorer exit. It has
`graph_verified=false` and `assessment=incomplete_graph_diagnostic`.
An incorrect graph pin, malformed structure, invalid link commitment or
incomplete local ID mapping always fails without a graph report. A missing
file at an explicitly mapped path is a member failure. Verification errors
exit 1 and CLI usage errors exit 2.

A rejected node retains only its expected identity, refusal and status
flags. Incident links have `status=invalid_endpoint` and null comparisons.
Endpoint hashes still identify what the graph expects. Only successful
nodes expose actual package or evidence fields. An isolated failed node
still prevents complete success. To accept a replacement, check the new
package separately, choose its new policy and export a new graph. Obtain
the new expected graph commitment independently.

The four-node test replaces B with another valid package for the same
body and deterministic receipt, recorded at a different URL.

| Pair | Original | Replacement under old graph | Newly pinned graph |
|---|---|---|---|
| A–B | Verified | Invalid endpoint | New link digest |
| B–C | Verified | Invalid endpoint | New link digest |
| C–D | Verified | Verified | Same link digest and results |

Run `cargo test --locked --test web_graph` for this case, exact-byte
mutations, coherently rehashed false output, synthetic inclusions and the
16-node, 32-link limit.

## SQL and interactive exploration

`web_graph_nodes` is keyed by `node_id`. Inspect `package_verified`,
`observation_assessment`, `independent_content_digest_matched`,
`receipt_replay_verified`, `anchor_target`, `anchor_digest`,
`anchor_assessment` and `mainnet_anchored` separately. The native binding
uses the label `computation` for a receipt. Absent proof fields are null.
`web_graph_links` is keyed by `link_sha256`. Join on `left_id` and
`right_id` as above. The four comparisons use exact recorded URL strings,
actual decoded body bytes, observation digests and typed receipt digests.
SQL uses integers for booleans. Filter on `link_verified` to select usable
links. SQL output is derived and the native `graph_report` stays separate
even when a column alias claims success. The existing read-only query
authorizer and budgets apply.

In the offline explorer, action 15 displays the graph, 16 selects a
verified node and lists its neighbors, and 17 queries the graph.
Selection loads a working copy with that node's receipt and any separate
proof. A rejected selection clears prior evidence. Ordinary capture and
computation actions affect the working copy alone. Graph views describe
the bytes checked at load time. Re-run verification after files change.

All graph observations are offline consistency checks. A recorded URL,
certificate hash or timestamp cannot authenticate a past capture, a
publisher or a webpage claim. Replay establishes deterministic agreement
on the supplied bytes. It provides no evidence of past or physical
execution. Inclusion applies only to the selected digest under the
specified tip policy. Neither another node with the same receipt nor
the link or the graph inherits that proof. No Bitcoin finality or
operational authority follows.
