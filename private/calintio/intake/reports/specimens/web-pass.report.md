# The two archived pages contain exactly the same bytes. The recorded URLs differ.

web · Verified

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked the saved packages against the supplied fingerprints and compared the bytes of verified copies.



## WHY IT MATTERS

You can use either saved copy when you need those exact response bytes. The live pages may have changed.

Archived bytes cannot establish who published them, whether they are current or whether the content is true.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: web | Redaction: shareable-redacted | Policy: standard
    Native result / graph_verified = true / Exit 0
      - Driver: Web comparison (web)
      - Package count: Packages 2 \u00b7 Links 1
      - Evaluation policy: standard
      - Network access: None (offline verification)
      - Declared input size: 9,667 bytes
      - Archived body sizes: origin 64 B; mirror 64 B
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: PASS | Report policy met: true | Report authorizes retry: false
    Verified 2 of 2 packages and 1 of 1 links under policy standard.
      [PASS] Graph commitment matched: Supplied graph matched expected_graph_sha256.
      [PASS] Package mirror & byte-profile receipt: Verified 64 bytes; receipt replayed.
      [PASS] Package origin & byte-profile receipt: Verified 64 bytes; receipt replayed.
      [PASS] Comparison link (mirror vs origin): Archived bodies match byte for byte; recorded URLs differ; observation metadata differ; receipts match.
      [NOT CHECKED] Live website freshness: No network request was made.
      [NOT CHECKED] Separate digest binding only: No Bitcoin anchor proof was verified for this graph.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Live freshness: Does not check whether any listed host serves these bytes today or remains reachable.
      - Publisher identity & factual truth: Identical archived copies can both be wrong or originate from the same source; publisher identity and content accuracy are unverified.
      - Historical capture & time: Offline snapshots do not authenticate the original HTTPS/TLS session or when the capture occurred.
      - Provenance, execution & independent administration: Does not establish who created the snapshots, whether pins came from independent sources, or any remote/physical execution.
      - Bitcoin anchoring & finality: No Bitcoin anchor, best-chain selection, or finality is established by this comparison graph.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: 45d0ea80b228ceb7a7d85b65fd5d141c672e233fff978546b8a1f123d96a07ec
      - Graph commitment (expected_graph_sha256): bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece
      - Manifest SHA-256: f5b8348983af9b0f1904fdcacd97a1701284aeb2607c34e94eb4c7d1888eaaa3
      - Expected package SHA-256 (mirror): 0ce04a77cdc6a952bdee2362d0025ce0a87afbea0e0048293a7090d95444ff18
      - Body SHA-256 (mirror): 92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796
      - Computation receipt SHA-256 (mirror): 7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d
      - Expected package SHA-256 (origin): 2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78
      - Body SHA-256 (origin): 92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796
      - Computation receipt SHA-256 (origin): 7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d
      - Comparison link SHA-256 (mirror <-> origin): 98b52e002415456b5d1983335c32844c2462b71dabccc6e10a175c84d39b1661
      Reference values:
        - Recorded hostname (mirror, path/query omitted): mirror.example.org
        - Recorded body size (mirror): 64 bytes
        - Recorded hostname (origin, path/query omitted): example.org
        - Recorded body size (origin): 64 bytes
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings
      Offline replay command:
        ailee-verify verify-web-graph --graph ./graph --pins ./policies --package mirror=./mirror --package origin=./origin --expected-graph-sha256 bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece
      Required offline artifacts: graph, policies, mirror, origin, expected_graph_sha256 (retained separately)
      Replace placeholder paths with your retained local files. Obtain expected_graph_sha256 separately from the graph itself. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver web --native-report result.json --evaluation-policy standard --expected-report-commitment 45d0ea80b228ceb7a7d85b65fd5d141c672e233fff978546b8a1f123d96a07ec. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): bf8c662fd50312ff6ef63de5b8737d7982bbc93b18ca2c06ce4dd1e75933eff1
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
