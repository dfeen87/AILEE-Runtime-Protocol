# Only 1 of 2 packages verified. The full comparison is incomplete.

web · Incomplete

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked the saved packages against the supplied fingerprints and compared the bytes of verified copies.



## WHY IT MATTERS

You can compare only the verified pairs. A missing result for a pair tells you nothing about whether its pages match.

Archived bytes cannot establish who published them, whether they are current or whether the content is true.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: web | Redaction: shareable-redacted | Policy: standard
    Native result / graph_verified = false / Exit 3
      - Driver: Web comparison (web)
      - Package count: Packages 2 \u00b7 Links 1
      - Evaluation policy: standard
      - Network access: None (offline verification)
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: INDETERMINATE | Report policy met: false | Report authorizes retry: false
    Graph stayed incomplete (1 rejected package(s)). Only verified links can support a comparison. Exit code 3 indicates an incomplete diagnostic.
      [PASS] Graph commitment matched: Supplied graph matched expected_graph_sha256.
      [FAILURE] Package mirror: Rejected by verifier with native code ERR_WEB_PACKAGE.
      [PASS] Package origin & byte-profile receipt: Verified 64 bytes; receipt replayed.
      [NOT CHECKED] Comparison link (mirror vs origin): Endpoint verification incomplete; body comparison was not evaluated.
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

      - Native report commitment: 6df919ca3a35066c6d17a3b35cf0fdf303fc74937c44762855450599764bbf7d
      - Graph commitment (expected_graph_sha256): bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece
      - Expected package SHA-256 (mirror): 0ce04a77cdc6a952bdee2362d0025ce0a87afbea0e0048293a7090d95444ff18
      - Expected package SHA-256 (origin): 2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78
      - Body SHA-256 (origin): 92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796
      - Computation receipt SHA-256 (origin): 7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d
      - Comparison link SHA-256 (mirror <-> origin): 98b52e002415456b5d1983335c32844c2462b71dabccc6e10a175c84d39b1661
      Reference values:
        - Recorded hostname (origin, path/query omitted): example.org
        - Recorded body size (origin): 64 bytes
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings
      Offline replay command:
        ailee-verify verify-web-graph --graph ./graph --pins ./policies --package mirror=./mirror --package origin=./origin --expected-graph-sha256 bf53c3869aa59bf5f12f3dc823c36245f96efd6d3cf8aab3030f10d2ba114ece --diagnose
      Required offline artifacts: graph, policies, mirror, origin, expected_graph_sha256 (retained separately)
      Replace placeholder paths with your retained local files. Obtain expected_graph_sha256 separately from the graph itself. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver web --native-report result.json --evaluation-policy standard --expected-report-commitment 6df919ca3a35066c6d17a3b35cf0fdf303fc74937c44762855450599764bbf7d. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): ca3a93975040cf889d085a9f492d710741e27616ceabc7b7869c4be6ffc03308
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
