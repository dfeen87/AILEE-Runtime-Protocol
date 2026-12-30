# The two archived pages contain different bytes. The recorded URLs differ.

web · Verified comparison with different bodies

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked the saved packages against the supplied fingerprints and compared the bytes of verified copies.



## WHY IT MATTERS

The comparison establishes that the copies differ. It cannot tell you which copy is correct or newer.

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
      - Archived body sizes: origin 64 B; mirror 68,584 B
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: PASS | Report policy met: true | Report authorizes retry: false
    Verified 2 of 2 packages and 1 of 1 links under policy standard.
      [PASS] Graph commitment matched: Supplied graph matched expected_graph_sha256.
      [PASS] Package mirror & byte-profile receipt: Verified 68,584 bytes; receipt replayed.
      [PASS] Package origin & byte-profile receipt: Verified 64 bytes; receipt replayed.
      [PASS] Comparison link (mirror vs origin): Archived bodies differ; recorded URLs differ; observation metadata differ; receipts differ.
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

      - Native report commitment: 53763cc50c961a956f2384c6241338918471f5d397611b175ed3e7ea41f38c9e
      - Graph commitment (expected_graph_sha256): 82f34945ed82340c9eb742beea8c991e2b568bddbda91a0ffb803fcacef9c0fb
      - Expected package SHA-256 (mirror): 921cd6caf0c66d3da1bfa4f0655320ffc9304a5b13967d6ebd9c1ccf47900cb2
      - Body SHA-256 (mirror): 9a350283a06d9e921275fcb4cd35281698b248521cce9f6a686e419ca55275cd
      - Computation receipt SHA-256 (mirror): 684f9e7e9a035f274d5b7829e904bb3aaa7a8e2aa7a01ab137e2b5f383c2f174
      - Expected package SHA-256 (origin): 2c9a7f76286fd918a377d0da98e812554f1199865260f1b72ad0b8ffa66a4d78
      - Body SHA-256 (origin): 92eeec3de829c1ea4c18edb811928707781d4a3cc85941ac2d39186cd673b796
      - Computation receipt SHA-256 (origin): 7b5ab914aedb58a808936c0d914cca18d1b9f3f9d1296836196efea43e9f4f3d
      - Comparison link SHA-256 (mirror <-> origin): 5dc8477bb104391c91616093d0331d3c3e7d0a060190d5d95bab2f4b6e4f3b90
      Reference values:
        - Recorded hostname (mirror, path/query omitted): calintio.com
        - Recorded body size (mirror): 68,584 bytes
        - Recorded hostname (origin, path/query omitted): example.org
        - Recorded body size (origin): 64 bytes
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings
      Offline replay command:
        ailee-verify verify-web-graph --graph ./graph --pins ./policies --package mirror=./mirror --package origin=./origin --expected-graph-sha256 82f34945ed82340c9eb742beea8c991e2b568bddbda91a0ffb803fcacef9c0fb
      Required offline artifacts: graph, policies, mirror, origin, expected_graph_sha256 (retained separately)
      Replace placeholder paths with your retained local files. Obtain expected_graph_sha256 separately from the graph itself. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver web --native-report result.json --evaluation-policy standard --expected-report-commitment 53763cc50c961a956f2384c6241338918471f5d397611b175ed3e7ea41f38c9e. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): c12b7ca37e921bb8a6ca1a2f1de638739e1e4e86e414009684fefdbef2574188
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
