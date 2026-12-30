# The calculation matched the receipt for all 68,584 bytes across 17 chunks.

reuse · Verified

Archived example · No live observation



## WHAT WAS CHECKED

The verifier recalculated the byte statistics and fingerprints of a saved page and compared them with the receipt.



## WHY IT MATTERS

You can reproduce the recorded result using the saved bytes that match the expected fingerprint.

A matching computation cannot establish the source of the bytes, the truth of the page or who ran it first.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: reuse | Redaction: shareable-redacted | Policy: standard
    Native result / local_deterministic_output_matched = true / Exit 0
      - Driver: Computation replay (reuse)
      - Workload: ailee-web-byte-profile/1
      - Input snapshot body: 68,584 bytes (chunk 4,096 B)
      - Evaluation policy: standard
      - Replayed this action (native): true
      - Byte histogram: Omitted (shareable-redacted; committed by result_sha256)
      - Declared input size: 95,568 bytes
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: PASS | Report policy met: true | Report authorizes retry: false
    The byte profile for 68,584 bytes matched the saved receipt.
      [PASS] Snapshot body digest consistency: 68,584 bytes rehashed internally.
      [PASS] Independent expected body SHA-256 pin: Snapshot body matched caller-supplied expected-sha256.
      [PASS] Deterministic byte-profile reproduction: 17 chunks of up to 4,096 bytes. Valid UTF-8 = true. Distinct byte values = 108.
      [NOT CHECKED] Original remote executor identity: Local replay never verifies who originally computed the receipt.
      [NOT CHECKED] Energy or hardware cost savings: No power measurement was performed.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Original remote executor: Reproducing the output locally proves byte consistency only, not who originally executed the calculation.
      - Energy & compute claims: Does not measure power, joules, hardware cost, or net energy savings.
      - Snapshot provenance, freshness & truth: Snapshot hostname, timestamp, TLS claim, and content accuracy are unauthenticated offline metadata.
      - Execution history & Bitcoin anchor: No dual-clock execution history, independent administration, or Bitcoin anchor is verified here.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: de9a03d75d2e569c8d3fae36cd16ef5ba8acfe9ed6678d6b9946db3738ba9050
      - Expected body SHA-256: 9a350283a06d9e921275fcb4cd35281698b248521cce9f6a686e419ca55275cd
      - Observation SHA-256: 3ef8ef218a9b7720760e08df453176162d03b780c4678729c1237e6694cde88f
      - Policy SHA-256: 8592a3b15cee7e9b737d66ccbf3bb3672712b26f0331bd838dfb7737e57799a8
      - Request SHA-256: 44ffd73ca83bf7aa1fd9b238deec81f5f761bea5712fe7cda55bac3394a105d5
      - Result SHA-256: bcb143a587739750da7b51446f49a9f73603b2c1f75507bc75b439ffcba355f4
      - Receipt SHA-256: 684f9e7e9a035f274d5b7829e904bb3aaa7a8e2aa7a01ab137e2b5f383c2f174
      - Chunk root SHA-256: 86ee22b35c76e9f808abff0812237ae53556877c9b44190bdae701971dc3f23e
      - Manifest SHA-256: 7cbc86bcff6463825a3e4a1180681a900f16e47a832a3ccc05f6f068d9074793
      Reference values:
        - Recorded hostname (path/query omitted): calintio.com
        - Claimed snapshot time (unverified UTC): 2026-12-29T03:22:34Z
        - Workload: ailee-web-byte-profile/1
        - Body bytes: 68,584
        - Chunk bytes / count: 4,096 B / 17 chunks
        - Valid UTF-8: true
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings, byte_histogram, remote_ip, tls_leaf_certificate_sha256
      Offline replay command:
        ailee-verify verify-web-computation --snapshot ./snapshot --receipt ./receipt --expected-sha256 9a350283a06d9e921275fcb4cd35281698b248521cce9f6a686e419ca55275cd --chunk-bytes 4096
      Required offline artifacts: snapshot, receipt, expected-sha256 (retained separately), chunk-bytes
      The 256-entry byte histogram is never expanded into shareable text; verify result_sha256 by replaying locally. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver reuse --native-report result.json --evaluation-policy standard --expected-report-commitment de9a03d75d2e569c8d3fae36cd16ef5ba8acfe9ed6678d6b9946db3738ba9050. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): 5251dab04b987106a8d87d1cf0b59e326a74478e4cc8d82322e8c2c6c40e4827
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
