# The calculation matched the receipt. The input still needs independent confirmation.

reuse · Incomplete

Archived example · No live observation



## WHAT WAS CHECKED

The verifier recalculated the byte statistics and fingerprints of a saved page and compared them with the receipt.



## WHY IT MATTERS

To confirm you used the intended page, compare its fingerprint with one you saved separately.

A matching computation cannot establish the source of the bytes, the truth of the page or who ran it first.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: reuse | Redaction: shareable-redacted | Policy: standard
    Native result / local_deterministic_output_matched = true / Exit 0
    Policy note: An expected digest is required to confirm the intended input.
      - Driver: Computation replay (reuse)
      - Workload: ailee-web-byte-profile/1
      - Input snapshot body: 68,584 bytes (chunk 4,096 B)
      - Evaluation policy: standard
      - Replayed this action (native): true
      - Byte histogram: Omitted (shareable-redacted; committed by result_sha256)
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: INDETERMINATE | Report policy met: false | Report authorizes retry: false
    The byte profile for 68,584 bytes matched the saved receipt.
      [PASS] Snapshot body digest consistency: 68,584 bytes rehashed internally.
      [NOT CHECKED] Independent expected body SHA-256 pin: No independent expected-sha256 pin was supplied.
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

      - Native report commitment: 9736c18bd20cab0204e55e27b3509db824c01220e3869b865b11fc5795ed4d24
      - Expected body SHA-256: 9a350283a06d9e921275fcb4cd35281698b248521cce9f6a686e419ca55275cd
      - Observation SHA-256: 3ef8ef218a9b7720760e08df453176162d03b780c4678729c1237e6694cde88f
      - Policy SHA-256: 8592a3b15cee7e9b737d66ccbf3bb3672712b26f0331bd838dfb7737e57799a8
      - Request SHA-256: 44ffd73ca83bf7aa1fd9b238deec81f5f761bea5712fe7cda55bac3394a105d5
      - Result SHA-256: bcb143a587739750da7b51446f49a9f73603b2c1f75507bc75b439ffcba355f4
      - Receipt SHA-256: 684f9e7e9a035f274d5b7829e904bb3aaa7a8e2aa7a01ab137e2b5f383c2f174
      - Chunk root SHA-256: 86ee22b35c76e9f808abff0812237ae53556877c9b44190bdae701971dc3f23e
      Reference values:
        - Recorded hostname (path/query omitted): calintio.com
        - Claimed snapshot time (unverified UTC): 2026-12-29T03:22:34Z
        - Workload: ailee-web-byte-profile/1
        - Body bytes: 68,584
        - Chunk bytes / count: 4,096 B / 17 chunks
        - Valid UTF-8: true
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings, byte_histogram, remote_ip, tls_leaf_certificate_sha256
      Offline replay command:
        ailee-verify verify-web-computation --snapshot ./snapshot --receipt ./receipt --chunk-bytes 4096
      Required offline artifacts: snapshot, receipt, expected-sha256 (retained separately), chunk-bytes
      The 256-entry byte histogram is never expanded into shareable text; verify result_sha256 by replaying locally. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver reuse --native-report result.json --evaluation-policy standard --expected-report-commitment 9736c18bd20cab0204e55e27b3509db824c01220e3869b865b11fc5795ed4d24. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): 3c0e5354b37162466662a6be0f8ed540cc140e2e1f784ec9e2b8847248002605
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
