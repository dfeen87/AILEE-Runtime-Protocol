# The signed chain links record 1 to the expected record 3.

custody · Verified

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked signatures, sequence numbers and links between receipts starting at the retained record.



## WHY IT MATTERS

You can trace the signed records from your saved starting point to the expected endpoint without a break in the chain.

Signed links cannot establish ownership, the latest global state or the accuracy of the records.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: custody | Redaction: shareable-redacted | Policy: standard
    Native result / custody_chain_verified = true / Exit 0
      - Driver: Custody chain (custody)
      - Sequence span: seq 1 to seq 3 (3 receipts)
      - Evaluation policy: standard
      - Expected head pin supplied: Yes
      - Declared input size: 9,412 bytes
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: PASS | Report policy met: true | Report authorizes retry: false
    3 signed receipts link the retained record to the supplied end of the chain.
      [PASS] Retained anchor receipt matched: Sequence 1 anchored to retained digest.
      [PASS] Signed consecutive chain linkage: 3 receipt(s) verified (2 extension step(s)).
      [PASS] Expected terminal head pin: Sequence 3 matched expected_head_digest.
      [NOT CHECKED] State-byte transition semantics replay: Chain check verifies signed linkage only; underlying state bytes were not replayed.
      [NOT CHECKED] Live custodian latest head: Offline check cannot confirm newer receipts do not exist.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Physical custody & live head: Cannot prove which device holds the signing key today or whether head_seq is still the latest receipt.
      - Transition semantics: Checks signed chain linkage only; underlying state bytes were not replayed by verify-custody-chain.
      - Joint compromise & equivocation: Cannot detect rollback or conflicting forks if signing roles collude or are jointly compromised.
      - Execution, timing & Bitcoin finality: Does not verify execution, exact timing, complete history, independent administration, or Bitcoin finality.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: ee48aeea0f7a6945a8860c3a829b91c164121a2d4cbaa9bcc9126ce79f0c945d
      - Enrollment digest: 2791bd4394efbf10623f3cd301dc57f37ff18ff2a806b2c013403e85bc62c530
      - Retained record digest (seq 1): c96c8094f776b9d3fca4b03df64dd03fe7698f2f2324f997e45fd486da40dd2c
      - Head record digest (seq 3): cad92cf534a28ec0d202391651eb4dc7a25b23e7c5b5fe19d12be045defe1aa8
      - Run ID: acba25512100f80b56fc3ccd14c65be55d94800cda77585c5f41a887e398f9be
      - Manifest SHA-256: 2883a657b1b666c6842459133b7b4c7f0a00831abb1f24493f5e4ab11eed0fc7
      Reference values:
        - Custodian ID: cust-fixture
        - Peer ID: a
        - History ID: 0123456789abcdef0123456789abcdef
        - Terminal witness head count: 0
        - Terminal accepted head version: 0
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, custody_endpoints_and_routes, tls_and_bearer_credentials, raw_state_snapshots
      Offline replay command:
        ailee-verify verify-custody-chain --receipts ./chain --custodian-key "$CUSTODIAN_KEY" --custodian-id cust-fixture --run-id acba25512100f80b56fc3ccd14c65be55d94800cda77585c5f41a887e398f9be --peer-id a --enrollment-digest 2791bd4394efbf10623f3cd301dc57f37ff18ff2a806b2c013403e85bc62c530 --retained-seq 1 --retained-digest c96c8094f776b9d3fca4b03df64dd03fe7698f2f2324f997e45fd486da40dd2c --expected-head-seq 3 --expected-head-digest cad92cf534a28ec0d202391651eb4dc7a25b23e7c5b5fe19d12be045defe1aa8
      Required offline artifacts: chain, custodian_key (retained separately), enrollment_digest & retained anchor pins, expected_head_seq & expected_head_digest (if checking terminal head)
      Set CUSTODIAN_KEY to the independently retained 64-character hexadecimal public key. Check the anchor and any expected head against your separate records. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver custody --native-report result.json --evaluation-policy standard --expected-report-commitment ee48aeea0f7a6945a8860c3a829b91c164121a2d4cbaa9bcc9126ce79f0c945d. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): f8b01e35b4a57b6e7ae039f2b27e1c4beddc296141258e12761ce3207961c133
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
