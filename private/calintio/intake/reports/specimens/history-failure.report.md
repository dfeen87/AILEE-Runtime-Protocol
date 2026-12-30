# Cryptographic signature verification failed.

history · Refused

Archived example · No live observation



## WHAT WAS CHECKED

The verifier attempted the history replay check and stopped before it could return a result.



## WHY IT MATTERS

A required signature did not match the supplied key. Do not rely on this record as authenticated.

The record alone cannot establish whether events are missing or when the work ran.

The supplied error code records a refusal. No native predicate was returned.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: history | Redaction: shareable-redacted | Policy: standard
    Native result / replay_verified = no value / Exit 1
      - Driver: History replay (history)
      - Native command: verify-history-interchange
      - Native error code: ERR_SIGNATURE_INVALID
      - Evaluation policy: standard
      - Native exit code: 1
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: FAILURE | Report policy met: false | Report authorizes retry: false
    Refused with exact native code ERR_SIGNATURE_INVALID. No verified result was issued.
      [NOT CHECKED] replay_verified: Native verifier refused with ERR_SIGNATURE_INVALID.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Cause vs. intent: A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.
      - No inferred sub-reason: Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: none (refused before report emission)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, history_io_values, history_nonces
      Offline replay command:
        ailee-verify verify-history-interchange --help
      Required offline artifacts: Original evidence files (retained separately), Independently obtained caller pins
      Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.
    
    Canonical report digest (excluding report_sha256): cbb8ee081cad4d79741315911824c48f92a631c947a9f6c701b3abd4792cee19
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
