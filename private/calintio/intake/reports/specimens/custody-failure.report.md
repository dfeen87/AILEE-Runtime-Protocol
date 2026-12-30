# The custody records did not match the supplied references.

custody · Refused

Archived example · No live observation



## WHAT WAS CHECKED

The verifier attempted the custody chain check and stopped before it could return a result.



## WHY IT MATTERS

A record or endpoint disagreed with an independently supplied reference. Check your saved references before relying on this chain.

Signed links cannot establish ownership, the latest global state or the accuracy of the records.

The supplied error code records a refusal. No native predicate was returned.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: custody | Redaction: shareable-redacted | Policy: standard
    Native result / custody_chain_verified = no value / Exit 1
      - Driver: Custody chain (custody)
      - Native command: verify-custody-chain
      - Native error code: ERR_CUSTODY_PIN
      - Evaluation policy: standard
      - Native exit code: 1
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: FAILURE | Report policy met: false | Report authorizes retry: false
    Refused with exact native code ERR_CUSTODY_PIN. No verified result was issued.
      [NOT CHECKED] custody_chain_verified: Native verifier refused with ERR_CUSTODY_PIN.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Cause vs. intent: A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.
      - No inferred sub-reason: Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: none (refused before report emission)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, custody_endpoints_and_routes, tls_and_bearer_credentials, raw_state_snapshots
      Offline replay command:
        ailee-verify verify-custody-chain --help
      Required offline artifacts: Original evidence files (retained separately), Independently obtained caller pins
      Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.
    
    Canonical report digest (excluding report_sha256): 45366814fe4cf1bb54b83926d59b52654b3e5a4d361cf5e2afe878807b191093
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
