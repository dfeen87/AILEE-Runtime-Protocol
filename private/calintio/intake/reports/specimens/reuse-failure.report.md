# The verifier could not confirm the calculation.

reuse · Refused

Archived example · No live observation



## WHAT WAS CHECKED

The verifier attempted the computation replay check and stopped before it could return a result.



## WHY IT MATTERS

The error does not identify the failed check. It cannot tell you whether repeating the calculation would produce a different answer.

A matching computation cannot establish the source of the bytes, the truth of the page or who ran it first.

The supplied error code records a refusal. No native predicate was returned.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: reuse | Redaction: shareable-redacted | Policy: standard
    Native result / local_deterministic_output_matched = no value / Exit 1
      - Driver: Computation replay (reuse)
      - Native command: verify-web-computation
      - Native error code: ERR_WEB_COMPUTATION
      - Evaluation policy: standard
      - Native exit code: 1
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: FAILURE | Report policy met: false | Report authorizes retry: false
    Refused with exact native code ERR_WEB_COMPUTATION. No verified result was issued.
      [NOT CHECKED] local_deterministic_output_matched: Native verifier refused with ERR_WEB_COMPUTATION.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Cause vs. intent: A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.
      - No inferred sub-reason: Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: none (refused before report emission)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings, byte_histogram, remote_ip, tls_leaf_certificate_sha256
      Offline replay command:
        ailee-verify verify-web-computation --help
      Required offline artifacts: Original evidence files (retained separately), Independently obtained caller pins
      Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.
    
    Canonical report digest (excluding report_sha256): ac682674de3ffa80db4d111f9406c1da87ebb32201d497334870a9ca4aa43d46
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
