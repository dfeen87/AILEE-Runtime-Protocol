# The verifier could not compare the archived pages.

web · Refused

Archived example · No live observation



## WHAT WAS CHECKED

The verifier attempted the web comparison check and stopped before it could return a result.



## WHY IT MATTERS

There is no comparison to rely on. The error alone cannot identify which input or link caused the refusal.

Archived bytes cannot establish who published them, whether they are current or whether the content is true.

The supplied error code records a refusal. No native predicate was returned.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: web | Redaction: shareable-redacted | Policy: standard
    Native result / graph_verified = no value / Exit 1
      - Driver: Web comparison (web)
      - Native command: verify-web-graph
      - Native error code: ERR_WEB_GRAPH
      - Evaluation policy: standard
      - Native exit code: 1
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: FAILURE | Report policy met: false | Report authorizes retry: false
    Refused with exact native code ERR_WEB_GRAPH. No verified result was issued.
      [NOT CHECKED] graph_verified: Native verifier refused with ERR_WEB_GRAPH.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Cause vs. intent: A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.
      - No inferred sub-reason: Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: none (refused before report emission)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, url_paths_and_query_strings
      Offline replay command:
        ailee-verify verify-web-graph --help
      Required offline artifacts: Original evidence files (retained separately), Independently obtained caller pins
      Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.
    
    Canonical report digest (excluding report_sha256): ae9757cee30910d00777ff5240086b2fedfa44c15979870853353c3024d15a9b
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
