# The verifier could not confirm the group record.

collective · Refused

Archived example · No live observation



## WHAT WAS CHECKED

The verifier attempted the collective inclusion check and stopped before it could return a result.



## WHY IT MATTERS

The error alone cannot identify which check failed. It gives no assurance about the group signatures or Bitcoin inclusion.

Bitcoin regtest is an isolated test network. This check establishes no mainnet finality, payment or independent operation.

The supplied error code records a refusal. No native predicate was returned.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: collective | Redaction: shareable-redacted | Policy: standard
    Native result / bitcoin_inclusion_verified = no value / Exit 1
      - Driver: Collective inclusion (collective)
      - Native command: verify-collective-package
      - Native error code: ERR_COLLECTIVE
      - Evaluation policy: standard
      - Native exit code: 1
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: FAILURE | Report policy met: false | Report authorizes retry: false
    Refused with exact native code ERR_COLLECTIVE. No verified result was issued.
      [NOT CHECKED] bitcoin_inclusion_verified: Native verifier refused with ERR_COLLECTIVE.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Cause vs. intent: A refusal establishes only that the verifier rejected the supplied input and pins; it cannot prove whether a mismatch was accidental or adversarial.
      - No inferred sub-reason: Only the exact native error code is recorded; no unverified specific failure cause is guessed from a generic error.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: none (refused before report emission)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination
      Offline replay command:
        ailee-verify verify-collective-package --help
      Required offline artifacts: Original evidence files (retained separately), Independently obtained caller pins
      Help lists the options only. Reuse the exact refused input, original arguments and independent pins offline. Compare the exit status and error code. The code alone cannot reconstruct those inputs.
    
    Canonical report digest (excluding report_sha256): f64de83856b46b652379411fdd02e41d42977b630d0c17aaf70eb2fc6d4fb293
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
