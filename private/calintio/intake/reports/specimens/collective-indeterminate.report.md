# Collective package checks passed, but Bitcoin inclusion was not verified.

collective · Incomplete

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked member signatures and agreed fee limits, then replayed the simulated group records.



## WHY IT MATTERS

You can check the signed group record. Without an inclusion proof, you cannot place its fingerprint in a Bitcoin block.

Bitcoin regtest is an isolated test network. This check establishes no mainnet finality, payment or independent operation.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: collective | Redaction: shareable-redacted | Policy: standard
    Native result / bitcoin_inclusion_verified = false / Exit 0
    Policy note: Native checks completed for package checks, but bitcoin_inclusion_verified is false because no regtest proof was supplied. Standard policy marks this INDETERMINATE.
      - Driver: Collective inclusion (collective)
      - Roster & records: 4 members, 16 scoped records, 4 unique payloads
      - Evaluation policy: standard
      - Regtest proof supplied: No (omitted)
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: INDETERMINATE | Report policy met: false | Report authorizes retry: false
    4 members signed the plan. Replay covered 16 records and 4 distinct payloads.
      [PASS] Member P-256 signatures & consent limits: 4 roster member(s) checked against policy and review pins.
      [PASS] Immutable transcript prefix replay: 16 scoped records across 4 unique payloads.
      [NOT CHECKED] Bitcoin regtest inclusion proof: No --regtest-proof or --trusted-regtest-tip was supplied.
      [NOT CHECKED] Bitcoin mainnet anchor / real settlement: mainnet_anchored=false; broadcast=false; modeled fees are simulation figures only.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Regtest simulation & modeled fees: Regtest inclusion is isolated test evidence only (mainnet_anchored=false). Modeled fee numbers are not real fees paid, savings, or earnings.
      - Chain selection & finality: Checking headers against a caller-supplied regtest tip does not verify global best-chain selection, consensus validity, or irreversible finality.
      - Freshness, execution & independence: Does not verify live freshness, external execution, independent administration, or operational authority.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: a11a9c8592c234dc7bf3e8475c2c78d2105892acffa6d795188f7a2c0c50a3a2
      - Policy pin: 9a58964ae186f59b668397261ff80832a9360b86593a3e8119d25d5e8c0e0cb9
      - Commitment pin: a6370ad52ad70d1a4727e5ffa02d3c7e069a362642d323782b84f2da6006ca62
      - Review pin: 4fcd22a82759a64476b1576130560dc296576edaf911b56eed4a9474711efb1c
      Reference values:
        - Broadcast flag: false
        - Modeled fee (simulation only, not real payment): 234 vB at 2,000 msat/vB. Modeled fee 468 sat (ceiling 500 sat)
        - Modeled comparison (simulation only, not savings): separate 1,872 modeled sat vs shared 468 modeled sat (difference 1,404 modeled sat)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination
      Offline replay command:
        ailee-verify verify-collective-package --plan ./plan --package ./package --policy-pin 9a58964ae186f59b668397261ff80832a9360b86593a3e8119d25d5e8c0e0cb9 --commitment-pin a6370ad52ad70d1a4727e5ffa02d3c7e069a362642d323782b84f2da6006ca62 --review-pin 4fcd22a82759a64476b1576130560dc296576edaf911b56eed4a9474711efb1c
      Required offline artifacts: plan, package, policy_pin, commitment_pin, review_pin (retained separately), inclusion & trusted_regtest_tip (for regtest inclusion check)
      Obtain policy, commitment, review and any regtest tip pins independently of the package. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver collective --native-report result.json --evaluation-policy standard --expected-report-commitment a11a9c8592c234dc7bf3e8475c2c78d2105892acffa6d795188f7a2c0c50a3a2. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): f90f19a866a3052731e5ec897d82636ec02c0d90e836449d38810fca6a6aca68
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
