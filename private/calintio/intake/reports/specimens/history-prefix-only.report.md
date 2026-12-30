# The supplied sequence of signed events replayed successfully. This result covers that sequence only.

history · Verified prefix only

Archived example · No live observation



## WHAT WAS CHECKED

The verifier checked the signed event sequence against the supplied trust file and replayed the recorded calculations.



## WHY IT MATTERS

This narrower check does not require a witness or a Bitcoin anchor. It cannot establish whether later events are missing.

The record alone cannot establish whether events are missing or when the work ran.

Example from saved native output. The example carries no independent proof of origin.

<details><summary>Scope, inputs and policy</summary>

    Format: ailee-evidence-report/1 | Keep the original evidence and any signed receipt
    Driver: history | Redaction: shareable-redacted | Policy: prefix-only
    Native result / replay_verified = true / Exit 0
    Policy note: REDUCED POLICY: prefix-only selected; witness, retained-head, and Bitcoin checks may be omitted.
      - Driver: History replay (history)
      - Events checked: 2
      - Profile / network label: ailee-runtime-execution/operator-v1 / synthetic-offline
      - Evaluation policy: prefix-only
      - Witness pin supplied: No (omitted)
      - Raw input/output hex: Omitted (shareable-redacted)
    

</details>

<details><summary>INDIVIDUAL CHECKS</summary>

    Status: PASS | Report policy met: true | Report authorizes retry: false
    All 2 supplied events linked and reproduced their reported outputs.
      [PASS] Signed hash chain linkage: 2 event(s) linked sequentially under pinned policy.
      [PASS] Deterministic event replay: 2 of 2 assertion output(s) matched local replay.
      [INDETERMINATE] Witness checkpoint signature: Embedded witness is present but ignored because no independent --witness-key was supplied.
      [NOT CHECKED] Continuity with retained prior checkpoint: Native retained_relation: unpinned.
      [NOT CHECKED] Bitcoin checkpoint anchor: No Bitcoin anchor proof was supplied.
      [NOT CHECKED] Complete history / omitted suffix: omitted_suffix=unknown; time_evidence=missing.
    

</details>

<details><summary>LIMITS AND ASSUMPTIONS</summary>

      - Completeness & omission: Does not prove this package contains every event; later or omitted events remain unknown.
      - Global non-equivocation: A valid witness signature here cannot rule out a conflicting checkpoint signed for another recipient.
      - Historical & physical execution: Local deterministic replay confirms byte math only, not where, when, or on what runtime the event originally ran.
      - Bitcoin anchor, authority & independence: Does not authorize local execution, prove independent administration, or verify a Bitcoin anchor unless separately pinned.
    

</details>

<details><summary>OFFLINE REPLAY</summary>

      - Native report commitment: bf12639a0de96f9aa3ea5fdae36fe29e89c185ce8dda4f535f3fd46fde55f5e3
      - Package SHA-256: 470aa002c5ef36b01feeabc92a2329121fb0ede39c22fd6b7fe64914087a8970
      - Trust file SHA-256: 52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94
      - Policy digest: 193d836739972aa7604a10482b47b6b576a8624ffd5c689ad25c5b0bcbe02258
      - Manifest digest: 4fc290ae0fe02bffcd9dc9a4cbdb530dafc786e1b14599abe5e04f2b8fc00c8e
      - Head event digest: 01f62c92b2606192b3bb433ddb38e8f4926824c5f6d4189cae1dc41301862a16
      - Checkpoint digest: b408e7732566071de781bae351057d2aef2ce49e8c0a66983e662cc665fed233
      - Role key ID (root_kid): 633b33df10b65c9fdf63e09b4ba7dbd4b44928987845ccd4a6f3ae9f2b2a4685
      - Role key ID (issuer_kid): fa0a476a584370f54e0486c9a4c37afccf7dc092c5329b16434da2757cf4d2a8
      - Role key ID (executor_kid): ca57e5a047cf266e5deae7c0bd54839c9174bf7803f342add12c9391e5a14d43
      - Event 1 module SHA-256: f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba
      - Event 2 module SHA-256: 887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0
      Reference values:
        - History ID: a1b2c3d4e5f60718293a4b5c6d7e8f90
        - Profile: ailee-runtime-execution/operator-v1
        - Network label: synthetic-offline
        - Epoch: 1
        - Event 1 operation: add (declared node 24.3.0)
        - Event 2 operation: mul (declared node 24.3.0)
      Redacted/omitted fields: raw_evidence_bytes, local_paths, session_tokens, tip_destination, history_io_values, history_nonces
      Offline replay command:
        ailee-verify verify-history-interchange --package ./history --history-id a1b2c3d4e5f60718293a4b5c6d7e8f90 --trust ./trust --trust-sha256 52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94
      Required offline artifacts: history, trust, history_id (retained separately), trust_sha256 (retained separately), witness key, prior checkpoint and Bitcoin tip only if shown in the command
      Confirm the trust digest and any witness, prior checkpoint or tip pins separately. Changing pins changes the scope. Run offline from the evidence directory with the original pins. Compare the complete native JSON with the original result. The native commitment is SHA-256 of compact, recursively key-sorted UTF-8 JSON ["ailee-service/2","native-report",RESULT] followed by one LF. To check the saved result with this candidate, run ailee-verify render-report --driver history --native-report result.json --evaluation-policy prefix-only --expected-report-commitment bf12639a0de96f9aa3ea5fdae36fe29e89c185ce8dda4f535f3fd46fde55f5e3. This checks the result digest only.
    
    Canonical report digest (excluding report_sha256): 9a680532c8068bf5a5813586897affb6100d847f9903bc049b02b632c49eef58
    Generator: ailee-verify 2.6.0 / ailee-report-templates/1 (en-US-fixed)

</details>
