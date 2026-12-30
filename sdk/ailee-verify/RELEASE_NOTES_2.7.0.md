# AILEE Verify 2.7.0 • Private Operator Connectivity Beta

## Release scope

This release advances the separate Calintio customer/operator connectivity companion.
The native crate is versioned to 2.7.0 with no change to verification algorithms,
dependencies, command contracts, report templates, receipt formats, frozen conformance
vectors, Bitcoin proof semantics or Runtime 51.0.0. Report metadata identifies the
actual generating version; native verdicts and commitments remain authoritative.

The Apple Silicon macOS private beta pins the exact published 2.6.0 verifier
(SHA-256 `1508259ebf757bda9a749b73780e608001855b3576f19b86200cd4d3bf6bd6a7`).
It is separately distributed, not included in the native crate.

## What's new in the companion

- Guided customer/operator pairing with separate local identities, case stores and
  explicit comparison and confirmation.
- Five supported verification workflows with signed offers and bounded capacity,
  explicit metadata and evidence disclosure, independent acceptance and execution,
  encrypted handoffs, automatic receipt delivery and independent recipient replay.
- Adaptive idle polling, responsive active waits, pause/resume and explicit waiting,
  connection, cancellation, expiry and recovery states.
- Separate local terminal and browser controls; no wallet, account, payment or
  manual ZIP exchange for the qualified free sample workflow.
- A public offline Calintio walkthrough using archived reports, not live dispatch.

## Qualification

The frozen revised one-Mac pilot passed 524 checksums, 60 companion tests,
354 native Rust tests, 43 conformance cases, 20 archived receipt replays and
72 reproducible report exports. A separate extraction passed 60 companion tests,
43 vectors, all 20 archived replays and 10 fresh desktop/mobile sample deliveries
and replays, and 33 automated walkthrough scans.

In two short measured idle windows, idle HTTP traffic fell from 110,253 to
13,842 bytes/minute (about 87%); operator CPU time fell from 4.89 to 0.75 seconds
over 120 seconds. Median active transition latency fell from 994 to 245 ms
(40 observations). Initial discovery after sustained idle took about 3.6 seconds.
These are local fixture measurements, not WAN, production throughput, energy
or financial-savings claims. Five customer controls per check exclude setup.

## Boundaries and next gates

Only private local rehearsal on Apple Silicon macOS is qualified. Separate human
administration, off-host connectivity, WAN, fresh installation, Linux companion
packaging, physical-device accessibility, notarization and operational distribution
remain unqualified. No public dispatch, real payments, wallet access, earnings,
paid infrastructure or Bitcoin consensus change is introduced.

The public walkthrough uses archived sample files; it does not pair or contact an
operator or issue receipts. Keep original evidence, keys, consent and case data local.
For the reviewed pilot and source guidance see the repository's
[private connectivity guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/private/calintio/PRIVATE_CONNECTIVITY.md).

## Versioned release checks

The versioned 2.7.0 native release build passed 354 tests, 43 frozen vectors and locked offline package verification. All 18 report scenarios reproduced the same native outputs and derived interpretations as 2.6.0, aside from the truthful generator version and resulting report digest; both report digest sets independently validated. The repository-layout launcher tests passed 6/6. The separately distributed frozen beta ZIP remains byte-identical to ASTRA's revised archive (SHA-256 `a44144d921cb05b4afb8ec7d63633106918191a4c7274955170e70d846a2ce9e`).
