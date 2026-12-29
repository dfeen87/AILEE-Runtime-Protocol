# AILEE Verify 2.4.0 · Native single-order settlement evidence

**Research release candidate for review.** This update extends the standalone
Rust verifier, not Bitcoin consensus or the independent Runtime 51.0.0,
interop SDK, and Wire Spec v1.

## New
- Native `service single-receipt` workflow for signed invoices, explicit
  customer acceptance, unsigned external-wallet payment plans, exact
  signed-transaction checks, isolated regtest submission, and portable
  offline settlement evidence.
- Shared invoice/delivery/review validation and conservative fee, depth,
  recovery and duplicate-reservation checks. Existing collective settlement
  rules remain unchanged; both research paths respect local funding
  reservations. No automatic retry, wallet custody, or operator deposit.
- One archived Web receipt suitable for identity-free offline reproduction.
  See [Single-receipt profile](SINGLE_RECEIPT_V1.md).

## Evidence and limits
The hardened research source passed 350 native tests and 43 frozen
conformance vectors on macOS and x86-64 Linux. The extracted Linux research
crate contained all 417 reviewed source/test files and reproduced the
archived Mac receipt byte for byte. Helium's isolated macOS regtest
qualification exercised all five native drivers; Linux reproduced the
archived receipt without generating another transaction. These measurements
apply to the research candidate before the version/documentation-only changes.

No mainnet broadcast, real Bitcoin spend or earnings, third-party wallet
compatibility, independent human administration, independently selected
chain tip, or production financial operation was established. An ordinary
transfer or directory proposal is not an independently verified service
payment. The published 2.3.0 crate remains unchanged.
