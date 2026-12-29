# AILEE Verify 2.5.0-rc.1 • Private customer settlement

The original exchange order is still an unpaid offline rehearsal. A verified result
can now be followed by a separate direct invoice in disposable regtest. This
release candidate introduces no mainnet signing or submission, escrow, customer
deposit to the operator, token, new consensus rule or batch reward. An invoice is
a request. An acceptance reserves a specific input locally. Neither pays anyone.

## Added Unix commands

All commands below follow `ailee-verify service single-receipt`. Run each
with `--help` for required paths, quantities and time inputs.

- `check-review` replays the delivery against the operator's own pin, role
  trust and evidence. It checks the signed customer journal through exactly
  the matching review event. Use a fresh service identity for each case.
  The receipt includes that signed history, so never send a general-use journal.
- `inspect-invoice` is read-only. It requires the customer's local reviewed
  order, current registration, exact peer-confirmed destination, matching
  quote and dispatch, live invoice window at the caller's reference time and
  a confirmation policy. It makes no reservation.
- `check-plan` reconstructs the canonical single-input P2WPKH PSBT from both
  signed documents, checks the exact file and caller policy, and reports
  destination, fee, change, txid and 32-byte commitment. Add `--check-utxo`
  to check live regtest funding on local Core. The offline form does not
  establish funding. Always compare against the previously retained order,
  approved txid, invoice and independently obtained addresses. The wallet
  must establish ownership of funding and any change. Never infer ownership
  from a PSBT. Raw PSBT files here are base64 text without a BOM.
- `recover --pin PIN` reads the transactional journal copies created by
  this candidate. Before submission it can reproduce an unsigned plan.
  Once intent exists, observe only. No PSBT is returned after intent.
  Earlier journals do not contain recoverable invoice or acceptance copies.
  Preserve original files and do not recreate an order after an ambiguous attempt.

Existing commands and the [v1 receipt format](SINGLE_RECEIPT_V1.md) remain
available. `check-signed` verifies the exact signed transaction, not chain
admission. Only explicit `submit` with a matching txid can broadcast via this
profile. Observe with `build-proof`. Require a separate identity-free
`verify` with a recipient-selected active tip and local evidence. Historical
receipts are tip-relative. Confirm depth again after a chain change. Hold an
unresolved payment, remove current credit if its block is detached and never
retry blindly. Funding and payment proof paths are limited to 2,016 headers each.
Journal ticks order local decisions. Reference seconds and Bitcoin chain data
have distinct roles. None prove independent administration.

## Scope

The private Calintio preview and regtest qualification tools live outside
the crate in the private source checkout. The public Explorer, directory,
five drivers, collective profile and frozen v1 vectors are unchanged.
The preview uses a separate Bitcoin Core 30.2 descriptor wallet, PSBT v0,
SIGHASH_ALL, one input, exact change or an exact no-change spend, and two
confirmations. Only the controlled test workflow is in scope. Application
approval, wallet signing and permission to submit are distinct decisions.
Testing a wallet implementation does not qualify a production provider.
