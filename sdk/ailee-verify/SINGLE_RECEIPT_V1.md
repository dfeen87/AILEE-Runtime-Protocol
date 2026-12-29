# Native single-order payment receipts · research profile v1

The Unix command group `ailee-verify service single-receipt` is intentionally
limited to disposable Bitcoin regtest. It is separate from `ailee-service/2`
collective batches and makes no production payment, escrow, actual earnings
or wallet compatibility claim.

| Subcommand | Research purpose |
|---|---|
| `invoice` | Sign an invoice for one completed, reviewed delivery. |
| `accept` | Explicitly accept the invoice and prepare an unsigned payment plan. |
| `check-signed` | Offline verification of the exact external-wallet signed transaction. |
| `submit` | Explicit regtest-only submission; records intent before broadcast, observe rather than retry an uncertain attempt. |
| `build-proof` | Read a local regtest node; distinguish pending, stale, conflicting and ready-for-offline-verification evidence. |
| `verify` | Identity-free offline replay; check the signed order, delivery, invoice, acceptance, transaction and included history against a supplied tip. |

No payment is initiated by ordinary request discovery or receipt verification.
The customer controls the wallet and chooses whether to sign. The transaction
profile requires a compatible P2WPKH external signer supporting PSBT inspection,
exact fee/change and a 32-byte OP_RETURN commitment. Consumer exchange or
wallet-provider compatibility is not assumed. No operator deposit or custody.
A verified receipt is evidence under the supplied pins, not financial income
or a guarantee of independently selected chain state. Native batch rewards
remain unchanged; refunds after settlement are out of protocol.

## Offline archived example

From the crate checkout or unpacked crate, with Rust 1.93.1 and cached
locked dependencies, run:

```sh
export RUSTUP_TOOLCHAIN=1.93.1
cargo build --offline --locked
f=tests/fixtures/single-receipt-v1
target/debug/ailee-verify service single-receipt verify "$f/receipt.json" \
  --pin 732042b656134c4a1106bfda6ce00ef8f7d464bc30ccd15a01bd8a6d01c11f2c \
  --trust "$f/trust.json" --evidence "$f/evidence" \
  --tip 16e93305acb58f6d3491dc641fc2bc4fb41c0370405c7cf13941a52b572b3a75 \
  --at 1798503600 --minimum-confirmations 2
```

Expect `verified: true` and 10,000 **regtest** sats of receipt settlement
evidence, 9,632 change and 368 fee. Native batch earned sats remain zero;
actual earnings remain unproven. The supplied pins and keys are archived
fixture expectations, not independent chain selection or operator
administration. No node, wallet, network access, signing or new transaction
is needed for this replay. The underlying Web delivery was verified against
synthetic authorized evidence.
