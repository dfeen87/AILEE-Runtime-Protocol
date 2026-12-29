# Calintio • Private premium walkthrough

AILEE Verify 2.5.0-rc.1 • regtest only • no deployment

## Try one Web comparison

On Apple Silicon macOS use the included private binary or build it from the candidate source. Install Python 3.11+, Bitcoin Core with wallet support (tested on 30.2), jq and shasum. Run `python3 -B rehearsal.py` from this directory or open `Start Calintio.command`. Add `--no-open` to the Python command to print links only. The rehearsal starts two fresh peerless nodes, a disposable faucet, test wallets and two loopback cases. It never opens your normal Bitcoin datadir. The only funded input is from the disposable faucet.

Keep the terminal open. Use the three tabs it opens. The terminal lists public keys, the funding outpoint, change address and payee for this run. Its case links carry private access tokens. Keep them off shared screens and out of messages. Files saved by the browser remain in Downloads. Use a new private folder for each run.

1. **Pair.** In Customer enter the operator's public service key. In Operator enter the buyer's public key. These are service identities, separate from Bitcoin keys. In a real independent rehearsal both people must authenticate the other key separately.
2. **Request.** In the unchanged intake choose Web, paste the customer's manifest digest and enter 10500 as the ceiling for one hour. Review and download the unsigned draft. Stop before any public signing or submission instructions. In Customer check that draft and sign the private regtest request. The public directory receives nothing. The exported ZIP contains the manifest, policy pins, file hashes, declared byte count and signed listing. Only disclose those to an authorized operator.
3. **Quote and agreement.** Transfer each numbered ZIP privately to the opposite role. Operator checks 01 and enters 10000 test sats. Customer checks 02 against their retained request, then signs the proposal. Send 03 and confirm its order pin on a second channel. Operator compares that pin before countersigning. Customer checks 04 and explicitly approves the agreement.
4. **Evidence.** Check the file hashes on the separate authorization screen. Authorize one run only with permission. ZIP 05 is the first to carry the exact evidence bytes. Operator validates them before choosing to run. Return 06. Customer replays the native driver using their retained files and trust, then saves the result. A matching report verifies the driver's stated predicate. It does not authenticate a publisher or guarantee the truth of a historical observation.
5. **Review and invoice.** Customer chooses whether to sign a review. ZIP 07 includes their public registration and dedicated signed case history through that review. Never substitute an existing multi-order identity. Operator checks the review and issues 08 at 2 sat/vB. Customer independently confirms the recipient and checks 08. The agreed quote is the payment amount. There is no escrow, enforced payment, operator deposit or automatic refund.
6. **Funding.** Use the terminal's customer outpoint and internal change address. Set the absolute maximum to 500 sats and rate cap to 5 sat/vB. Check the 20000 input, 10000 recipient, 368 fee and 9632 change. Accepting reserves the outpoint locally. Check the exact commitment, transaction ID and PSBT digest before export. Keep 09 in the customer environment. Do not send it to the operator.
7. **Wallet.** Type `wallet` in the rehearsal terminal. In a separate customer terminal run the printed read-only inspection. Compare every field independently, including OP_RETURN and change. Stop here to decline. Only if you approve, execute the separate printed Bitcoin Core command. It checks the digest, signs and extracts the transaction without broadcasting. Load the resulting signed.hex in Customer. Use Cmd-Shift-G in the file picker for the full path. Never give Calintio wallet secrets, the wallet directory or an RPC credential.
8. **Submission.** After native signature and exact transaction checks, compare the transaction ID again. Enter it to permit one regtest broadcast. If interrupted, reload and recover. Never resend a transaction to resolve a missing acknowledgement. Observe the pending payment. Enter `mine` in the rehearsal terminal to create two blocks and synchronize the two test nodes. Type `tip` to see both hashes.
9. **Receipt.** Refresh evidence. Enter the wallet node's active tip for offline receipt verification. Return 10 to Operator. Operator verifies with their retained order, evidence and selected tip, then separately reconciles the wallet credit. The terminal prints the received test BTC. Recheck if the chain changes. The receipt includes public addresses, monetary amounts, signatures, inclusion proofs and the review journal. Keep it private.
10. **Finish.** Close tabs and type `quit` after saving needed files. Temporary rehearsal cases and both disposable nodes are deleted. Delete unneeded downloads separately. To resume across sessions use persistent cases below.

## Persistent cases and separate machines

On each computer use a new private case directory with no existing identity. Only the participant's public regtest P2WPKH address is needed to initialize. For the buyer this is the address holding the input. The customer can supply a real authorized evidence directory and native manifest. The preview caps total evidence at 1 MiB. Use filenames and pins from the existing manifest guide. A replacement for the sample flags is `--manifest /absolute/manifest.json --evidence /absolute/evidence`. On the operator side use `--costs /absolute/local-costs.json` to replace the sample private cost policy.

```sh
umask 077
# Only point the application at a dedicated, synced, wallet-disabled regtest observer with txindex.
export AILEE_CORE_CLI="$(command -v bitcoin-cli)"
export AILEE_CORE_DIR="/absolute/path/to/regtest-observer"
export AILEE_CORE_PORT="18443"
# Customer machine
python3 -B preview.py /private/path/order-b --create buyer --address "$FUNDING_ADDRESS" --sample web --open
# Operator machine
python3 -B preview.py /private/path/order-o --create operator --address "$PAYEE" --open
# Resume an existing customer case after stopping its earlier process.
python3 -B preview.py /private/path/order-b --open
```

Use a shared controlled regtest chain and separately selected synchronized views. Observer access begins at funding inspection for the customer and receipt reconciliation for the operator. No RPC settings come from a peer. Replace the rehearsal's terminal values with your own test values. Fund a confirmed non-coinbase output on the registered customer script, at least two blocks deep. Use a fresh internal change address. An exact no-change plan is accepted at quote + 153 × rate, otherwise allow quote + 184 × rate and at least 546 change. Quote must be at least 546. This is a conservative application profile. The final fee rate is checked against actual signed vsize.

Run the separate inspection on the customer wallet machine. The original approved txid must come from the prior review, independent of the incoming ZIP. The inspector calls read-only Core methods and an offline native verifier. Keep the wallet datadir and these commands outside Calintio.

```sh
python3 -B wallet_review.py 09-wallet.zip --wallet "$CUSTOMER_WALLET" \
  --datadir "$REGTEST_WALLET_DIR" --port "$WALLET_PORT" --txid "$APPROVED_TXID" \
  --max-fee 500 --max-rate 5 --out reviewed.psbt
```

The wallet operator must compare recipient, amount, fee, commitment, ownership, change and digest. If approved, use Core's explicit wallet signing action with the reviewed base64 PSBT, ALL, no extra derivation disclosure and finalization. Export the finalized raw transaction hex only. Never broadcast twice. The preview handles the separate submission decision. A normal address-only wallet send cannot substitute for the commitment-bearing transaction.

## Limits and recovery

- Use the same case to resume, with an exclusive local lock. Keep the private directory intact, including the service identity, SQLite journal, retained evidence and decision record. ZIP integrity checks do not confer trust. Local access, OS integrity, the verifier binary, wallet and time sources are trusted. Files are private by permissions, without at-rest encryption by this preview.
- Stopping is local. Notify the peer to close their side. A sent authorization cannot be recalled. If native execution is indeterminate, preserve the journal and do not redispatch. Recover committed exchange packets with `service exchange export --pin` and 2.5 invoices/acceptances with `service single-receipt recover --pin` under the case's identity. Never transmit the identity directory.
- A refused wallet plan has no automatic release, replacement or further signing. Once accepted, the native reservation stays in that case. A fresh case cannot protect an outpoint against other applications or a lost journal. Check your own wallet before any subsequent decision. Invoice lifetime is one hour. Proof generation is bounded by the native 2,016-header window.
- If the active tip changes, refresh the proof. A detached confirmation removes current credit. A missing transaction, unavailable node or conflict calls for manual reconciliation. A missing acknowledgement allows observation only. No automatic re-payment or refund.
- The exchange's signed scope remains an unpaid rehearsal. The subsequent invoice is separate and optional. Single-receipt evidence never accrues batch rewards. Mainnet, independent human administration, commercial suitability, hardware wallet behavior and actual income remain unqualified.

## Wallet references

Bitcoin Core's [PSBT workflow](https://github.com/bitcoin/bitcoin/blob/v30.2/doc/psbt.md) and [BIP 174](https://bips.dev/174/) describe the format and separate roles. The customer inspector uses [decodepsbt](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/decodepsbt/), [gettxout](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxout/) and [getaddressinfo](https://bitcoincore.org/en/doc/30.0.0/rpc/wallet/getaddressinfo/). Signing is an explicit [walletprocesspsbt](https://bitcoincore.org/en/doc/30.0.0/rpc/wallet/walletprocesspsbt/) decision in Core. See [finalizepsbt](https://bitcoincore.org/en/doc/30.0.0/rpc/rawtransactions/finalizepsbt/) for extraction.
