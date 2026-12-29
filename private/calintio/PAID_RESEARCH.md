> Historical research architecture and qualification context. Use CONTROL_CENTER.md for the current beta launcher and scope.

# Calintio • Private premium walkthrough

**Seven steps on regtest.** Use the private preview with AILEE Verify 2.5.0-rc.1 at `420980f6b090f27fea2d58ecd04f649b57b184b6`. This rehearsal uses test sats only. There is no public listing, operator deposit or automatic payment.

## Start here

On an Apple Silicon Mac, open **Start Offline Paid Research.command** or run `python3 -B rehearsal.py` from this Calintio folder. The preview needs Python 3.11+, wallet-enabled Bitcoin Core, jq and shasum on PATH. The local package includes the retained Apple Silicon verifier. The portable source package needs the corresponding native executable at `bin/ailee-verify`. Check the binary with `bin/ailee-verify --version`. It must show `ailee-verify 2.5.0-rc.1`.

Keep the terminal open. **Customer** and **Operator** open in two local tabs. If tabs are blocked, use the two links printed in this terminal. Keep those links private because they grant case access. The rehearsal starts isolated peerless regtest nodes, a disposable faucet and disposable test wallets. It prints the public service keys, receiving address, funding output and change address for this exercise. It does not access your usual Bitcoin data directory.

Use a new private Downloads folder per case. A browser may append a number if a filename already exists. Match the current case and request before selecting a file. Keep ZIPs intact. On two computers, the sender saves the named file and transfers it privately. The receiver selects that intact file from Downloads or their private transfer folder. On one Mac, use the saved file in the receiving tab. **Gold** identifies unsigned files, **blue** signed files, **purple** the verified result and **green** settlement evidence. The text labels give the same information.

Read the current step and the next action under the numbered line. On a narrow screen use **Show all steps** to expand the names. Tab and Shift-Tab move focus, Space checks a box and Enter activates a button. Review each decision before checking it. Editing the fields clears that decision. Copy buttons copy the displayed value or select it for manual copying if clipboard access is unavailable.

## 1. Request

1. In each tab, copy **Your public service key** to the other participant. Compare all 64 characters over a separate trusted channel. Pair only after both identities check out. The customer enters the operator’s public key, and the operator enters the customer’s. Never paste any private key, seed, wallet password or access link.
2. In **Bring your request**, choose **Open private request builder**. It opens in the same tab. Only the driver and manifest SHA-256 are prefilled. Check them against your case. The digest commits to the local manifest. The evidence and identity stay in the case.
3. For the Web example, enter **10500** as the maximum in test sats and **1** hour. Review the expiry and request ID. Choose **Save unsigned-request.json** after confirming. Keep this unsigned file on the customer computer. Choose **Return to customer case**. The return button at the top also works before saving.
4. Select `unsigned-request.json` from Downloads or the folder you chose. Choose **Check unsigned draft**, then review the terms and **Sign private request** separately. Only now send `01-request.zip` to the operator. It includes the signed inquiry, policy pins, file hashes and byte count. The evidence bytes stay local.

## 2. Agreement

1. Operator checks `01-request.zip`, chooses whether to quote **10000** test sats and sends `02-quote.zip` to the customer. Declining ends this local inquiry.
2. Customer verifies `02-quote.zip` and reviews the price, operator and expiry. If agreed, sign the proposal and send `03-proposal.zip` to the operator. Confirm the **order pin** through a second channel.
3. Operator imports `03-proposal.zip` with that pin, checks the order and countersigns. Send `04-agreement.zip` back. Customer checks the file, then explicitly chooses **Approve agreement**. This leaves the evidence on the customer computer.

## 3. Authorized evidence

Customer reviews each listed filename, digest and policy pin. Only with permission for this one check, authorize and send `05-authorized.zip` directly to the paired operator. This is the first package with private evidence bytes. Operator verifies the authorization and files before choosing **Run and sign result** once. If interrupted, check the original journal before taking another action.

## 4. Delivery and review

Operator sends `06-delivery.zip` to the customer. Customer imports it, replays the native verification with the retained evidence, and compares the result and report commitment. Stop on a mismatch. Save `verified-result.zip` for your own records. This verifies the driver’s stated check. It cannot guarantee a publisher’s identity or historical truth.

Only after review, the customer may sign and return `07-review.zip` to the operator. It contains the public registration and dedicated signed case history through review. The operator checks that review before invoicing.

## 5. Invoice

Operator proposes **2 sat/vB** in this exercise and sends `08-invoice.zip` to the customer. Customer independently confirms the operator’s receiving address, verifies the invoice, and uses the terminal’s **Customer outpoint** and **Customer change**. Set the maximum fee to **500** sats and maximum rate to **5** sat/vB.

Calculate and check the example totals. The 20000-sat input covers the 10000-sat operator payment, a 368-sat fee and 9632 sats of change. **Accept invoice and reserve output** reserves that outpoint in the case journal. Wallet approval is still required.

## 6. Wallet approval

1. Compare the exact recipient, amount, OP_RETURN commitment, outpoint, fee, rate, change, transaction ID and PSBT digest. Export `09-wallet.zip` for the customer’s external wallet only. Never send it to the operator.
2. In the local rehearsal terminal type `wallet`. It prints instructions using the active case’s copy of `09-wallet.zip`. Run the read-only inspection in a separate customer terminal. Compare the details independently. To refuse, leave the transaction unsigned and retain the journal.
3. Only with explicit customer approval, run the separate printed Bitcoin Core signing command once. It checks the digest and writes `signed.hex` without broadcasting. In Customer choose that exact file at the path printed by the wallet instructions. On Mac press Command-Shift-G in the file picker and paste the path.
4. Check the signed transaction. Compare and enter the full transaction ID to authorize **one** regtest submission. The customer can stop before submission. If the response is interrupted, reload, recover and observe the existing transaction. Never resubmit to obtain a missing reply.

## 7. Receipt

Refresh evidence while pending. In the local rehearsal, type `mine` after submission to add two test blocks. Type `tip` and check the two hashes. Refresh evidence again. Customer uses the independently obtained wallet-node tip for offline verification, then sends `10-receipt.zip` privately to the operator. Operator checks it with their own order, evidence and active tip, then reconciles the wallet credit separately. One confirmation is insufficient. A changed tip requires a recheck. If a confirmation reverses, pause and reconcile without paying again.

Save the private result, receipt and any audit summary you need. Close the two tabs and type `quit`. **Quitting the disposable rehearsal deletes its cases and nodes, including earlier cases.** Browser downloads remain. Use persistent cases below for a handoff across sessions.

## Recover after a machine is recycled

1. Open **Case recovery**. Ask the other person to reopen the original case. Compare their current public service key with **Original counterpart key** using an authenticated channel. The preview can compare a reported key or reject a file that names a different one. It cannot tell remotely whether an environment was recycled.
2. If the same identity and journal are available, check **Decision history & prior cases** and resume the last recorded step. If the local identity or trust file is missing or changed, the case pauses. Restore the intact original workspace from a trusted backup. Never swap a key into an existing agreement.
3. If the other identity is lost or changed, stop the handoff. Account for outstanding work, authorizations and possible payment first. A new case cannot recall sent files. An unresolved job or a possible wallet submission requires reconciliation. The preview blocks a fresh start after invoice issuance on the operator side or reservation on the customer side.
4. Where available, select the reason, explicitly choose **Keep the same unsigned draft** if it is still valid, confirm prior activity was reconciled and choose **Create fresh case**. A new local service identity registers the same public regtest address. The customer’s local evidence is rechecked and copied privately. No work, request signature or payment is retried. A changed or expired draft cannot be reused. If the unsigned draft was only downloaded, select it manually after pairing.
5. The replacement operator opens an unpaired case. Confirm **both new keys**. The customer chooses **Check retained unsigned draft** if offered, checks the request again and decides separately whether to sign. Prior offers, signatures and approvals never carry over. Use a new transfer folder.
6. The original case is read-only in this preview. Open **Decision history & prior cases** to save `case-1-audit.json` for your own review. This local summary includes public keys, identifiers and decision times. Preserve the complete original workspace for a full audit. Reopen the **original directory** to resume the active case. Keep its `preview-cases.json`, private identities, journals and subdirectories together. Never transfer the workspace to the other participant.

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
