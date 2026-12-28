# AILEE Verify 2.0 research guide

The Unix build adds four commands to the 36 release commands. The local experiment pays for five bounded verification tasks with one customer, one reviewer and three service operators. A service request binds a specific, confirmed non-coinbase output. No Bitcoin mining rewards are counted as operating revenue. The lab generates blocks only to run a private test chain and mature the customer's disposable starting funds.

## Reproduce both gates

Start in `sdk/ailee-verify`. Use Rust 1.93.1, Python 3.11 or later, and trusted Bitcoin Core 30.2 binaries on PATH. The native verifier requires no Python interpreter. The Python qualification harness uses the standard library. Keep data directories private.

```sh
umask 077
export RUSTUP_TOOLCHAIN=1.93.1
cargo build --release --locked
cargo test --locked
export VERIFY="$PWD/target/release/ailee-verify"
"$VERIFY" conformance --conformance-dir ../../conformance/v1
python3 -B qualification/economy.py
RUN="$(mktemp -d)"
EVIDENCE="$RUN/archive" python3 -B qualification/settlement.py
python3 -B qualification/replay.py "$VERIFY" "$RUN/archive"
```

The settlement script repeats A before B. Every run provisions fresh wallets and operator keys and listens on loopback only. The default web workload uses the original portable vectors. Set `CAPTURE_EXAMPLES=1` for fresh public HTTPS observations of example.org and example.com. No receiving address, existing wallet, persistent Core directory or caller-chosen endpoint enters the lab. Exact bytes, transaction IDs, heights and measured fees can vary. Replay of an archived sample makes no RPC calls and needs no signing wallet. The test pins carried beside that archive are regression expectations. A real recipient must obtain the request and chain pins independently.

## Private role configuration

Each party chooses a different unused absolute directory under a protected parent. The directory holds a local Ed25519 service key and a signed append-only SQLite journal. This is a separate service identity. It does not register anyone publicly, grant Runtime authority or provide Bitcoin signing credentials. Protect the directory and its backups. Anyone with private user access can act as the local role.

```sh
export AILEE_HOME="$PRIVATE_PARENT/operator"
"$VERIFY" service init operator --network regtest
"$VERIFY" wallet register -
"$VERIFY" wallet status
"$VERIFY" rewards balance
"$VERIFY" rewards history
```

Enter a native P2WPKH receiving address on standard input. The positional address form is also supported. Network choices are `mainnet` and `regtest`. Normal status hides the destination. In a private terminal, `wallet status --show-address` includes the signed registration needed by the customer. For lab provisioning, `service enroll ADDRESS` returns the same signed registration directly. Registration authenticates the operator's choice. For optional control evidence, sign the exact ASCII challenge from status in a compatible external wallet and run `wallet prove WITNESS` with the [BIP 322 simple witness](https://bips.dev/322/). An operator can register without this proof. Never give this software a Bitcoin wallet secret.

To rotate a destination, use `wallet register - --rotate`. The next generation invalidates the local previous binding for new claims. The customer must separately admit the replacement. A key change uses a fresh service identity for the same verified principal and a higher signed generation. A refusal of equal or lower generations applies to the customer's retained book. Previously signed Bitcoin transactions remain valid on their original terms. Resolve outstanding batches before rotation.

## Node connection and authority

Set `AILEE_CORE_CLI` to a trusted absolute bitcoin-cli path, `AILEE_CORE_DIR` to the absolute directory of the chosen local Core node, and `AILEE_CORE_PORT` to its loopback RPC port. Core's local cookie mechanism stays within bitcoin-cli. Use a synced node with txindex and the relevant block history. The caller controls the executable, network, operating system and environment. Constrain RPC access outside the process. Use an isolated node with the appropriate permissions for each role. The funded batch profile keeps one customer-controlled native P2WPKH input through the anchor and returns any refund to the same script.

On mainnet the code supports observation, construction of unsigned PSBTs and independent proof checking. The submit path rejects mainnet before loading signed bytes or calling Core. The service has no signing RPC. An external wallet can independently inspect a PSBT, choose whether to sign and handle publication. Only the disposable test harness provisions wallets and invokes signing RPCs. Mainnet use has no production qualification.

## Service messages

The complete portable example is the grant inside `settlement.json`. The signed preimage is compact JSON of the array ["ailee-service/2", label, typed body], with recursively sorted object keys and trailing LF, as emitted by the release raw_json function. Use lowercase hex. The terms digest uses the label `terms`. A grant root hashes the signed review and customer acceptance using `checkpoint`. The review covers the ordered receipts and customer offer. Each work signature covers the request digest, zero-based slot and native report digest. Each claim covers the checkpoint and the exact operator amount. Signers and roles come from the request. Transport conveys bytes only. Native dispatch accepts no shell commands, remote URLs or sender-selected filesystem paths.

1. The customer authenticates real operators through an independent process and runs `service admit REGISTRATION` for each worker and the reviewer. This local decision binds principal, generation, service key, network and address. Refuse overlapping administration where independent operators are required.
2. The customer provisions a dedicated output, selects signed registrations, fixed tasks, exact content hashes, local trust pins, fee amounts, saving consent, payout floor and confirmation depth. Use `service quote TERMS` to check economics. Use `service offer TERMS` to verify available funding and reserve it. Distribute the signed offer and authenticate its pin separately. Retain all signed messages and inputs.
3. Each worker runs `service work OFFER SLOT --pin PIN --evidence DIR`. The following operations take the same two options. The reviewer runs `service review DELIVERY` where DELIVERY contains the offer and ordered receipts. The customer checks the result and explicitly runs `service accept REVIEW`. Each replays the work locally before signing. `service verify GRANT` independently reproduces this quote offline. A quote carries no balance credit.
4. The customer sets local rate, absolute fee per transaction, total funding and confirmation bounds through `wallet policy --max-fee-sat 1000 --max-debit-sat 100000 --max-rate 5 --min-depth 2` for this example. Use `wallet prepare GRANT` to create the unsigned anchor. Its zero-value OP_RETURN commits the entire accepted batch. Sign externally. In the disposable lab only, use `wallet submit GRANT --txid APPROVED_TXID --signed RAW_HEX_FILE`. Always check the source, scripts, quantities, change and absolute fee before signing.
5. After the anchor qualifies, each operator runs `rewards sync GRANT`, then `rewards claim GRANT`. The claim is a signed payment instruction. A single payment combines the operator's equal-weight slots. Collect the claims as a JSON array. Add `--claims CLAIMS` to prepare and submit for the settlement stage. The anchor change is the only permitted input. The outputs follow the operator order in the terms, then the reviewer and any customer refund.
6. Repeat `rewards sync GRANT` after confirmation or chain changes. Balance and history report the last local observations. Inspect `service graph` and retain its head elsewhere. On regtest, `service journal` exports signed entries for `service verify-journal LOG --head HEAD --key KEY`. Local ticks continue during outages. A failed node check cannot authorize a payout.
7. Export `wallet proof GRANT --claims CLAIMS --pin PIN --evidence DIR`. The recipient runs `verify-settlement PROOF --pin PIN --evidence DIR --tip BLOCK_HASH --minimum-confirmations 2` without a wallet. The proof includes actual funding, anchor and payout transactions, partial Merkle trees and consecutive successor headers. Exact transaction reconstruction, witness checks on both spends, depth and all three inclusions must succeed.

## Native acceptance criteria

| Slot | Required inputs in the evidence directory | Existing verification path |
|---|---|---|
| history | history, trust | Witness-pinned interchange, signed history and deterministic bounded Wasm replay |
| custody | chain | Pinned custodian, run, enrollment, retained and expected head digests and sequences |
| web | policies, graph, origin, mirror | Two complete snapshot packages with exact graph and package pins, no partial graph |
| reuse | snapshot, receipt | Another process recomputes the imported byte-profile receipt against the pinned body and chunk size |
| collective | plan, package, inclusion | Signed collective-interchange/1, reviewed terms, prefix replay and previously anchored regtest inclusion |

See `src/economy/work.rs` for the exact pin names. The harness captures or loads the two web observations, computes the transferable receipt and packages and then funds verification against the selected bytes. The current grant's own collective Bitcoin transaction is separate from the historical evidence being checked by the collective driver. Heartbeat entries represent coordination and chain observations. They cannot appear as paid drivers. The lab checks delivered results. It cannot prove who first computed them, independent hardware ownership, efficiency, or the historical truth of the observations.

## Self-funded receiving test

`wallet test-request --amount-sat 5000 --rate 2` stores a private payment URI scoped to the current registration. `wallet show-test` reveals its exact destination locally. The 141-vbyte estimate assumes a single native P2WPKH input, one such payment and one such change output. It is an illustrative rate. The user's external wallet controls the actual inputs, fee, signing and publication. The request alone moves nothing.

`wallet discover WALLET_NAME` reads a local wallet that already tracks the script, returns the received outputs with depths and spending status, and makes no completeness claim. For a separately known transaction, use `wallet reconcile-test TXID --tip PINNED_BLOCK_HASH` with a local node or add `--import PROOF` for offline checking. The JSON proof uses three fields. `raw` is transaction hex, `merkle` is a [Core gettxoutproof](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/gettxoutproof/) hex string matching only the requested transaction, and `successors` lists 80-byte header hex strings from the next block through the independent tip. The default depth is three. `wallet verify-test TXID --tip PINNED_BLOCK_HASH` rechecks a retained proof. Obtain a fresh proof and active tip after a reorganization. These receipts classify customer-designated transfers and cannot create service earnings or establish ownership of the source.

## Conservation and fault boundary

Let F be confirmed funding, S funded service revenue, n the count of distinct eligible drivers, a the exact shared anchor fee, v the review expense, and p the payout fee. Require F ≥ S + na. The signed standalone reserve is a counterfactual budget, never a claim about prevailing fees. Only when consented, let c = (n − 1)a, otherwise c = 0. Reject deficits. Each task receives u = floor((S + c − v − p) / n). Refund r = F − a − v − p − nu to the customer, including unshared reserves and division remainders. Reject dust refunds, uneconomical payees and invalid amounts. Every sum is bounded in integer satoshis. The two transaction equations are F = a + anchor change and anchor change = nu + v + p + r. A new key cannot add slots, increase the funded amount or change an accepted commitment.

This proves value conservation within one validated batch. The replayed customer journal serializes one reservation per funding output and one accepted grant per request. Before any permitted broadcast a FULL-synchronous SQLite transaction commits the exact signed candidate and txid. Each spend has one predetermined input, recipient set and txid. Competing broadcasts collide on the intent. Independent spends of a common input cannot both settle on one active Bitcoin chain. A lost acknowledgement never selects new funds. A conflicting replacement puts the local position on hold. A later requalification replaces the old position in the projection while preserving both events. There is no automatic fee bump or retry.

The argument assumes trusted local authorization, a single retained customer store, honest local Core views or a trustworthy independently selected active tip, and Bitcoin validation. A complete rollback of all copies, dishonest signers, a compromised host, lying peer administration or an external unrelated transfer is outside that model. Retain signed heads off-host. Funds are customer controlled, without escrow. Withdrawal, censorship, rotation or a missing claim can strand the batch. Eligibility is conditional and balances may go stale while disconnected. Physical independence and global Sybil resistance are unproven. No cross-request pooling, autonomous scheduling, durable network queue, key recovery service or power-loss qualification is supplied. Proofs are bounded to 2,016 headers per transaction. Offline verification checks linked header work against a supplied tip and relies on the recipient's full node for consensus, difficulty history and chain selection.
