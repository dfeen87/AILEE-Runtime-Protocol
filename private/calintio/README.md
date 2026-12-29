# Calintio · Free verification

**Public download beta · Apple Silicon macOS · local paired rehearsal only**

Open **Start Operator.command** or run `./ailee-verify window --customer`. The original simple free preview remains available through Start Calintio.command. This starts two private browser tabs and an encrypted loopback relay. The default program needs Python with `cryptography`, a browser and the supplied native verifier. It does not use Bitcoin Core, an account, registration or an external signer. Keep the terminal open and both private links to yourself. Stop session or Control-C ends both roles; the Control Center keeps your private case locally.

## Try the journey

1. In **Operator**, select one or more checks and set limits. Leave the receiving address blank for a wallet-free session. Confirm and select **Offer free checks**. Accepting a job and running it are separate choices.
2. In **Customer**, select a check. The default is an included Web example. Review the metadata disclosure and choose **Request free check**. The operator sees file names, digests, policy pins, size and identifiers. These can be sensitive.
3. In **Operator**, review and accept or decline. In **Customer**, approve the precise file transfer or cancel. Only share evidence you have permission to disclose. Sent data cannot be recalled.
4. In **Operator**, review the authorized job and run it once. **Customer** replays the signed answer with the original files and shows the exact finding. The result is complete here. **Save verification receipt** exports the signed records. Keep the original files and the pins under **Identity and evidence details** separately.
5. If the operator supplied a disposable regtest address, the customer can close the page, skip a tip or inspect one. No amount is preselected. The preview accepts 546–100,000 test sats as a local review limit. It shows the full address and amount. It has no tip signer, broadcast route or payment status lookup. Any actual regtest decision belongs to a separate disposable wallet. Compare the address, amount, network, fee and wallet history there. Never use real funds or a live address.

## Limits, persistence and recovery

One pre-paired customer and operator share a private local session. The launcher creates separate service signing keys, transport keys and role folders. It provisions the public pins locally. Both tabs and the relay run on one host under one administrator. Separate origins isolate browser access. The host remains trusted. There is no public discovery or independent human identification in this profile.

The operator can pause new work. Capacity is one active check. A workspace permits 1–5 accepted checks, up to 262,144 bytes each and 1,048,576 bytes total. Accepted reservations survive cancellation, failure and restart. Sessions last two hours. Requests have at most 15 minutes for dispatch and signed delivery. Each native subprocess times out after 45 seconds. These limits are per workspace. They do not enforce quotas across machines or new workspaces.

For restart tests, use a new private directory outside the source tree.

```sh
python3 -B free.py --case /absolute/path/to/private-case
```

Reopen that directory with the same command. New private links replace the old links. The relay keeps encrypted messages and metadata. Endpoint folders contain keys, original inputs, decisions, receipts and possibly pending evidence in plaintext. Keep the entire case private. The launcher does not delete persistent cases. After expiry, use saved receipts for historical replay. Neither a retry nor a restart authorizes another attempt. An interruption during operator execution leaves that reservation consumed. If the relay stays unavailable, preserve the case and its outbox. Do not duplicate the request.

For a custom input, add `--input /absolute/path/to/input` **only on initial creation**. The directory must contain `manifest.json` and `evidence/` with the specific files for that single driver. See `catalog.json` for the manifest shapes. Supply the manifest object itself. Local evidence is copied and checked before use. The native manifest checker enforces supported pins. Operators run only the five fixed offline commands in `free_protocol.py`.

## Receipt semantics

The free application signs a separate five-record chain comprising offer, request, acceptance, file release and delivery. The operator commits to an optional address in the offer and signs the exact destination with the report. The application checks the registry of locally provisioned keys, signatures, predecessors, input scope, time window and native report. A signature authenticates the operator's choice of destination. It cannot establish wallet ownership or payment. The downloadable JSON contains signed metadata and may contain the operator's address. Keep it private. It contains no evidence files, tip amount, wallet keys, paid invoice or settlement assertion.

Replay with the previously retained pins and original input files, without an identity, relay or wallet.

```sh
python3 -B free_protocol.py receipt.json /absolute/path/to/evidence \
  --operator "$OPERATOR" --customer "$CUSTOMER" --session "$SESSION" --request "$REQUEST"
```

Each pin is a full lowercase hex value from the review screen. Native replay establishes only the stated predicate for those inputs. The Web example covers supplied comparison rules, history covers pinned replay, custody covers a signed chain to a retained head, reuse covers matching deterministic output and collective covers historical regtest inclusion at the supplied tip. Freshness, legal ownership, independent administration and earnings remain outside these findings.

## Separate quoted research

**Start Quoted Research.command** launches the preserved three-screen disposable regtest laboratory. **Start Offline Paid Research.command** opens the older ZIP rehearsal. These require additional lab dependencies and make disposable wallets. See `PAID_RESEARCH.md` and `ARCHITECTURE_AND_COSTS.md` for historical research documentation. Historical private reports are retained separately from the public-download package. The current manifest is at the root. The bundled intake and Explorer are retained research reference assets; the separate public website release is staged independently. No public wallet or mainnet flow is qualified.

## Reproduce

Use this directory on Apple Silicon macOS. Versions used here were Python 3.13.13, cryptography 51.0.1, Node 24.3.0, Playwright 1.66.1, axe-core 4.14.1, installed Chrome 156 and Bitcoin Core 30.2.0. The full lab needs bitcoind and bitcoin-cli on PATH. Supply NODE_PATH pointing to installed Playwright and axe-core modules. Use a new absolute directory outside the candidate. No live RPC or wallet arguments are accepted by the gate runner.

```sh
shasum -a 256 -c SHA256SUMS
python3 -B tests/test_free.py
python3 -B tests/test_review.py
bash tests/qualify_review.sh /absolute/path/to/new-results
```

The full runner creates disposable nodes only for the research and external tip checks. The Explorer test exits before public directory onboarding. `tests/replay_free.py` takes the evidence tree's `free/` directory. `tests/offline.py` takes `paid/drivers/`. The test pins establish consistency with archived fixtures, without conferring live trust.

The bundled native executable is AILEE Verify 2.5.0. The current 2.5.0 source crate, historical 2.4.0 source crate and reference executable and 43 frozen inputs are under `native/`. The new free protocol is application code. The native paid exchange, positive quote floor and single-receipt semantics remain distinct.
