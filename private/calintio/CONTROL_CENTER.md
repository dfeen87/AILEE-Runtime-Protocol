# AILEE Operator Control Center

**Local reporting candidate · Apple Silicon macOS · no remote dispatch or real payments**
Use the terminal, or open a dashboard in your browser. This download runs locally. Nothing is submitted publicly. This package keeps the reviewed Calintio customer preview and adds offline reporting to the released verifier. See ../README.md for the review procedure.

## Open it

Double-click **Start Operator.command** in this folder for both roles, or open Terminal in this folder. The optional browser surface uses Python 3.13 with `cryptography` and a current browser. The supplied Mac already had these dependencies during qualification.

```sh
shasum -a 256 -c CONTROL_CENTER.sha256
./ailee-verify window --customer
```

For just the operator, use `./ailee-verify window`. Both private links appear in Terminal. When opening both roles, Customer opens first and Operator opens last; start in the Operator workspace. The dashboard waits for an authenticated local relay response before allowing offer confirmation. You can choose services while waiting. Use your browser tabs to switch roles; neither page receives the other role’s private link. The dashboard is a local browser tab. Keep Terminal open and treat each link like a password. The installer-free wrapper is at the package root. The rebuilt native CLI in `bin/` now includes `window` and terminal dashboard option **9. Open AILEE Operator Control Center**. Choosing 9 replaces the terminal dashboard with the private operator session. The terminal menu also uses 10 for Customer services and 11 for Service inbox (C and I remain aliases). The private offline research launcher has numbered wallet-review, test-block, chain-tip and stop choices; signing and broadcast remain separate explicit decisions. Stop the session to return to your shell. The `control` command remains an optional companion command.

For terminal-only use, run `./ailee-verify dashboard`, `./ailee-verify operator-status` or any existing native command. The Rust executable also works directly as `./bin/ailee-verify`. No browser, Python package or background service is loaded for ordinary terminal commands unless you explicitly choose option 9 or `window`. A separately installed CLI can open this reviewed package using `ailee-verify window --companion /absolute/path/to/AILEE-Control-Center`. Without the optional package, it prints setup guidance rather than installing or starting anything. To use the bare command name from this shell, run `export PATH="$PWD:$PATH"` from the package root.

If Python cannot import the existing dependency, set up a private virtual environment in a separate folder. Use an approved package source. Installation may require internet access. The app itself requires no external service.

```sh
python3 -m venv ../ailee-center-env
source ../ailee-center-env/bin/activate
python3 -m pip install 'cryptography==51.0.1'
./ailee-verify window --customer
```

## Try a free check

1. In **Overview**, select **Set up availability**. Choose **Web comparison** and keep the default one-check budget. Leave the optional tip address blank. Review the terms and confirm **Offer free checks**. The offer goes to the paired local customer only.
2. In the **Customer** tab, review the metadata disclosure and request the example. No wallet or native profile is needed.
3. In **Service Inbox**, inspect the paired key, scope, byte cost, deadline and policy pins. Accept to reserve the work or decline without using a reservation.
4. In **Customer**, approve the listed files. Returning to the inbox, select **Run check** and confirm **Run & deliver**. You may cancel before execution. The existing service tells the customer that the operator declined. A reserved slot stays consumed after cancellation, failure or interruption.
5. In **Activity & Evidence**, check the signed delivery and customer replay. **Replay again** uses the original inputs on this Mac. **Save receipt** exports signed metadata. Keep the original inputs and separately retained session, customer, operator and request pins for later replay. See the [reviewed receipt instructions](README.md#receipt-semantics).

Each session lasts two hours. A request has at most 15 minutes for dispatch and signed delivery. One check can occupy the slot. The maximum is five accepted checks, 262,144 bytes per check and 1,048,576 bytes per case. All five examples fit a 262,144-byte total budget. To run all five, select all services and set **Checks** to 5 before signing. Choose **New request** on the customer side after each result. Entering new limits requires a new case. **Pause offers** stops new work between checks.

## Save, stop and return

The default creates a new, retained private folder under `~/Library/Application Support/AILEE Control Center/`. Terminal shows the exact folder. For a predictable location, set a dedicated path with an existing parent. On first use leave the final folder uncreated or empty and owner-only.

```sh
CASE="$PWD/../ailee-private-case"
./ailee-verify window --case "$CASE" --customer
```

Use **Stop session** or Control-C in Terminal. Closing a tab leaves the service running. Reuse the same command for recovery. Only the new links work. An open session also accepts `./ailee-verify control status --case "$CASE"` from another terminal with the same variable set. To launch without opening tabs, add `--no-open`. For a custom customer input, add `--input /absolute/path/to/folder` only when creating the case. See [input requirements](README.md#limits-persistence-and-recovery).

Keep the entire folder private. It contains local service keys, plaintext endpoint data, the relay database and possibly signed results and a tip address. It is never included in the installed files. Back up the stopped case as a unit. Do not start a second owner, delete the journal or retry a pending decision. The relay retries its saved encrypted outbox. A recorded interrupted attempt stays spent. After expiry use historical replay. If access fails, verify the folder, owner-only permissions, original keys and database before reopening.

### One case across the CLI and browser

The optional **Create identity** action calls the native regtest initializer. To open the same native identity from another terminal, use the exact case path.

```sh
export AILEE_HOME="$CASE/native"
./ailee-verify operator-status
./ailee-verify service exchange inbox
./ailee-verify dashboard
```

For a pre-existing native journal, supply `--native-home "$AILEE_HOME"` explicitly every time you open the case. The dashboard reads that journal without editing it. The default ignores inherited wallet and operator settings. Native offline orders remain separate from free requests. Their details are visible when present. Use the existing terminal dashboard for native order decisions.

For a free request, **control status** shows the same state as the browser. To accept from Terminal, review the full current values, enter them below and confirm explicitly. Available actions include `accept`, `decline`, `cancel`, `run`, `pause` and `resume`. Omit `--request` only when the snapshot has no request. A revision mismatch requires fresh review. A separate run decision requires new state after file release.

```sh
./ailee-verify control status --case "$CASE"
./ailee-verify control accept --case "$CASE" --revision "$REVISION" --request "$REQUEST" --consent
```

### Optional regtest tips

**Register receiving address** stores a public regtest P2WPKH destination in a case-local native identity. Registration gives no wallet permissions. For privacy, the free offer has its own opt-in field. Supply the public address separately when setting up free work if you want to share it upon successful delivery. Nothing reads a wallet, requests a secret, rotates a registration or submits a transaction.

The customer can skip or preview a tip. That choice stays with the customer. To record an external observation after completed replay, choose **Import observation** under **Rewards & Settings**. Paste the public JSON record from an independent observer, bound to the full free request pin and the address in its signed delivery. The latest observation replaces the previous local note. The display always treats payment as unverified. There is no chain monitor. Check any subsequent changes separately.

| Field | Required external data |
|---|---|
| network, destination | `regtest` and the public address used in the offer |
| request, txid, tip | Full request fingerprint, transaction ID and observed block hash, each 64 lowercase hex characters |
| output, amount_sat, depth | Integer output index, test sats from 546 through 100,000 and confirmation count at observation |
| observed_at | Observation time in Unix seconds |

The separate qualification archive contains an example under `browser/observation.json`. It only matches its own disposable case. Never paste a wallet export, seed phrase or private key.

## When something looks wrong

- **Unconfirmed** means the window lacks fresh evidence. Local relay heartbeats come from successful local polls. They cannot confirm a remote peer. Public directory lookup remains off in this view.
- **Session unavailable** hides stale controls. Reconnect or refresh with the current private link. Review saved status before another decision.
- **State changed** means the previous approval no longer applies. Close the dialog and inspect the current request.
- **Interrupted or failed** means no successful receipt is asserted. Expand technical diagnostics. Retain the case and look for any pending delivery before acting.
- **Native status unavailable** means the native journal could not be read. Check its location, lock and permissions. Preserve the original identity.

## Reproduce the checks

The test-only tooling uses Node, Playwright, Chrome and axe-core. Set `NODE_PATH` to the directory containing the modules. The optional regtest flag requires local `bitcoind` and `bitcoin-cli`. It creates isolated temporary practice nodes, funds a disposable customer and rehearses one voluntary transfer after the UI stops. The existing review runner includes its own additional isolated paid research and tip fixtures. Use new destinations outside the package.

```sh
python3 -B tests/test_center.py
python3 -B tests/center_gate.py "$PWD/../center-results" --disposable-regtest
python3 -B tests/center_bench.py
bash tests/qualify_review.sh "$PWD/../original-results"
```

For candidate regressions, use the repository sdk/ailee-verify source directory and the locked commands in the verifier README. The 2.5.0 crate in this folder is the published baseline. The two companion checksum files were refreshed for this review. The architecture notes describe earlier builds.
