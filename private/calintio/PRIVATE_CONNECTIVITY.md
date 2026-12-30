# Private connectivity beta (2.7 release)

This guide describes the separately packaged reviewed pilot, whose internal verifier remains pinned to the published 2.6.0 executable. In the source checkout the companion is under `private/calintio`; it deliberately has no embedded native executable, private case, or keys. Use the qualified downloadable package rather than altering its verifier pin.

# AILEE Verify · Private connectivity rehearsal

**GO for one Mac using the bundled samples. HOLD for separate administrators, off-host use and release.** This is a private revision of the pilot. Its verifier is still 2.6.0.

| Choose a path | Where to start |
|---|---|
| Explore without connecting | Open **public/private-pilot.html**. The light Calintio walkthrough uses archived reports. It contacts no operator, reads no private case and issues no receipt. |
| Run the working pilot | Use the two **Start Private** launchers at the top level of this kit. They open separate local controls and use the native verifier. Keep both terminals open. |
| Review the changes | Read **FINDINGS.md**, **ARCHITECTURE_AND_COSTS.md**, **CHANGED_FILES_REVISED.json** and **review-evidence/**. The original **QUALIFICATION.md**, **CHANGED_FILES.json** and **evidence/** describe the previous frozen pilot. |

## Before starting

Use an Apple Silicon Mac running natively, a private OS account, a trusted local browser and an extracted kit from a trusted source. Keep the kit and cases off shared or synced drives. Verify the external ZIP checksum through a trusted channel before extraction. From the extracted folder run the following checks.

```sh
shasum -a 256 -c SHA256SUMS
./pilot/ailee-verify --version
./pilot/ailee-verify pilot --help
```

Stop on a checksum mismatch. The pilot needs Python 3.11 or newer with the Python package `cryptography`. It tries `python3` on PATH, then the standard /usr/local and Homebrew Python locations. It installs nothing. If setup reports a missing dependency, use an approved Python environment in both terminals. For an isolated environment with an approved local wheel folder and Python 3.13, the following is an example. Replace the wheel path first.

```sh
python3.13 -m venv ../private-pilot-env
../private-pilot-env/bin/python -m pip install --no-index --find-links /path/to/approved-wheels cryptography==51.0.1
. ../private-pilot-env/bin/activate
./pilot/ailee-verify pilot --help
```

Activate that environment in each terminal used for launch and use the terminal commands below. A fresh offline wheel installation is unqualified. No account registration, wallet, Bitcoin node or payment is needed. The native executable has an ad hoc signature. If macOS blocks a launch, stop for local review. Keep OS protections enabled.

## Pair the two roles here

1. **Start the operator.** Open **Start Private Operator.command**. The operator starts off duty. Allow only the paired participant to see the comparison code. Use this rehearsal on one Mac with the included fixtures.
2. **Connect the customer.** Open **Start Private Customer.command** in a second terminal. If the customer opens first, it waits for the operator on loopback. Both roles use port 8787 for the relay. Each control panel has its own local port.
3. **Compare every group.** Check both codes directly. Type `MATCH` separately in each terminal only when all four groups agree. On any mismatch or doubt stop both with Control-C. Preserve the folders. Neither a code nor a relay response proves who controls the other computer.
4. **Review the offer.** Each role opens its own tab after both signed confirmations. In Operator Control Center choose **Services & limits**, select services, set capacity, review and confirm. For five samples select all five, change **Checks** to 5 and leave both byte limits at 262144. Only one job can be active. The customer waits for the signed offer. After a quiet period allow about four seconds plus network and screen refresh time.

**Reopening a case** — Guided launches keep the two role folders under `~/Library/Application Support/AILEE Private Pilot/`. On a later launch enter the number for the original folder shown in the first terminal. Choose **N** only for a separate pair. Never replace the original after an uncertain send or interrupted attempt. Stop a role with Control-C before reopening it. Closing its tab alone leaves the role running. The private access fragment disappears after the first successful screen load. Reloading loses access. Reopen the same role and folder to get a fresh tab. Keep URLs, browser history, case contents and the local session file private.

## Run one check

1. In Calintio choose a service. Review the filenames, byte sizes, digests and policy. Authorize sharing that metadata and submit the request. The evidence remains local.
2. In the operator inbox review the request. Accept or decline. Acceptance reserves a job and its declared bytes even after cancellation.
3. In Calintio cancel or separately authorize and release exactly those files. Once released, assume the operator can keep a copy.
4. The operator reviews the released job and confirms **Run check**. The customer independently validates the signed delivery and repeats the native check against its own originals. Only a match yields a verified result. The operator cannot see whether the customer replayed it.
5. Keep receipts, original inputs and separately verified pins. Reports default to redaction. Full-local downloads can disclose private fields. Choose **New request** only for distinct work within the remaining allowance.

## Terminal launch and custom folders

For guided pairing from two terminals, run `./pilot/ailee-verify pilot operator` and `./pilot/ailee-verify pilot customer`. For explicit folders the following commands map to the examples later in this guide. Create the parent once and start one role in each terminal.

```sh
mkdir -m 700 ../review-cases
./pilot/ailee-verify pilot operator --case ../review-cases/operator
./pilot/ailee-verify pilot customer --case ../review-cases/customer
```

The default port is 8787. For a conflict, choose an unused port above 1023 and supply `--port NUMBER` to both launches from the start. `--no-open` runs without launching browser tabs. Reopen the original cases with their original ports. New sessions require new folders. The inherited **Start Operator.command**, **window** and **control** commands retain the separate 2.6 same-host workflow. Historical research launchers in the release copy have no role in the pilot.

### Your own authorized sample

For a new explicit customer folder only, specify `--case` and append `--input /absolute/path/to/input`. The folder must contain `manifest.json` with the manifest object for a single supported driver and `evidence/` with the exact required files. Examples of each shape are in `pilot/catalog.json` under the driver’s `manifest`. Supply independently chosen pins. The customer checks and stages the files locally. For the first exercises use the bundled specimens. Never put a case, link, manifest or confidential evidence in `public/`.

## Terminal without a browser

Run the two roles with `--no-open` and compare the codes as above. The terminal and browser use the same controller and revision. Inspect the current JSON before each choice, including the offered limits, the exact manifest and the request pin. Substitute the current values for the upper-case placeholders. The examples are individual decisions, not a script to approve unattended. A state change requires another review.

```sh
./pilot/ailee-verify pilot control status --case ../review-cases/operator
./pilot/ailee-verify pilot control enable --case ../review-cases/operator --driver web --jobs 1 --limit 10000 --budget 10000 --revision REV --consent
./pilot/ailee-verify pilot control status --case ../review-cases/customer
./pilot/ailee-verify pilot control request --case ../review-cases/customer --driver web --revision REV --consent
./pilot/ailee-verify pilot control accept --case ../review-cases/operator --revision REV --request PIN --consent
./pilot/ailee-verify pilot control release --case ../review-cases/customer --revision REV --request PIN --consent
./pilot/ailee-verify pilot control run --case ../review-cases/operator --revision REV --request PIN --consent
./pilot/ailee-verify pilot control receipt --case ../review-cases/customer --request PIN > receipt.json
./pilot/ailee-verify pilot control report --case ../review-cases/customer --request PIN --format html > report.html
```

Read `status` again on the appropriate role after every transition. Use `--request` whenever the current status includes that field. Additional decisions are operator `pause`, `resume`, `decline`, `cancel`, `stop` and customer `cancel`, `again`. Operator cancellation after reservation appears to the customer as a decline. Only the customer holds the input archive for replay. The report command supports html, text, markdown and json. Use a private working folder for exported material.

## When something stops

| Situation | What to do |
|---|---|
| Lost or reloaded tab | Stop that role with Control-C. Reopen its launcher and choose the same case number by folder name. The other browser never controls this case. |
| Waiting or paused | Check the signed offer in Services & limits. Pause and resume are operator decisions. A local relay response cannot establish human presence. |
| Route interrupted | Restore the original operator and any approved forward. Leave the customer open for automatic recovery. Retry waits rise to 12 seconds plus connection time. Wait for a fresh status. Queued encrypted messages retain their original identifiers. |
| Customer cancelled while disconnected | Keep the original outbox. The peer learns of cancellation only when that message arrives. The customer cannot release files for a cancelled request. |
| Operator stopped before execution | A ready job still requires a separate run approval before the deadline. An accepted reservation stays charged against the workload limit. |
| Execution interrupted | The saved attempt stays consumed. No automatic retry or verified receipt is created. |
| Dispatch uncertain or deadline passed | Do not send the evidence again. Keep both cases. A signed delivery completed in time may be replayed later if received. Unresolved evidence stays on hold. |
| Missing key, changed configuration, incomplete DB or damaged state | Stop. Preserve the whole case including SQLite sidecars. Do not regenerate keys or restore a partial snapshot. Reconcile both sides before starting any replacement job. |
| Session ended | Preserve your receipt, separately retained pins and original files. New work needs a new pair. Keep endpoints and any backups private until both parties agree to disposal. |

Requests last at most 15 minutes. Sessions last at most two hours. Expiry stops new work. The relay prunes expired rows on later access. The database, sidecars, endpoint files, signed receipts, originals and backups can persist. Agree on retention and disposal separately. Never rely on a timer to erase evidence.

## Future two-administrator trial · HOLD

Both administrators must independently consent, control separate compatible machines and verify the kit against an independently conveyed checksum. Never transfer private case folders or service keys. Agree on sample data, resource caps, retention, the people comparing codes, the communication channel and the private route. Record which administrator controls each host and which person actually makes each decision. Keep personal details in the administrators’ own records.

The operator launches only its own role. The customer administrator supplies an already approved private TCP forward to the operator’s loopback relay port. For an existing authorized SSH route, one possible customer-side command is below. Replace the host alias with the preconfigured destination. Verify its host key through existing administration. The local rehearsal created only loopback listeners. No off-host route was used.

```sh
ssh -N -T -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes -L 127.0.0.1:18787:127.0.0.1:8787 APPROVED_HOST
./pilot/ailee-verify pilot customer --port 18787 --case ../review-cases/customer
```

Keep the tunnel running and run the second command in another terminal. Forward only the relay. Keep both dashboards on their own hosts. Use a known independent voice channel for the pairing comparison. The command assumes an existing authorized route and host key. It was not run here. See [OpenSSH local forwarding](https://man.openbsd.org/ssh.1#L).

Repeat the five services, denied consent, both cancellations, expiry, pause/resume, broken forward, restart before work and interruption after reservation. Record UTC times, software hashes, public pins, action counts, resource measurements, operator attempts, received receipts and independent replay results. The two administrators should review each other’s redacted evidence and attest to their own administration and approvals. Preserve errors and absences. A shared login, test harness, second process, virtual machine or matched code alone cannot establish that gate.

## Check the included evidence

From the kit root with the pinned engine and Python available, these commands verify the saved sample receipts in temporary directories without a case or active relay.

```sh
python3 -B pilot/tests/pilot_process.py evidence/desktop replay
python3 -B pilot/tests/pilot_process.py evidence/mobile replay
python3 -B pilot/tests/pilot_process.py review-evidence/desktop replay
python3 -B pilot/tests/pilot_process.py review-evidence/mobile replay
python3 -B compare.py
```

For a fresh full rehearsal, use Node 24 with Playwright 1.66.1, axe-core 4.14.1 and Chrome, plus Rust 1.93.1 and the cached dependencies required by the locked crate. Make the two installed Node modules resolvable through `NODE_PATH`. Run `./qualify.sh /absolute/path/to/new-results` with an unused output path outside the kit. It performs local checks only. It never installs packages. The script compares codes automatically for disposable test cases only. Expect fresh identities, timestamps and resource counts. Replaying an existing signed receipt with the same retained inputs should reproduce its exact report bytes.

The kit root checksum list covers the code, staged site and evidence. The checksum list in `pilot/` covers only that companion. Checksums establish consistency with the supplied reference. Distribution and independent authentication remain open gates.

For the headless idle comparison, use the exact separate frozen ZIP identified in **FINDINGS.md**. Extract it outside this kit. Run both measurements sequentially on the same quiet Mac. Supply a new private output directory outside the kits. The harness uses only disposable fixtures. `compare.py` defaults to the supplied measurements and revised journeys.

```sh
mkdir -m 700 ../new-measurements
python3 -Bu measure.py ../AILEE-Private-Pilot ../new-measurements/baseline.json
python3 -Bu measure.py . ../new-measurements/revised.json
python3 -B compare.py --before ../new-measurements/baseline.json --after ../new-measurements/revised.json
```

The benchmark imports the selected kit’s pilot test helper. Verify the kit first. Read **review-evidence/METHOD.md** before comparing timing or resource figures.
