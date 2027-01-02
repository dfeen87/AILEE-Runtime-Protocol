# `ailee-verify` (`v2.9.2`)

Independent Rust verifier for web evidence graphs, execution histories, and Bitcoin checkpoint proofs.

Standalone verifier and conformance runner for AILEE Runtime Protocol Wire Specification v1 (`spec/v1/`).

## Table of contents

- [2.9.2 operator onboarding](#292-operator-onboarding)
- [2.9.1 maintenance release](#291-maintenance-release)
- [Install and check readiness](#install-and-check-readiness)
- [Upgrade to 2.9.2](#standalone-upgrade-to-292)
- [Private Ready kits](#matching-private-beta-kits)
- [Guided operator and customer](#guided-operator-and-customer)
- [Dashboard overview](#the-dashboard-at-a-glance)
- [Complete operator walkthrough](#complete-operator-walkthrough)
- [Evidence and reproducible reporting](#260--evidence-interpretation-and-reproducible-reporting)
- [Verification service exchange](#verifiable-service-exchange--introduced-in-220)
- [Research foundations and publications](#research-foundations--scientific-publications)
- [CLI usage](#cli-usage)
- [Bitcoin evidence trust boundary](#bitcoin-evidence-trust-boundary)
- [Execution history and independent replay](#execution-history-verification-and-independent-replay)

## 2.9.2 operator onboarding

The terminal now explains how to locate, verify and remember the optional Ready 2.9.0 companion. The menu distinguishes private paired customer sessions from same-computer practice. Installing the standalone crate still does not install the companion. No new binaries, driver changes, public dispatch or settlement qualification. See [2.9.2 release notes](RELEASE_NOTES_2.9.2.md).

## 2.9.1 maintenance release

A source-package maintenance update: pinned Rust 1.93.1, corrected MIT packaging metadata, clearer installation and companion instructions, and a navigable README. The five verification drivers, existing Ready 2.9.0 kits, paired 2.6.0 engine, and Wire Spec v1 remain unchanged. See [2.9.1 release notes](RELEASE_NOTES_2.9.1.md).

## 2.9.0 · Connected free verification and cross-platform operator readiness

AILEE Verify connects voluntary free service listings with a consent-based private request workflow. The private companion is now qualified on Apple Silicon macOS and Ubuntu 24.04 ARM64 (local virtual machine). The native Rust verifier and 2.6.0 paired engine remain separate. No account, wallet, deposit or required payment is needed for free verification.

### Install and check readiness

```sh
# Current source crate
rustup toolchain install 1.93.1 --profile minimal
# Prefer rustup shims over a separately installed Cargo (e.g. Homebrew).
export PATH="$HOME/.cargo/bin:$PATH"
cargo +1.93.1 install ailee-verify --version '=2.9.2' --locked
ailee-verify --version
ailee-verify operator-status --human
ailee-verify dashboard
```

`operator-status` without `--human` retains machine-readable JSON. Option **1** gives the readiness checklist and next actions, **2** resumes an existing signing identity, **8 → 1** runs the offline tutorial, **9** opens the optional graphical Control Center and **12 / S** guides free checks. Existing commands and shortcuts remain supported.

### Standalone upgrade to 2.9.2

Cargo installs the CLI only. It omits the companion, launchers and Search
snapshot. A missing companion on a fresh install is expected. The CLI alone
needs no Python. The separate ailee-core Python metadata (3.9+) does not
apply to Ready, which needs Python 3.11+ with SSL, SQLite, fcntl, webbrowser
and cryptography.

Rust 1.93.1 is the tested compiler and declared support floor for this patch.
The locked rusqlite dependency declares 1.89.0. The lowest compiler capable
of building the complete CLI has not been established. Use rustup and a
native build toolchain. With dependencies cached, run from the root of the
unpacked source crate in a fresh directory.

```sh
dest=$(mktemp -d)
export PATH="$HOME/.cargo/bin:$PATH"
cargo +1.93.1 install --path . --root "$dest" --locked --offline
"$dest/bin/ailee-verify" --version
"$dest/bin/ailee-verify" operator-status --human
# Optional, with the verified 2.9.0 Ready folder below
"$dest/bin/ailee-verify" operator-status --human --companion /absolute/path/to/Ready/pilot
```

Check that the CLI prints 2.9.2. For a registry upgrade,
use `cargo +1.93.1 install ailee-verify --version '=2.9.2' --locked`.
Keep the previous binary for rollback or reinstall it with
`cargo +1.93.1 install ailee-verify --version '=2.9.1' --locked`.
Stop active sessions before switching. Keep identities, recipient-held pins,
`companion.json`, case directories, originals and historical receipts intact.
Resume existing cases. Never run `new` over one or repeat an uncertain job.

Fresh standalone renders change `/generator/tool_version` and
`/report_sha256`. Reproduce gallery bytes with the pinned 2.6.0 engine in
`Ready/pilot/bin`. Keep the platform-specific `CONTROL_CENTER.sha256` and
engine pins intact. Never replace a binary inside Ready. Compare reports
and vectors for reproducibility. Local binary hashes may differ by build.

The 2.9.0 Ready evidence covers supervised Apple Silicon macOS (ad hoc
signing) and an Ubuntu 24.04 ARM64 VM. Clean-account quarantine, notarization,
physical Linux, Intel Mac, Windows, mobile hardware, spoken accessibility
and unassisted onboarding remain unqualified.

### Matching private beta kits

Download the matching `Ready-macOS-arm64.zip` or `Ready-Linux-aarch64.zip` from [release assets](https://github.com/dfeen87/AILEE-Runtime-Protocol/releases/tag/ailee-verify-v2.9.0). Linux qualification is specifically Ubuntu 24.04 ARM64 with glibc 2.39. Other architectures and OS distributions are not qualified for paired operation. For private local rehearsal, verify the outer ZIP digest, extract the complete `Ready` folder and follow START-HERE.md:

```sh
# On macOS
shasum -a 256 -c SHA256SUMS
# On Ubuntu
sha256sum -c SHA256SUMS
./ailee-verify operator-status --human
./ailee-verify dashboard
```

Python 3.11+ with SQLite, SSL and cryptography is required for the companion. A browser is optional for terminal serving but needed for graphical/customer controls. A fresh Cargo-installed CLI can run `ailee-verify serve` to locate the matching extracted companion. A detected Ready folder can be verified and used once; enter another folder if needed. No automatic download/install, wallet interaction or public exposure. Keep macOS protections enabled.

### Guided operator and customer

1. Choose **S → 1** to open or resume a private operator case. Choose **7 → 1** to export a zero-price signed listing if you have a signing identity; choosing free does not post it or accept work. The older indicative quoted listing path remains separate. Unlisted pairs need no identity setup.
2. The customer opens `Start Connected Customer.command` on Mac or `./"Start Connected Customer.sh"` in Terminal on Ubuntu, chooses a private pair, and connects over the agreed loopback/private route. Both participants compare all four code groups and explicitly type **MATCH**.
3. Operator chooses 1 for the offered service and limits, then **ENABLE**. Customer authorizes the metadata request. Operator inspects it and explicitly chooses **ACCEPT** (or declines). Acceptance reserves capacity even after cancellation.
4. Customer separately authorizes evidence release. Operator re-reviews the scope and explicitly chooses **RUN** for a single bounded attempt. Keep both roles open until a signed receipt arrives and the customer replays it against the original inputs. No manual ZIP exchange.
5. Preserve the signed receipt, original evidence and independent pins. Read the saved report or use the Control Center. To recover, reopen the original case folders with the original port. Never repeat uncertain work.

A published listing describes offered capabilities and is not proof of a live customer connection, authorization, earnings or payment. **Only supervised local operation on macOS and Ubuntu ARM64 VM is qualified.** Separate physical machines, independent human administration, WAN/public remote dispatch, real tips and production relays remain unqualified. No change to Runtime 51, Wire Spec v1, native verification or Bitcoin anchoring semantics. See [2.9.0 release notes](RELEASE_NOTES_2.9.0.md).

## 2.8.0 · Guided Operator Terminal (historical release)

Start with a built-in sample, resume your existing operator identity, or
offer free private checks from a single guided terminal. All twelve dashboard
choices and existing command shortcuts remain available. Results stay visible
until acknowledged; Help, Back, Cancel and Exit guide you through the next step.

### Quick start

For the standalone native verifier:

```sh
cargo install ailee-verify --version 2.8.0 --locked
ailee-verify --version
ailee-verify dashboard
```

Choose **8 → 1** to verify the bundled sample without an identity, wallet or
network connection. Choose **2** to resume or create a local identity,
**9** to locate the optional graphical Control Center, or **12 / S** to offer
free checks with a compatible companion.

The native crate and the separately distributed companion serve different
purposes. For the paired free-check rehearsal, obtain the matching Apple
Silicon macOS beta kit from the [release assets](https://github.com/dfeen87/AILEE-Runtime-Protocol/releases)
and follow the complete walkthrough below. The standalone installation does
not automatically download or start a companion. **Private pairing is qualified
on one Mac only; independent administration and public remote dispatch
remain unqualified.** Free checks require no wallet, deposit or payment.
Voluntary tips are disabled in this guided workflow.

### The dashboard at a glance

```text
No identity selected. Try 8 for a sample or S for free checks.

AILEE VERIFY  /  Operator dashboard                         Local beta
On this Mac
 1. View status and last directory check
 2. Resume or set up a local identity
 4. Review local reward records                 Payment research only

Private pairing  /  one customer on this Mac
12. Serve free checks in this terminal     S    ailee-verify serve
 9. Open AILEE Operator Control Center          Find or launch the companion

Offline evidence and signed files
 8. Verify web evidence                         Start with the sample
10. Customer services                      C    Prepare or replay a comparison
11. Service Inbox                          I    Inspect orders and receipts

Public listings  /  separate from private pairing
 3. Check the public directory                  HTTPS with confirmation
 5. Check a saved directory                     Offline
 6. Learn how listings work
 7. Sign a listing and save it locally

H Help    0 / X Exit
Select:
```

### Complete operator walkthrough

**Use the matching Apple Silicon macOS private beta kit with disposable practice data.** Paired work retains the published pilot’s pinned 2.6.0 verifier. The qualified kit is unnotarized. Keep macOS protections enabled.

#### Start in the extracted kit

Check the archive against the accompanying release SHA256SUMS and extract the complete ZIP into an unshared folder. In Terminal, change to the extracted Guided folder. Use Python 3.11 or newer with cryptography and a trusted local browser for paired work. No global install is needed.

~~~sh
shasum -a 256 -c SHA256SUMS
~~~

Stop if a file fails. Otherwise run

~~~sh
./ailee-verify --version
./ailee-verify dashboard
~~~

**First check** · Choose **8 → 1**. The built-in sample checks saved bytes and repeats the computation. Its expected digest ships with it. This proves neither historical capture nor authorship. Read the result. Press Enter for the dashboard or type the next choice directly.

**Navigation** · H explains the current step. B, 0, Cancel or blank Enter leave a step unless Enter has a displayed default. X exits the current program. The dashboard and paired overview use 0 to exit. At the paired overview Enter refreshes. The colon forms :help, :back and :exit also work. Use ./ before literal filenames like 0. Use 00 for a zero quote floor in the offline Inbox.

#### Dashboard map

| Choice | What to do |
|---|---|
| 1 | Check the selected local identity and last directory observation in this session. For a paired case use S. |
| 2 | Resume the original local identity or create one in an unused directory. Free checks need no local registration. |
| 4 | Read local payment research records. Regtest has no real monetary value. The CLI does not query a wallet. |
| 12 or S | Offer free private checks, review each request, authorize a run and inspect signed deliveries. |
| 9 | Find the verified companion, open a graphical operator, launch the terminal, or choose the separate legacy window. |
| 8 | Try the sample or supply your own saved snapshot, computation receipt, independent digest and chunk size. |
| 10 or C | Prepare an offline Web comparison in a disposable regtest identity, or replay a delivery using independent role keys, the original order.pin and evidence. No upload. |
| 11 or I | Inspect signed files, admit a proposal, review a delivery, export a local message or replay a receipt. Admission alone never authorizes work. |
| 3 | Check public listings using independently verified issuer keys. Only the exact word connect starts the HTTPS read. |
| 5 | Check a saved signed directory with a separate trust file. Type now for the local clock or specify whole Unix seconds to replay an earlier observation. |
| 6 | Read listing, renewal and removal guidance. Copies of old listings may persist. |
| 7 | Prepare a listing locally. For example, choose history,web and review quotes, slots and expiry. Only export signs and writes a new file. No publication. |

Public listings advertise capabilities. Neither a match nor a directory check pairs the customer, schedules work or establishes funding. Bitcoin anchor checks remain separate evidence. For advanced commands use **./ailee-verify --help**.

#### Resume without replacing an identity

**2 → 1** accepts an absolute path or a path beginning with ~/ to the private folder containing operator and book.sqlite. Enter the path as plain text with spaces and no shell quotes. Option 3 in this submenu offers a detected folder for review when available. Check name, network and public key. Select **1** for this session or **2** to remember the folder and public key. Check status with **1** on the dashboard.

For a genuinely new identity only, choose **2 → 2** and an unused folder with an existing parent. When offered, **Create in ~/.ailee** selects a new default folder. Choose a name such as orchard and the practice network regtest. Only **create** initializes it. A later cancellation cannot undo that confirmed creation. Preserve missing or damaged journals for recovery. Never paste a private key or seed.

Settings in ~/.ailee-terminal apply to dashboard, onboard and operator-status. AILEE_HOME has priority on startup. Other native service commands keep their current configuration. A saved public key mismatch blocks automatic resume.

#### Offer and deliver a free check

1. Choose **S** or run **./ailee-verify serve**. On the start screen, **2** previews the five services and limits without opening a case. **1** opens or resumes the operator. Reuse the original case and port after interruption.
2. In a separate terminal the customer runs **./ailee-verify pilot customer** from the same kit. Match the port if using a custom port. Compare all four groups directly. Each side types **MATCH** only on agreement. Stop both roles if any group differs. Keep links, codes and case folders private.
3. On the paired overview choose **1**. **A** previews all five samples with five slots and a shared 262,144-byte allowance. For one Web example choose **1** and accept the three displayed defaults. For custom service combinations enter numbers such as 1,3 or **6** for all. Each pair allows one active request, up to five checks, 262,144 bytes each and 1,048,576 bytes overall. Limits are fixed for that pair after **ENABLE**. Use **1** to pause or resume when available.
4. The customer reviews a sample and consents to sharing request metadata. The operator opens **2** and checks the full request pin, paired key, file hashes, criterion, bytes and deadline. Choose **1 → ACCEPT** to reserve or **2 → DECLINE** to refuse. Acceptance consumes the slot and declared bytes even after cancellation.
5. The customer separately releases evidence. The operator opens **2** again, reviews the released scope and chooses **1 → RUN** for one attempt. A successful native check signs and queues delivery. Keep both cases open for delivery. Only the customer can confirm replay against the originals.
6. Open **3**. Choose a signed delivery number for the full request pin, criterion and digests. Choose **1** to read the redacted report. Enter advances a page, B returns. Preserve the original signed receipt, inputs and independent pins. **4** explains optional tips. They are disabled and never gate verification or delivery.
7. **5 → OPEN** opens the same operator case in the paired Control Center. **6** shows recovery. **X** returns to the originating dashboard or shell. The customer stops separately with Control-C.

#### Companion and recovery

**9 → 1** launches the kit wrapper’s **pilot operator**. **9 → 2** launches guided serving. **9 → 3** opens the older same-host **window** rehearsal. Its cases cannot receive paired requests. Stop the graphical role with Control-C to return to the terminal.

A standalone installation can use **9** to locate the extracted Guided folder or its pilot subfolder. Choose **4** to change location and **5** to remember it. The location is stored in companion.json and files are rechecked on launch. If a prior kit was saved, select the matching reviewed kit again. The earlier 2.7.0 companion supports the paired graphical entry. Guided serving requires the matching verified companion kit.

B or lowercase cancel backs out of a decision. Only **2 → CANCEL** at the explicit reservation cancellation prompt closes that job as declined. Reserved capacity stays used. If the case changed, reread the request before making a new decision. No automatic retries.

Preserve both entire case folders under ~/Library/Application Support/AILEE Private Pilot/ or your explicit case locations. Keep database sidecars. Reopen the original roles on the same port. N starts a separate pair. Requests last at most 15 minutes and pairing lasts up to two hours. A stopped attempt stays consumed. Never resubmit uncertain work. A relay response alone cannot establish customer replay or independent administration.

## 2.7.0 · Private operator connectivity beta

The optional, separately distributed Calintio private-connectivity beta connects
consenting customer and operator roles through encrypted, authenticated handoffs.
The qualified rehearsal stages both roles on one Apple Silicon Mac. Guided
pairing, capacity limits, explicit acceptance and evidence disclosure, automatic
delivery and offline recipient replay eliminate manual ZIP exchange for the
bundled five-driver samples. Adaptive polling reduces idle CPU and network use.

The standalone Rust 2.7.0 crate retains the 2.6.0 native verification algorithms,
wire contracts and report templates; generated reports identify their actual tool
version. The companion research artifact deliberately pins the exactly reviewed
2.6.0 executable. It does not expose public remote execution, establish separately
administered machines, or implement payments. See [2.7.0 release notes](RELEASE_NOTES_2.7.0.md).

## 2.6.0 · Evidence interpretation and reproducible reporting

The native `render-report` command derives deterministic, readable reports from
saved native verification output across all five verification drivers. It
distinguishes a successful check, policy mismatch, incomplete evidence and a
refusal, with explicit scope and offline replay instructions. HTML, Markdown,
plain text and JSON exports preserve the underlying native verdict; a derived
report never replaces a signed receipt. Reports default to redaction and need
no external service. Use `ailee-verify render-report --help`.

The optional Apple Silicon Control Center beta integrates report export into
the existing customer and operator workflows. See [2.6.0 release notes](RELEASE_NOTES_2.6.0.md).
Payment research is unchanged; no live payment or dispatch capability is added.

## 2.5.0 · Free-first verification and Operator Control Center beta

Use the native terminal dashboard or the optional, separately distributed
AILEE Operator Control Center beta. The graphical companion guides free local
verification across the five supported drivers, explicit evidence disclosure,
signed delivery and recipient replay. A wallet is not required for free checks.
Voluntary tip previews and quoted paid service remain disposable regtest research.
No public remote dispatch, real-value settlement, wallet custody or earnings are
claimed.

The terminal-only crate remains lightweight. Run `ailee-verify dashboard` and
choose **9**, or `ailee-verify window --help`. On a standalone install, open an
explicitly selected local companion package via `window --companion`.
Options 10 and 11 open Customer Services and Service Inbox (C/I remain aliases).
The beta companion is distributed separately for Apple Silicon macOS; broader
platform qualification is ongoing. See [the release notes](RELEASE_NOTES_2.5.0.md).

The [private customer payment research](PREMIUM.md) is preserved for signed review
validation, read-only invoice inspection, exact PSBT verification and regtest recovery.

## 2.4.0 · Native single-order settlement evidence

The Unix `service single-receipt` command group adds a distinct, noncustodial
research receipt for one accepted verification delivery. It binds a signed
invoice, customer acceptance, unsigned external-wallet payment plan and an
offline-replayable Bitcoin inclusion receipt to the approved work. Existing
collective settlement retains its separate multi-driver contract.

The single-order path is regtest-only. Mainnet submission is disabled, no
production wallet provider is qualified, and verified settlement evidence under
a supplied tip is not evidence of actual earned compensation. Native
batch rewards remain separate, and no deposit, custody or wallet secrets
are required. See the [receipt profile and offline sample](SINGLE_RECEIPT_V1.md)
and [2.4.0 release notes](RELEASE_NOTES_2.4.0.md).

## 2.3.0 · Interconnected evidence continuity

On Unix, `ailee-verify service verify-continuity` replays a bounded, offline
comparison of a Calintio observation, signed directory offer, two Ignite
records and an archived Bitcoin inclusion proof. The [profile](CONTINUITY_V1.md)
defines the independent policy inputs, time limits and exit codes.
See the [2.3.0 release notes](RELEASE_NOTES_2.3.0.md) for compatibility and scope.

### Try the archived comparison

Start in this crate directory or the extracted crate on Unix. Use an
installed Rust 1.93.1 toolchain with native build tools and the locked
dependencies cached. The repository-wide Runtime pin of 1.85.0 is too old for these
standalone verifier dependencies; select Rust 1.93.1 explicitly. The override below affects this subshell only. This command
installs the crate in a new directory without replacing another CLI.

```sh
(
  set -eu
  umask 077
  work=$(mktemp -d)
  work=$(cd "$work" && pwd -P)
  export RUSTUP_TOOLCHAIN=1.93.1 CARGO_TARGET_DIR="$work/target"
  cargo install --path . --frozen --root "$work"
  v="$work/bin/ailee-verify"
  "$v" --version
  f=tests/fixtures/continuity-v1
  "$v" service verify-continuity --evidence "$f/evidence.json" --policy "$f/policy.json" --at 1798503900
)
```

Expect the installed crate version and `"eligible": true` for the historical example.
The fixture includes its own test policy. Recipients must obtain approvals
independently. A hold exits 3 and preserves the historical report. An invalid
comparison exits 1 without a partial result. No capture, publication,
operator setup, dispatch, payment or Bitcoin transaction occurs.

## Verifiable Service Exchange · introduced in 2.2.0

Version 2.2.0 adds the native `service exchange` workflow and dashboard
**C** (Customer services) and **I** (Service inbox). Signed work orders,
durable local decisions, committed attempt records, recoverable delivery
receipts and independent recipient replay connect the five native verification
drivers. Interrupted dispatch remains indeterminate rather than automatically
retrying. Phase F separates confirmed reward observations, local clock
continuity and proof-backed Bitcoin inclusion claims.

The exchange remains a **research-qualified, unpaid offline rehearsal**.
Use new disposable regtest identities for the [offline handoff](SERVICE_EXCHANGE.md).
No production paid operation, wallet access, automatic execution or mainnet
broadcast is introduced. Existing operators should preserve their original
identity for status and directory discovery. Separate authorized customer
funding and independently verified settlement remain necessary for paid services.

### Try a Web publication integrity comparison

Run this from the unpacked research crate or this crate directory on Unix.
Use Python 3.11+, Rust 1.93.1, native build tools and cached dependencies.
This guided exercise prepares the sample archives, roles and approval files
for you. No SQL, wallet, Web connection or key handling is needed.

```sh
umask 077
practice=$(mktemp -d)
practice=$(cd "$practice" && pwd -P)
RUSTUP_TOOLCHAIN=1.93.1 CARGO_TARGET_DIR="$practice/target" cargo build --offline --locked --release
v="$practice/target/release/ailee-verify"
python3 -I -B qualification/customer.py "$v" "$practice/comparison"
```

1. Type `start` to use two synthetic archives. The practice quote is 120 sat.
   Try **140** as the price ceiling and **30** minutes as the dispatch deadline.
   These are example terms. No money moves.
2. Choose **1** to report a match or difference, or **2** to require a match.
   Both choices require two valid packages and a verified comparison link.
   Review the terms and type `prepare` to save the proposal locally.
3. You play both roles. Each prompt names the action and asks you to type
   its word. The provider imports and agrees. The requester authorizes. The
   provider accepts and delivers. A fresh process recovers the receipt even
   though the original reply was discarded. Type `replay` as the recipient
   and `review` as the requester. To stop, leave a decision blank. The
   exercise removes temporary signing identities on exit. Use a new output
   directory for another exercise.
4. Read `$practice/comparison/summary.txt`. The two recorded URLs differ and
   both archived bodies contain the same 64 bytes. The summary describes
   exactly what replay checked. It cannot establish what is live now.
   The signed receipt is `delivery.json`. The independently reproduced
   machine report is in `verified.json` beside it.

To revisit the delivery after restarting, keep the original practice path.
Open the dashboard using the commands below. Choose **C**, then **2**.
Enter `delivery.json`, `retained/order.pin` and `retained/evidence` in that
order, then type `replay`. This uses your earlier approvals. Access to the
disposable signing keys is unnecessary.

```sh
(cd "$practice/comparison" && "$v" dashboard --trust retained/trust.json)
```

For a separate manual rehearsal choose **C**, then **1** in a new private
regtest requester home. Supply an approved signed ad, two authorized archived
packages and your own policy file. See [customer instructions](SERVICE_EXCHANGE.md#customer-files).
Choose **I** for inbox decisions. No action publishes or funds a request.

## Guided Operator Experience · introduced in 2.1.0

**Start with a sample verification offline.** No identity, wallet, address,
node or trust file is needed. Version 2.1.0 introduces three native commands:
`dashboard`, `onboard` and `operator-status`. Use the local installation
below for the 2.4.0 release. Earlier 2.2.0 releases support the dashboard
and exchange; 2.3.0 introduced the continuity comparison.

Choose **8**, then **1** for the offline tutorial. Existing operators should
retain their original `AILEE_HOME`. The isolated installation below
keeps the existing binary intact.

### Install from this checkout or an unpacked crate

On Unix, start in `sdk/ailee-verify` or the extracted crate root next to
`Cargo.toml`. Use Rust 1.93.1 with native build tools and cached locked
dependencies. If Cargo reports a missing dependency, prepare the cache on an
approved build machine before running offline.

```sh
umask 077
export RUSTUP_TOOLCHAIN=1.93.1
preview=$(mktemp -d)
preview=$(cd "$preview" && pwd -P)
CARGO_TARGET_DIR="$preview/target" cargo install --locked --offline --path . --root "$preview"
v="$preview/bin/ailee-verify"
"$v" dashboard --help
"$v" dashboard
```

Choose **8**, then **1**. Look for `PASS` and a receipt SHA-256. The verifier
compares a bundled synthetic snapshot with its known body digest and recomputes
the byte profile in 256-byte chunks. The example supplies its own digest.
It cannot establish independent provenance, publisher truth, historical capture,
physical execution or Bitcoin anchoring. Choose **0** to exit.

For your own saved evidence choose **8**, then **2**. Supply the snapshot
(up to 2 MiB), receipt (up to 32 KiB), independently retained lowercase
SHA-256 of the body and expected chunk size (a power of two from 256 to
65536). A failed comparison produces no success receipt.

### Set up or resume an operator

**Existing operators** should keep their original `AILEE_HOME` and run
`"$v" operator-status` first. Protect both the private directory and its backups. A missing or damaged journal needs investigation. Preserve it and
recover the complete matching state from a trusted backup. Do not initialize
another identity over it.

For a **disposable first run**, use this subshell in the same terminal. It
preserves your previous settings. Choose a name like `demo`, type `regtest`,
review the path, type `create` and press Enter to skip registration.

```sh
(
  export AILEE_HOME="$preview/practice"
  "$v" onboard &&
  "$v" operator-status &&
  "$v" dashboard
)
```

For an identity you intend to retain, choose an unused absolute path under a
private, existing parent outside the temporary directory. Leave the final
directory uncreated. Keep that same `AILEE_HOME` for future sessions. After an
interruption run `"$v" onboard` again with the same path. Blank answers cancel
or skip the current step. A confirmed identity survives skipped registration.

Registration is optional. Use only a public native P2WPKH receiving address
for the selected network. Never paste a seed, password or private key. Setup
preserves an existing registration. A registered destination does not prove
wallet control. No operator deposit or Bitcoin fee is required.

### Use the dashboard

| Choose | What happens |
| --- | --- |
| 1 or 4 | View local status or reward records. Wallet balance stays unknown. Regtest amounts have no monetary value. |
| 2 | Create an identity or resume setup. |
| 7 | Prepare a signed listing locally. Enter drivers in your preferred order, a positive quote per job in satoshis, shared capacity (1–128), lifetime (1–168 hours) and a new file path outside the private home. Review the terms and type `export` to sign. |
| 6 | Review voluntary submission, renewal and removal. Only the signed public JSON file is intended for sharing. No automatic submission or renewal occurs. |
| 5 | Check a saved JSON array of signed listings against independently authenticated role keys at a chosen Unix time. Use paths as entered, without shell variables. |
| 3 | After you type `connect`, check one public HTTPS feed. The local trust file stays on your machine. |
| 8 or 0 | Replay offline evidence or exit. |
| C (2.2.0 offline rehearsal) | Prepare a Web comparison or read a delivery after independent replay. |
| I (2.2.0 offline rehearsal) | Inspect the offline service inbox, import an approved proposal, replay or review a receipt, or export a signed message. |

For discovery, enter the trust path when prompted or start with
`"$v" dashboard --trust /path/to/trusted-keys.json`. See the
[trust file and wallet-free example](SERVICE_DISCOVERY.md). Unknown issuers,
duplicate providers or overlapping roles fail the check. Never import trust
from the feed. An empty catalog establishes no demand information. The summary
lasts for this session only. An offline replay makes no connection. Failed
checks clear the previous observation. A successful signature check cannot
establish freshness or independent administration.

A valid signature binds a listing to a trusted role key. Proposals are local matches at
the supplied time. Paid work needs a separate agreement with customer funding,
verified delivery, acceptance and settlement. Discovery cannot accept work,
credit earnings or spend Bitcoin. The `earned_sat` field in an advanced
discovery plan counts earnings from that action alone. Local reward totals
come from the verified journal. When `reward_observations_recorded` is false, the zero
totals count only the absence of recorded positions. Pending includes
claimable amounts. Quarantined amounts are separate. Even confirmed records
reflect only the last observation. Mainnet broadcast remains disabled.

## What's new in 2.0.2 — Research White Paper & Reproducibility Citation

[![AILEE Verify white paper DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25725727.svg)](https://doi.org/10.5281/zenodo.25725727)

**[AILEE Verify: A Distributed Economy for Independently Verifiable Computing on Bitcoin](https://doi.org/10.5281/zenodo.25725727)** (Don Feeney, December 28, 2026; Zenodo technical note) presents the v2.0.0 architecture and evidence boundary. It connects the five verification drivers, Bitcoin-anchored dual clock, collective fee amortization, signed service discovery, and deposit-free customer-funded participation. It reports local qualification and actual regtest settlement, not live mainnet earnings, customer demand, or independent administration.

This documentation-only patch integrates the new research citation and preserves all five prior publications, the 2.0.1 public directory and onboarding guide, and the existing Rust implementation. AILEE Runtime Protocol remains at 51.0.0.

## What's new in 2.0.1 — Public Service Directory & Operator Onboarding

This documentation and packaging release links the independently hosted, opt-in [AILEE Service Directory](https://dfeen87.github.io/AILEE-Service-Directory/) and adds an explicit terminal quick-start. The verifier's Rust implementation, frozen v1 evidence and 2.0.0 trust and settlement semantics are unchanged.

- [Directory website](https://dfeen87.github.io/AILEE-Service-Directory/)
- [Public JSON feed](https://dfeen87.github.io/AILEE-Service-Directory/feed.json)
- [Participation and signed listing submission](https://github.com/dfeen87/AILEE-Service-Directory)

### Manual operator setup (historical 2.0.2 example)

For guided onboarding, use the latest quick-start above instead. The commands below target a new manual installation. Existing operators must retain their original home.

```sh
cargo install ailee-verify --version 2.0.2 --locked
umask 077
mkdir -p "$HOME/.config/ailee"
export AILEE_HOME="$HOME/.config/ailee/operator"
ailee-verify service init my-operator --network mainnet
ailee-verify wallet register -
ailee-verify wallet status
ailee-verify rewards balance
ailee-verify rewards history
```

Use `service init` only for a new protected identity directory; existing operators must reuse their own configured `AILEE_HOME`. Paste a public native P2WPKH receiving address on standard input and finish with EOF (Ctrl-D on Unix). Never enter a wallet secret or recovery phrase. An authenticated registration binds a destination, not wallet ownership, a verified balance, or earnings. The verifier does not broadcast mainnet payments.

### Read the live directory

After independently authenticating the relevant service keys, create your own `trusted-keys.json` according to [SERVICE_DISCOVERY.md](SERVICE_DISCOVERY.md). Do not trust every key simply because it appears in a public feed. The current strict profile refuses unknown issuers; use an appropriate selected subset or per-issuer feed after independently establishing trust.

```sh
ailee-verify service discover-url \
  --url https://dfeen87.github.io/AILEE-Service-Directory/feed.json \
  --trust trusted-keys.json --at "$(date +%s)"
```

The request is read-only and the local trust file is not transmitted. Signed expiry is evaluated against the supplied reference time. The public directory's own refresh or status is not independent evidence of freshness, funding, or identity independence. A match is a proposal only. Work, funding, acceptance, and compensation must be authorized separately; no automatic payouts or guaranteed earnings are implied. See [service discovery](SERVICE_DISCOVERY.md) and [service guide](SERVICE.md).

## What's new in 2.0.0 — Distributed Verifiable Computing & Bitcoin Incentives

**Research-qualified service coordination and economic verification. Not a
production payment system.** Version 2.0 brings together independent
verification, distributed service discovery and Bitcoin-denominated incentive
research. Ordinary computers can advertise supported capabilities off-chain,
discover authenticated requests, and select eligible research work under
standing operator-approved agreements. The five verification drivers (history,
custody, web, reuse and collective) build on the dual-clock architecture,
portable evidence graphs and independently reproducible execution histories.
Bitcoin remains an external checkpoint and settlement reference; advertisements
are not Bitcoin transactions and incur no Bitcoin transaction fee.

The deposit-free model is deliberate: compensation is conditional on genuine
customer funding, independently verified delivery and acceptance rather than
operator-funded collateral or on-chain slashing. Signed listings and locally
retained agreement policies bound participation; an uncompleted or ineligible
service does not establish payment entitlement. The local demonstration does not
establish global reputation or enforce durable cross-node reservations.
Collective anchoring and the separate, qualified regtest batch (two to five
distinct services) amortize potential network costs. They do not require one
Bitcoin payout per verification task, change consensus, or create rewards
from avoided costs. Any shared reserve is customer-funded and explicitly
consented.

An example use case is publication-integrity verification: compare approved
financial statements, research evidence or software release documents against
authorized served copies and deliver a reproducible evidence report of
consistency or differences. The research candidate shows how such services
could be coordinated; no real buyer or standing purchase is claimed.

### Operator economics and trust boundaries

The optional `service select-local --cost-policy` evaluates **caller-supplied
estimates** of labor, computation, support, allocated overhead, operator-paid
network costs and shared setup expenses. It may decline work that does not meet
the requested minimum contribution. In the synthetic 1,250-sat-per-job
illustration, one eligible job projects a loss of 80 sat and is declined;
two jobs sharing setup project 200 sat; three project 480 sat; four project
760 sat. The results assume full collection and do not measure actual income,
costs, demand, energy use or funding. A quote, catalog or selected proposal
never establishes spending or work authority. Zero demand earns zero.

**Qualification at the research cutoff:** 274/274 native Rust tests in both
debug and release, on working source and separately unpacked crate; 43/43
frozen conformance fixtures; two feed-assembler tests; offline archived Web
and historical five-driver settlement replay. Three disposable local identities
selected and reproduced a Web report; actual Bitcoin Core regtest previously
settled a 100,000-test-satoshi funded batch with 96,000 test sat paid to workers.
Regtest funds have no real-world value. No real Bitcoin was spent or earned.
Independent administration, durable cross-session reservations, genuine
customer demand, live financial operation and actual energy effects remain
unqualified. Mainnet submission is disabled. No new token, imposed operator
deposit or guaranteed earnings.

### Research CLI

These additions require a Unix build and explicit local configuration. They are
opt-in research functions, not an automatic revenue service. No funded marketplace is supplied; the external opt-in directory is linked above.

| Command | Purpose |
| --- | --- |
| `service discover` | Plan matches from explicit local request and provider catalogs |
| `service sign-listing`, `service discover-signed` | Sign opted-in service metadata with a local AILEE identity and match against recipient-selected public keys |
| `service discover-url`, `service discover-snapshot` | Read one operator-selected public HTTPS feed or replay an independently pinned archived feed |
| `service select-local` | Evaluate local standing-agreement limits; optionally apply caller-supplied cost policy |
| `service quote`, `service verify`, `service graph` | Quote a bounded research batch, independently replay granted evidence and inspect local journal/graph |
| `wallet register`, `wallet status`, `rewards balance` | Bind a public receiving address, inspect local status and report evidence-based reward accounting |
| `verify-settlement` | Independently verify bounded settlement evidence with authorized inputs and a retained tip |

For a wallet-free start, clone or extract the crate and follow
[service discovery](SERVICE_DISCOVERY.md). Try the included synthetic
catalogs (the reference time is illustrative; there are no real jobs):

```sh
ailee-verify service discover --requests examples/discovery/requests.json --providers examples/discovery/providers.json --at 100
```

For the separate funded-batch, external-wallet and regtest workflow, see
the [service guide](SERVICE.md). Never provide Bitcoin private keys or a
recovery phrase to the verifier. Receiving-address registration does not
establish wallet control, a balance, an available job or earned compensation.
Review all trust assignments, retention and payment consent independently.
The 1.9.0 release capabilities and all six research citations remain documented
below. AILEE Runtime Protocol version 51.0.0 is unchanged.

## What's new in 1.9.0 — collective checkpoint verification

The experimental Unix command `verify-collective-package` independently checks
`collective-interchange/1` offline. Version 1.9.0 introduces the bounded collective
verification profile; the previous 1.8.1 executable does not include this command.
The AILEE Runtime Protocol remains independently versioned at 51.0.0.

**Companion technical note (Paper V):** [Collective anchoring and fee amortization in ailee-verify v1.9.0](https://doi.org/10.5281/zenodo.25703320). The associated reproducibility evidence evaluates the bounded collective checkpoint candidate, modeled anchoring costs, and explicit trust boundaries.

From this crate directory, with a local build, replay the public
four-member regression fixture using these **test-only** pins.

```sh
cargo build --locked --offline --release
target/release/ailee-verify verify-collective-package \
  --plan tests/collective/4/plan.json --package tests/collective/4/package.bin \
  --policy-pin 9a58964ae186f59b668397261ff80832a9360b86593a3e8119d25d5e8c0e0cb9 \
  --commitment-pin a6370ad52ad70d1a4727e5ffa02d3c7e069a362642d323782b84f2da6006ca62 \
  --review-pin 4fcd22a82759a64476b1576130560dc296576edaf911b56eed4a9474711efb1c \
  --package-pin 3bba9bb5f5803eb1ceed67eedd0ed59095021ba0f46253f90598b44ff388eec6
```

For the optional isolated inclusion check append both
`--regtest-proof tests/collective/4/proof.json` and
`--trusted-regtest-tip 650bd8a996a3e214b6299dc383fc695a2dd9b0413063860281e796d832a2c7c3`.
Only a three-header regtest proof for the exact aggregate and a txid-bound
OP_RETURN is supported. The coinbase fixture supplies no fee observation.
The command never contacts a node or peer.

Each recipient must retain its own sorted plan, policy digest, exact commitment
and historical terms digest. Pin the package SHA-256 separately for a peer
receipt. Never accept these values from the artifact sender as trust.
Use regular files without links or parent traversal. Only the bounded
SIMULATED outage/recovery profile with complete journal, 50-tick epochs and
three required confirmations is accepted. The checkpoint chain and metadata
are replayed. Unprovided inventory files, actual execution, administrative
independence, present authority, freshness and mainnet settlement remain
unverified. Signed quotes use a modeled 234-vB carrier, rounded up once per
transaction. Repeated normalized payload pairs count once. No payment,
signing, broadcast or automatic scheduling is available.

Version 1.9.0 has 36 substantive CLI commands (excluding built-in help).
The collective report is also a supported source of bounded read-only SQL;
the verifier always replays the package with recipient pins before projecting
any report fields. For example, from the same crate directory:

```sh
target/release/ailee-verify query --sql \
  "SELECT path, value_json FROM verification_fields WHERE path LIKE '/modeled_%' ORDER BY path" -- \
  verify-collective-package \
  --plan tests/collective/4/plan.json --package tests/collective/4/package.bin \
  --policy-pin 9a58964ae186f59b668397261ff80832a9360b86593a3e8119d25d5e8c0e0cb9 \
  --commitment-pin a6370ad52ad70d1a4727e5ffa02d3c7e069a362642d323782b84f2da6006ca62 \
  --review-pin 4fcd22a82759a64476b1576130560dc296576edaf911b56eed4a9474711efb1c \
  --package-pin 3bba9bb5f5803eb1ceed67eedd0ed59095021ba0f46253f90598b44ff388eec6
```

These SQL rows are derived from verified evidence, not new proofs. The
explicit flags `mainnet_anchored`, `bitcoin_finality_verified`,
`independent_administration_verified`, and `operational_authority` remain
false even if the optional regtest inclusion check succeeds.

### Standalone adversarial qualification

`cargo test --offline --locked --all-targets` (with locked dependencies
already cached) exercises 69 preserved negative cases, including 35
coherently re-signed mutations, plus three exact fee-rounding cases in
`tests/collective_cases/`. All are synthetic public evidence, with exact
package, policy, commitment and reviewed-terms pins. The crate requires
neither Python nor Bitcoin Core to reject them. These additive case fixtures
do not alter the frozen Wire Spec v1 conformance suite.

## Research foundations & scientific publications

The seven-paper AILEE research series is documented on Zenodo, including
technical reports, the v2.0.0 white paper, and an accessible introduction. They describe the architecture, mathematical foundations, qualification methods,
experimental results, and explicit verification boundaries, from the original
dual-clock concept to the current runtime and independently versioned verifier. Each
report has a DOI for citation and reproducibility.

1. [Beyond the Blockchain Clock: Dual-Clock Governance and Verifiable Execution Evidence in Distributed Systems](https://doi.org/10.5281/zenodo.25607861) — v39.0.0–v39.1.0; the dual-clock foundation and Network Observatory.
2. [Evidence Without Authority on Untrusted Networks: Layered Transparency, Continuity, and Federated Idempotency in the AILEE Runtime Protocol](https://doi.org/10.5281/zenodo.25637669) — v40.0.0–v43.0.0; transparency, crash recovery, durable dispatch, witness quorum analysis, and the frozen adoption kit.
3. [Evidence Without Authority II: Bitcoin-Anchored Verifiable Execution Histories, Dual-Clock Continuity, and Adaptive Distributed Intelligence](https://doi.org/10.5281/zenodo.25693764) — v44.0.0–v51.0.0, including ailee-verify 1.7.0 qualification; independent replay, custody, reorganization-aware anchoring, compact evidence, and adaptive intelligence.

4. [Explicit Trust Boundaries in Offline Verifiable Computing: Architecture, Adversarial Evaluation, and Bitcoin Mainnet Anchoring in ailee-verify v1.8.0](https://doi.org/10.5281/zenodo.25701210) — technical evaluation of the published 1.8.0 verifier, with archived and fresh web evidence, bounded SQL refusals, Ignite provenance, existing mainnet inclusion proof replay, and executable supplementary evidence.

5. [Collective Anchoring and Constant On-Chain Commitment Footprint in ailee-verify v1.9.0](https://doi.org/10.5281/zenodo.25703320) — native Rust collective checkpoint replay, low-S P-256 offers, rollback continuity, deduplicated modeled fee amortization, and the adversarial reproducibility supplement. The qualified evidence is limited to a bounded local research candidate and isolated regtest inclusion; it does not establish paid mainnet fee savings or independently administered production deployment.

6. [AILEE Verify: A Distributed Economy for Independently Verifiable Computing on Bitcoin](https://doi.org/10.5281/zenodo.25725727) — v2.0.0 white paper; independent verification architecture, public opt-in discovery, cost-aware service participation, collective anchoring and customer-funded regtest settlement. No real Bitcoin earnings, external operator independence or live settlement is established.

7. [Verification Without Blind Trust: Making Distributed Computing Understandable](https://doi.org/10.5281/zenodo.25900851) — accessible introduction to the AILEE Protocol and Calintio, explaining dual-clock continuity, independent replay, evidence inspection and the limits of verification. The reported private evaluation does not establish independent physical-machine operation, live Bitcoin synchronization or real payments.

[![Paper IV DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25701210.svg)](https://doi.org/10.5281/zenodo.25701210)
[![Paper V DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25703320.svg)](https://doi.org/10.5281/zenodo.25703320)

### Cite the v2.0.0 white paper

```bibtex
@techreport{feeney2026aileeverify,
  author      = {Feeney, Don},
  title       = {AILEE Verify: A Distributed Economy for Independently Verifiable Computing on Bitcoin},
  institution = {Zenodo},
  type        = {Technical note},
  year        = {2026},
  month       = dec,
  doi         = {10.5281/zenodo.25725727},
  url         = {https://doi.org/10.5281/zenodo.25725727}
}
```

These reports are technical research and reproducibility records, not claims of formal peer review or production qualification. The verifier implements only the capabilities and evidence boundaries described in its version-specific documentation.

## What's new in 1.8.1 — research and reproducibility update

This documentation-only patch adds the fourth AILEE technical report and its
Zenodo-hosted supplementary evidence. The 1.8.0 Rust verification implementation,
CLI contracts, dependency versions, and frozen conformance vectors remain
unchanged. Runtime Protocol 51.0.0 and operational verifier pins are unchanged.

### Paper IV: explicit trust boundaries

The report evaluates the **published 1.8.0** binary and emphasizes that
verification reports expose command-specific positive checks and explicit
limits rather than conferring blanket trust or operational authority.

- **57 expected CLI outcomes:** 32 exit-0 commands, 24 expected refusals
  (including all 11 adversarial SQL probes), and one expected exit-3
  graph diagnostic.
- **179 published-crate tests and 43 frozen conformance verdicts** passed.
- **Bounded SQL:** a Cartesian join representing 11,019,960,576 virtual
  rows was interrupted in 7.969 ms in the fresh macOS replay, including
  process startup and verification. Timing is workload- and host-specific.
- **Portable web evidence:** exact package reconstruction, corruption
  refusal, deterministic replay and comparison graph fault isolation.
- **Ignite:** separately qualified synthetic chains and the first hosted
  signed Beacon ([main run #1683](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/52183879515)),
  verified against a separately retrieved recipient pin.
- **Bitcoin:** offline verification of an existing public transaction and
  the six-header proof-of-work segment at heights 981,892–981,897, plus
  byte-identical recorded responses from two HTTPS endpoints. No new
  transaction, wallet access, fees, or Bitcoin consensus change occurred.

The [supplement](https://doi.org/10.5281/zenodo.25701210) contains 130 ZIP
entries, 129 checked SHA-256 hashes, retained artifacts, fresh transcripts,
a claim matrix and executable reproduction scripts. After downloading and
extracting the supplementary ZIP, run from the extracted directory:

```sh
cargo install ailee-verify --version 1.8.0 --locked
shasum -a 256 -c SHA256SUMS.txt
python3 scripts/verify_offline.py
```

The harness intentionally requires **1.8.0**, the version evaluated in the
paper; it does not accept 1.8.1 as a substitute for those measurements.
Live observations are separate, opt-in, and may change. Verification is
relative to independently trusted pins; it does not establish capture-time
authenticity, physical execution, operator independence, current Bitcoin
consensus, or test-report truth. A public witness may independently anchor
a specific commitment subject to their own policy and funds; this verifier
does not submit or authorize transactions.

### Cite Paper IV

```bibtex
@techreport{feeney2026explicit,
  author    = {Feeney, Don},
  title     = {Explicit Trust Boundaries in Offline Verifiable Computing:
               Architecture, Adversarial Evaluation, and Bitcoin Mainnet
               Anchoring in ailee-verify v1.8.0},
  year      = {2026},
  month     = dec,
  publisher = {Zenodo},
  version   = {1.8.0},
  doi       = {10.5281/zenodo.25701210},
  url       = {https://doi.org/10.5281/zenodo.25701210}
}
```

## What's new in 1.8.0

Version 1.8.0 extends AILEE's independent verifier from portable execution
histories and cryptographic continuity into **verifiable web evidence
interchange and interconnected evidence graphs**. It connects bounded
HTTPS observations, independently replayable computations, portable
packages, optional Bitcoin proof binding and signed CI evidence through
explicit cryptographic commitments.

- **1.8A–C — Query and explore:** bounded read-only SQL over native evidence;
  public HTTPS observation, offline snapshot checks and comparison; an
  interactive terminal explorer with optional independently pinned anchor
  assessment.
- **1.8D–E — Deterministic computation and efficiency:** content-only byte
  profiles, replayable receipts, content-addressed reuse and local paired
  benchmarks. Adaptive admission is experimental, not activated; the meter
  evaluator integrates supplied readings and does not establish physical
  energy savings.
- **1.8F — Portable interchange:** exchange exact bounded snapshots,
  computation receipts and optional Bitcoin inclusion proofs; recipients
  supply independent package/body pins and replay before acceptance.
- **1.8G — Web evidence graphs:** connect independently replayed packages,
  compare exact evidence and diagnose affected links without treating other
  edges as invalid. A strict graph check refuses incomplete evidence.
- **1.8H — Ignite Evidence Beacon:** stage signed finite CI report records,
  authenticate them relative to separately acquired run-attempt pins, and
  connect two records to a checked web graph. The trusted main-branch
  workflow is configured to stage an artifact after successful qualification;
  this is not a deployed global graph, a proof of physical execution, a
  GitHub-issued attestation or a guarantee of freshness.

All prior verifier commands and frozen Wire Spec v1 fixtures remain
supported. The runtime stays at 51.0.0. A verified package proves only its
specified replay and commitment relationships; TLS observation does not
establish publisher truth or historical capture, and an optional Bitcoin
proof is conditional on the recipient's independent chain-view trust.

Technical profiles and reproducible examples: [portable web package](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/WEB_PACKAGE_V1.md) ·
[web evidence graph](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/WEB_GRAPH_V1.md) ·
[Ignite Beacon](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/IGNITE_V1.md) ·
[qualification record](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/docs/VERIFIER_1_8_RELEASE.md).

## What's new in 1.7.0

Version 1.7.0 adds `verify-custody-transitions`, an independent native Rust
verifier for the **closed v48 first-import recovery trace**
(`ailee-custody-transitions/1`). It moves beyond signed receipt ancestry:
the verifier authenticates eleven contiguous receipts, the independently
pinned enrollment and witness, and reconstructs ten exact state snapshots
covering a disable/re-enable generation rotation, one index and one package
reservation, interrupted import intent, recovery round and a single durable
accepted-version advance. Both endpoint receipt pins and the expected
import-row digest must be selected outside the evidence.

This is not a general interpreter for all v48 transitions. Other trace shapes
refuse. A positive verdict establishes consistency of this supplied trace
with its closed state-transition profile; it does not establish live permit
consumption, actual import or execution, real-time deadlines, listener
ownership, current freshness, package replay, decision correctness, operational
configuration, authority or independence. The existing receipt-only command
and its explicit unverified semantics remain unchanged.

See [the 1.7.0 verifier qualification](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/docs/VERIFIER_1_7_RELEASE.md).

## What's new in 1.6.0

Version 1.6.0 adds `verify-compact-evidence-pair`, a standalone native Rust
verifier for the exact bounded two-member compact evidence format introduced
in the V50J pilot and used in V51's efficient paired verification path.

Supply a canonical batch manifest, both indexed member proofs and the
domain-separated commitment obtained independently of the evidence. The
command checks the manifest pin, strict closed schemas, member ordering,
context binding, distinct history identities and evidence digests, declared
counts, both leaf hashes, both reciprocal sibling paths and the exact
Merkle root. It works entirely offline without Python or Node.

**Trust boundary:** successful verification establishes membership of two
distinct history summaries in a caller-pinned batch, not that their
claimed execution records were replayed, their custody receipts or peer
journals verified, or their native continuity, Bitcoin inclusion, settlement,
freshness or operational authority established. Full V51 evidence replay
remains in the runtime tools. The public fixture uses the exact original
V51 benchmark input, exported without changing the commitment.

See [the 1.6.0 verifier qualification](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/docs/VERIFIER_1_6_RELEASE.md).

## What's new in 1.5.0

Version 1.5.0 is the documentation and package-discovery update accompanying
[AILEE Runtime Protocol v50.0.0](https://github.com/dfeen87/AILEE-Runtime-Protocol/pull/284).
It positions the standalone Rust verifier within AILEE's Bitcoin-anchored
dual-clock architecture: continuous off-chain computation, independently
replayable execution histories, cryptographic authority and custody evidence,
and externally anchored checkpoint ordering.

The wider v50 runtime adds cumulative heartbeat continuity, multi-peer
reconciliation, reorganization-aware anchoring, compact evidence commitments,
fee-aware scheduling and governed federated learning. Its independent review
qualified 296 runtime pilot tests and reduced local compact reconstruction
and federated replay latency by 44.26% and 52.48%, respectively. These
measurements apply to the **runtime pilot**, not this Rust executable.

The standalone verifier remains the offline trust boundary for supported
Wire Spec v1 messages, portable histories, signed custody chains, bounded
execution replay, Bitcoin checkpoint proofs and deterministic federated
round evidence. This release preserves the complete 1.4.0 verification
implementation, CLI contracts, dependency versions and frozen conformance
vectors; no new v50 evidence formats or native verification commands are
introduced. Full v50 continuity, compact multi-history evidence and governed
federation replay remain with the separately qualified runtime tools.
Mainnet observation is read-only in v50, transaction qualification is
isolated regtest, and learned fee models remain shadow-only.

See the [v50 technical qualification](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/0dc9ab0/docs/V50_LOCAL_QUALIFICATION.md)
for architecture, evidence and qualification boundaries.

**Technical topics:** AILEE, Bitcoin, cryptography, verification, verifiable
histories, deterministic CBOR, Ed25519, ML-DSA, transparency, and
cryptographic continuity.

## What's new in 1.4.0

Version 1.4.0 extends standalone verification into the v49 dual-clock checkpoint pilot. Two new native Rust commands verify Bitcoin Core **regtest** inclusion attachments against independently retained bridge commitments and a separately pinned validating-node tip. They validate canonical evidence, transaction identity, proof-of-work header linkage, Merkle inclusion and the exact OP_RETURN commitment. Pair verification compares two distinct commitments under one chain view and reports block inclusion order only when both meet the verifier's confirmation policy.

This complements authenticated execution replay, portable histories, and signed custody continuity from earlier releases. It is deliberately an offline **anchor-evidence** verifier: full bridge history/heartbeat and reconciliation-journal verification remain with the separately qualified v49 runtime tools. It does not establish live chain selection, mainnet settlement, Bitcoin finality, physical execution time, or operational authority.

`ailee-verify` preserves frozen `spec/v1` compatibility and is versioned independently from runtime releases, contains zero Python/Node/research-directory dependencies, and independently verifies:
- Strict RFC 8949 §4.2 deterministic CBOR with pre-authentication bounds prior to crypto,
- Dual-profile Ed25519 + pure FIPS 204 ML-DSA-65 signatures (`ctx = ""` vs. `ctx = "ambient-vcp-v4-hybrid-auth"`), HashML-DSA rejection, and decoded raw public-key distinctness (`32B` / `1,952B`),
- `canonical_request_digest`, `validate_canonical_request_bytes`, `slot_key`, `idempotency_key`, and 14-key `IDEMPOTENCY_CONFLICT` reject privacy,
- RFC 9162 inclusion & consistency proofs, RFC 9942 sidecars, restricted 3-line C2SP checkpoints/cosignatures, bare continuity chains, CORC D02+D14 qualification, and fail-closed 4-axis / 5-axis admission gates,
- Salted SHA-256 commitments/openings, offline public-only evidence bundles (`private_workload_verified: false`, `independence_proven: false`) with traversal/symlink-safe `bundle_subdir` resolution (`ERR_PUBLIC_BUNDLE_PATH`), and CBOR-bound warning-only `DependencyManifest`s (`ERR_MANIFEST_BINDING`),
- Opening verdicts distinguish disclosed commitments, signed issuer consent, and a bound private record with a signed inclusion sidecar. Private record verification uses independently supplied issuer and executor node IDs and TLS SPKI pins as well as their raw keys. A single opening cannot establish private five-axis qualification, which requires the retained history and its witness evidence. The frozen G02 vector verifies disclosure and signed consent.
- Offline Bitcoin evidence (`verify-bitcoin-anchor`: header PoW/linkage, available MTP history, segment chainwork, SegWit-stripped `txid`, Merkle inclusion, canonical OP_RETURN and recomputed ARP Taproot commitment keys),
- Paper 1 Dual-Clock & `ObservationJournal` (`AILEE_OBS_V1`) + `CheckpointStateMachine` invariants (`verify-dual-clock`),
- Deterministic Federated Learning aggregation replay with clipping and explicitly limited proof claims (`verify-federated-round`),
- Native bounded portable execution history interchange (`verify-history-interchange`) and offline v48 signed custody receipt chains (`verify-custody-chain`) against independently retained pins.

## Historical 1.9.0 installation

For guided setup, use the installation instructions at the top of this file.

Use the standalone executable on a verifier-controlled machine; it does not
need the AILEE runtime, a Python installation, Node.js, or an account. Offline
verification requires no network; explicit live HTTPS observation does. Installation needs Cargo and access to
the dependency sources. The release is qualified with Rust 1.93.1.

```sh
cargo install ailee-verify --version 1.9.0 --locked
ailee-verify --version
ailee-verify --help
```

To build from the repository instead, from its root:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo +1.93.1 install --locked --path sdk/ailee-verify
```

The verifier has its own release numbering. Version 1.9.0 adds collective
checkpoint verification to the web evidence and graph foundation without changing Runtime Protocol
51.0.0, the frozen Wire Spec v1, the v48 operator artifact pin to 1.2.0,
or the v49 offline bridge pin to 1.3.0. Deploying a new operational verifier
requires a separately authorized and qualified configuration change.

## CLI Usage

### Optional Operator Control Center (2.5 release candidate)

The existing terminal dashboard remains available with `ailee-verify dashboard`. Select option **9. Open AILEE Operator Control Center** to launch the optional graphical interface when the reviewed companion is installed beside the CLI. The terminal menu is otherwise fully usable. The menu also offers **10. Customer services (C)** and **11. Service inbox (I)**; the original letter shortcuts continue to work.

```sh
ailee-verify --help
ailee-verify window --help
ailee-verify window --companion /absolute/path/to/AILEE-Control-Center
```

The Control Center is an optional separately packaged local browser interface; a terminal-only crate installation does not install Python, a browser, or companion assets. Use the locally reviewed companion and its setup guide. No downloads, identity creation, wallet access, public service dispatch or payment occur from displaying help. The graphical workflow is private single-host research; mainnet payments and independent remote operation remain unqualified.


Each command accepts `--help` for its flags. Verification accepts local artifacts.
Explicit HTTPS observations and node-backed service operations have separate connection requirements. Obtain public keys, trust digests, retained checkpoints and Bitcoin
tips through an independent channel; never use a pin solely because it
appears in the evidence being verified.

| Command | Input / purpose | What a successful verdict establishes |
| --- | --- | --- |
| `dashboard`, `onboard`, `operator-status` (2.1.0, Unix) | Local prompts, state and optional explicit discovery | Readiness and individual action results only |
| `inspect-url` | Explicit public HTTPS URL | One bounded TLS-authenticated observation; not publisher truth or historical proof |
| `inspect-web-snapshot`, `compare-web-snapshots` | Local snapshots and optional body pins | Rehashed content and comparisons, not authenticated historical ordering |
| `explore` | URL or local snapshot | Structured interactive inspection without SQL |
| `query` | Bounded read-only SQL and supported verifier invocation | Derived rows over native evidence, not an independent proof |
| `compute-web`, `verify-web-computation` | Snapshot, workload parameters and receipt for replay | Deterministic byte-profile result or independent replay |
| `benchmark-web-computation`, `benchmark-web-efficiency` | Local workload or synthetic traces | Local recomputation/reuse cost and exact receipt equality |
| `assess-web-energy` | Benchmark and matching supplied meter record | Bounded integration arithmetic, not independent meter authenticity |
| `export-web-package`, `verify-web-package` | Exact snapshot/receipt, optional proof, recipient-selected pins | Portable offline replay and conditional exact anchor binding |
| `export-web-graph`, `verify-web-graph` | Named packages, links and independent pins | Explicit verified endpoint comparisons, not transitive claims |
| `export-ignite-beacon`, `verify-ignite-beacon` | CI reports and independently retained run-attempt pin | Signed report consistency relative to pinned identity |
| `export-ignite-graph`, `verify-ignite-graph` | Two signed records, web graph and independent commitments | Bounded predecessor and author-selected associations, not execution or authority transfer |
| `conformance` | Frozen fixture directory | Expected accept/reject results and fixture integrity |
| `verify-wire` | Framed binary/hex CBOR, independent allowlist, transport pins | Wire message authentication and policy checks |
| `verify-public-bundle` | Public evidence directory | Public evidence consistency, not the private workload |
| `verify-opening` | Graph, context and disclosed opening | Commitment matching and separately qualified consent/binding evidence |
| `analyze-manifests` | Signed dependency manifests | Overlap warnings, not independence |
| `verify-bitcoin-anchor` | Offline Bitcoin JSON proof | Internal evidence consistency; conditional inclusion with independent tip |
| `verify-bridge-anchor` | v49 regtest attachment + independently pinned commitment/tip | Conditional inclusion and confirmation depth, not live chain selection |
| `verify-bridge-pair-anchors` | Two v49 attachments + distinct commitment pins + common tip | Conditional paired inclusion and block order, not execution order |
| `verify-collective-package` | Bounded signed cohort package, recipient plan and independent policy/commitment/review pins; optional exact regtest proof | Independent simulated-prefix replay, ordered membership and historical modeled fee consent; not actual execution, spending authority or mainnet settlement |
| `verify-compact-evidence-pair` | Compact manifest + member proofs at indices 0 and 1 + independent commitment | Exact two-member cryptographic membership and declared count consistency, not execution replay or Bitcoin inclusion |
| `verify-dual-clock` | Dual-clock JSON bundle | Observation journal and checkpoint consistency; conditional Bitcoin inclusion |
| `verify-federated-round` | Federated round JSON | Deterministic aggregation, model-hash and accounting consistency |
| `verify-execution-assertions` | Synthetic signed history CBOR | Signed assertions, not execution replay |
| `verify-execution-replay` | Synthetic history CBOR | Independently replayed bounded Wasm output |
| `verify-operator-history` | Local operator history CBOR + trust pins | Authentication, replay and optional retained/witness/anchor checks |
| `verify-history-interchange` | Portable history package + trust pins | Independently replayed bounded history and optional evidence checks |
| `verify-custody-chain` | Retained receipt + contiguous signed custody receipts | Signatures, scope, anchored ancestry and continuity; not freshness or execution |
| `verify-custody-transitions` | Eleven receipts, enrollment, ten exact snapshots and independent endpoint/target pins | Closed first-import recovery trace semantics; not live authority or execution |

### Web evidence, computation and SQL quick start (1.8.0)

An explicit public HTTPS request can produce a portable snapshot. It
does not render or execute the page. Some legitimate servers are outside
the deliberately narrow HTTP profile, and will be refused. Use fresh
output paths, and share snapshots only when their exact bytes are suitable
for disclosure.

```sh
ailee-verify inspect-url https://example.org/ --snapshot > capture.json
ailee-verify inspect-web-snapshot --snapshot capture.json
ailee-verify explore --snapshot capture.json
ailee-verify compute-web --snapshot capture.json --chunk-bytes 256 > receipt.json
ailee-verify verify-web-computation --snapshot capture.json --receipt receipt.json --chunk-bytes 256
ailee-verify query --sql 'SELECT workload,body_bytes,chunk_count,chunk_root_sha256 FROM web_computations' -- verify-web-computation --snapshot capture.json --receipt receipt.json --chunk-bytes 256
ailee-verify export-web-package --snapshot capture.json --receipt receipt.json --chunk-bytes 256 --output capture.aweb
```

A separate recipient must obtain the expected package commitment and body
digest independently, then select the workload and chunk size locally.

```sh
ailee-verify verify-web-package --package capture.aweb \
  --expected-package-sha256 PACKAGE_COMMITMENT \
  --expected-sha256 BODY_DIGEST \
  --workload ailee-web-byte-profile/1 --chunk-bytes 256
```

Replace the two uppercase placeholders with actual independently acquired
64-digit lowercase hex values. The full [1.8F fixture exchange](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/WEB_PACKAGE_V1.md)
provides concrete public test pins. The [1.8G graph fixture](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/WEB_GRAPH_V1.md)
and [1.8H two-record Ignite fixture](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/IGNITE_V1.md)
show offline graph exchange and SQL joins with separately selected pins.
None of these commands submits Bitcoin transactions or accesses wallets.

### Wire, public evidence, and disclosure

From a repository checkout, run the frozen fixture suite (43 fixtures).
The optional output file contains the per-fixture verdicts:

```sh
ailee-verify conformance --conformance-dir ./conformance/v1 \
  --output ./conformance-report.json
```

For a captured wire frame, use either `--frame-bin` or `--frame-hex-file`:

```sh
ailee-verify verify-wire --frame-hex-file ./frame.hex \
  --allowlist ./allowlist.json --min-epoch 1
# Bind to out-of-band transport/receiver context when available:
ailee-verify verify-wire --frame-bin ./frame.bin --allowlist ./allowlist.json \
  --protocol-version "$PROTOCOL_VERSION" --peer-node-id "$SENDER_ID" \
  --peer-spki-sha256 "$TLS_SPKI_SHA256" --expected-receiver-id "$RECEIVER_ID" \
  --min-epoch "$MIN_EPOCH" --now "$UNIX_TIME"
```

**Automation:** inspect the JSON verdict. `verify-wire` can return
`"verified": false` with process exit code 0 for a structured rejection.
A successful exit by itself is not authorization; require its explicit
`verified` field to be true. Other commands use domain-specific verdicts,
such as `replay_verified` and `custody_chain_verified`. Errors ordinarily
use a nonzero exit code and an error diagnostic on stderr.

```sh
ailee-verify verify-public-bundle --bundle-dir ./public_evidence_bundle
# Optional local canary list: one expected undisclosed string per line.
ailee-verify verify-public-bundle --bundle-dir ./public_evidence_bundle \
  --canaries-file ./canaries.txt

ailee-verify verify-opening --public-graph ./public_graph.json \
  --public-context ./public_context.json --opening ./opening.json
# Optional independently controlled key/transport context, not private keys
# supplied by a publisher:
ailee-verify verify-opening --public-graph ./public_graph.json \
  --public-context ./public_context.json --opening ./opening.json \
  --private-keys-context ./local-verifier-context.json

ailee-verify analyze-manifests ./operators/*/dependency_manifest.json --epoch 1
```

Opening verdicts separately report commitments, signed consent, and private
record binding/inclusion. Dependency-manifest reports remain warning-only,
and public verification does not reveal or establish the private workload.

### Bitcoin, dual-clock and federated proofs

```sh
# Internal consistency only without the independently obtained mainnet tip:
ailee-verify verify-bitcoin-anchor --bundle ./btc_anchor.json
ailee-verify verify-dual-clock --bundle ./dual_clock.json

# Conditional inclusion under the verifier's own pin and minimum policy:
ailee-verify verify-bitcoin-anchor --bundle ./btc_anchor.json \
  --trusted-mainnet-tip "$TRUSTED_MAINNET_TIP" --minimum-confirmations 6
ailee-verify verify-dual-clock --bundle ./dual_clock.json \
  --trusted-mainnet-tip "$TRUSTED_MAINNET_TIP" --minimum-confirmations 6

ailee-verify verify-federated-round --bundle ./fl_round.json
```

Confirmation policy above is illustrative, not a guarantee of Bitcoin
finality. The verifier does not contact a node or independently choose a
valid Bitcoin chain. Federated verification is deterministic evidence replay
rather than proof of actual private training.

### Bitcoin evidence trust boundary

Without an independently obtained trusted mainnet block hash, `verified: true` means only that the supplied evidence is internally consistent; `mainnet_anchored` is false. For conditional mainnet inclusion, obtain a recent block hash independently from a fully validating mainnet node and pass it in display byte order via `--trusted-mainnet-tip`. The final supplied header must match that pin, all supplied targets must respect the mainnet PoW limit, and `--minimum-confirmations` sets a verifier-controlled minimum. This does not independently validate Bitcoin consensus, chain selection, or pin freshness. Retarget boundary checks require a supplied start height and are not complete Bitcoin consensus validation.

For OP_RETURN, the txid-bound script must be exactly `OP_RETURN PUSH32 commitment`. For ARP's canonical single-leaf Taproot commitment, provide `taproot_internal_key_hex` (32-byte x-only internal key); optionally provide `taproot_metadata_hash_hex` for the AnchorCommitTxBuilder root/metadata leaf, otherwise the AmbientAI epoch leaf is used. The verifier recomputes the BIP341 output key and matches it to a txid-bound output. A witness item alone or a caller-asserted output key is not proof of the commitment. Witness-only evidence and arbitrary script trees are not supported by this proof format.

### Native compact evidence pair membership (1.6.0)

Use the independently retained batch commitment, not a digest copied from
the evidence publisher. The three input files must be canonical compact
ASCII JSON (no trailing newline), each at most 16,384 bytes. Both indexed
proofs must refer to the same exact manifest, with reciprocal siblings
and distinct ordered history identities.

```sh
ailee-verify verify-compact-evidence-pair \
  --manifest ./manifest.json \
  --member-0 ./member-0.json --member-1 ./member-1.json \
  --commitment "$INDEPENDENT_BATCH_COMMITMENT"
```

For a reproducible public synthetic V51 fixture, run from the repository root:

```sh
V=sdk/ailee-verify/tests/fixtures/compact-evidence-pair-v1
ailee-verify verify-compact-evidence-pair \
  --manifest "$V/manifest.json" \
  --member-0 "$V/member-0.json" --member-1 "$V/member-1.json" \
  --commitment bed7877f6523a93174e47ebc5088b5c7f31ae1d8caff16dcea9a56758df24979
```

Expected: `pair_membership_verified: true`,
`manifest_commitment_matched: true`, two members and
`declared_execution_record_count: 4`. This number is a declaration committed
in the manifest, not four records independently replayed by this command.
All execution, custody, peer reconciliation, native continuity,
Bitcoin inclusion, finality, freshness, and authority verdicts remain false.
Malformed inputs, incorrect pins or either failed path exit nonzero with
no affirmative JSON verdict. The fixture is not operational trust material.

### Native v49 regtest checkpoint proofs (1.4.0)

Obtain each commitment from the separately authenticated bridge evidence and the
canonical tip record plus its SHA-256 from an independently trusted regtest
validating node/channel. Never derive these pins solely from the attachment.
The explicit verifier-selected confirmation floor must be between 3 and 16.

```sh
ailee-verify verify-bridge-anchor --attachment ./attachment.json \
  --commitment "$BRIDGE_COMMITMENT" --tip ./tip.json \
  --tip-sha256 "$TIP_SHA256" --minimum-confirmations 3

ailee-verify verify-bridge-pair-anchors \
  --a-attachment ./a.json --a-commitment "$A_COMMITMENT" \
  --b-attachment ./b.json --b-commitment "$B_COMMITMENT" \
  --tip ./tip.json --tip-sha256 "$TIP_SHA256" --minimum-confirmations 3
```

A successful single verdict has `inclusion_verified: true`; require
`confirmation_qualified: true` as well for a confirmation-qualified result.
The pair requires `pair_inclusion_verified: true` and
`pair_confirmation_qualified: true`. `anchor_order` is `a_before_b`,
`b_before_a`, or `unresolved` (insufficient depth or same anchor height).
The two transactions and commitments must be distinct. Invalid evidence,
a stale proof supplied against a different selected tip, or malformed pins
fail nonzero; no affirmative verdict is emitted.

The input is the exact closed v49 attachment/tip schema, compact canonical JSON
without trailing newline, legacy transaction only, one Merkle sibling, 1–16
regtest headers, and the canonical 32-byte OP_RETURN commitment. These commands
do not authenticate the original bridge stage or pair manifest, replay the
heartbeat, prove independent operators, or replay the reorganization journal.
A verifier must independently select the new tip and re-evaluate the proofs
after a reorganization; rejection alone does not establish orphaning.

For a public reproducible fixture from the repository root:

```sh
V=sdk/ailee-verify/tests/fixtures/bridge-regtest-v1
ailee-verify verify-bridge-pair-anchors \
  --a-attachment "$V/requalified-a.json" \
  --a-commitment 0e4a987cf84fc686040405134c65768dac73c5624ea5a7919e63f23ae2f1a536 \
  --b-attachment "$V/requalified-b.json" \
  --b-commitment 7d7ea8a0a6c28c05de04735a934ef3d7d196472622b0745c8a729038ea17700e \
  --tip "$V/requalified-tip.json" \
  --tip-sha256 6fefbd35d7fc440ce86fedb1ba8926bb6c81fc0ccac1d3ae1b52b1827905f2cd \
  --minimum-confirmations 3
```

Expected: A has six confirmations, B has three, and conditional anchor order
is `a_before_b`. These are synthetic regtest qualification pins, not production
trust inputs.

### Federated learning replay trust boundary

FL replay checks deterministic round arithmetic and reports signature and fixture commitment counts. Operational C++ tasks require independently configured Ed25519 worker keys. The verifier reports worker authorization, differential privacy, Byzantine guarantees, and real ZK verification as unestablished. Mock commitments require explicit qualification mode. Tasks requiring real training proofs or secure aggregation fail closed.

The supported round strategies are sample-weighted FedAvg, single-winner Krum, coordinate median, and coordinate mean with one value removed at each end when at least three workers participate. Krum uses a configured fault bound and requires at least 2f + 3 workers. Workers are sorted by ID before calculations. Model hashes are SHA-256 of consecutive IEEE-754 binary32 weights serialized little-endian. Epsilon limits account for the maximum reported worker epsilon in a round, in units of 1e-4. This accounting records worker declarations.

`verify-dual-clock` reports checkpoint consistency separately from inclusion under an independently trusted mainnet tip. Pass the tip as `--trusted-mainnet-tip`. Each settled checkpoint requires a `bitcoin_anchor_proof` bound to its transaction, block, local commitment, and confirmations to obtain the conditional mainnet verdict.

### Execution history verification and independent replay

For locally selected keys, see the [offline operator guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/execution_history/OPERATOR.md), the [v46 bounded runtime catalog guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/runtime_execution/README.md), and `verify-operator-history --help`. This mode requires an external trust file and independently obtained pin. Catalog verification authenticates the exact add/multiply module, input and receipt for every event, independently replays each result, and reports per-event module identity. It validates retained checkpoints and persistent witness evidence; production host activity, exact time and global non-equivocation are not established.

For operator evidence, keep trust and prior checkpoint outside the supplied
bundle. Start with the basic replay, then require additional evidence only
when its verifier-controlled pins are available:

```sh
ailee-verify verify-operator-history --bundle operator-history.cbor \
  --history-id "$HISTORY_ID" --trust local-trust.cbor --trust-sha256 "$TRUST_SHA256"

ailee-verify verify-operator-history --bundle operator-history.cbor \
  --history-id "$HISTORY_ID" --trust local-trust.cbor --trust-sha256 "$TRUST_SHA256" \
  --previous retained-checkpoint.cbor --previous-digest "$RETAINED_CHECKPOINT_DIGEST" \
  --event-index 1 --event-digest "$EVENT_DIGEST" \
  --witness witness.cbor --witness-key "$WITNESS_PUBLIC_KEY" \
  --bitcoin-bundle anchor.json --trusted-mainnet-tip "$TRUSTED_MAINNET_TIP" \
  --minimum-confirmations 6 --checkpoint-out new-verified-checkpoint.cbor
```

`--checkpoint-out` creates a new file only after successful verification; it
does not overwrite an existing retained checkpoint. Remove pairs of optional
flags together if their evidence is unavailable. Check the reported replay,
retained, inclusion, witness and Bitcoin verdicts separately.

The two commands below use a separate public-fixture qualification format.
From the crate directory after building this checkout, run

```sh
pilot_history_id=0123456789abcdef0123456789abcdef
vectors=tests/fixtures/execution-history-v1
./target/debug/ailee-verify verify-execution-assertions --qualification \
  --history-id "$pilot_history_id" --bundle "$vectors/two-events.cbor"
./target/debug/ailee-verify verify-execution-replay --qualification \
  --history-id "$pilot_history_id" --bundle "$vectors/two-events.cbor"
```

The first command authenticates fixture signatures, policy and prefix links.
The second also interprets the exact pinned Wasm and compares every output.
Only the second can return `replay_verified: true`. The public test keys
convey no operational authority. Neither verdict establishes historical
execution, exact time, proof or completeness. Both commands run offline
without Node or Python. See the [pilot guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/v46.0.0/pilots/execution_history/README.md)
for the signed false output and altered module controls.


### Native v47 portable history interchange verification (1.2.0)

`verify-history-interchange` verifies the complete bounded
`ailee-history-interchange/1` envelope directly in Rust, without Python,
Node.js, network access or temporary extraction. It checks strict canonical
CBOR, manifest and attachment hashes, profile, epoch, role binding and exact
checkpoint bytes, then independently authenticates and replays the signed
history under the caller's separately obtained trust file and SHA-256 pin.

```sh
ailee-verify verify-history-interchange \
  --package history.ailee-ih1.cbor \
  --history-id "$HISTORY_ID" \
  --trust peer-trust.cbor --trust-sha256 "$TRUST_SHA256"
```

Supply `--previous` with `--previous-digest` to check retained-prefix
continuity, `--event-index` with `--event-digest` for independently pinned
inclusion, `--witness-key` to require and verify the embedded witness, or
`--trusted-mainnet-tip` to require and conditionally verify embedded Bitcoin
evidence. An attachment without an independent pin is not trusted. This
command is read-only: it neither persists checkpoints nor grants local
execution authority. Its verdict does not establish separately administered
operators, arbitrary Wasm execution, historical host/time, global
non-equivocation, completeness or live Bitcoin finality.

For a self-contained public fixture demo from the repository root:

```sh
V=sdk/ailee-verify/tests/fixtures/interchange-v1
ailee-verify verify-history-interchange --package "$V/catalog-two-witnessed.cbor" \
  --history-id a1b2c3d4e5f60718293a4b5c6d7e8f90 \
  --trust "$V/catalog-trust.cbor" \
  --trust-sha256 52a5a3744d69f4837263884622e62e52e0400db5fea9ecea7d54d44385909f94 \
  --witness-key 64b3007f462bd72363961d75151428ddcab9ad04eced009cebd2396f2d59d198
```

This should report `replay_verified: true`, two events, and
`witness_evidence: "pinned_signature_matched"`. Fixture trust is not
production trust.

The crate carries an exact copy of the 31 deterministic v47 interchange
fixtures for native structural and CLI regression tests. Existing verifier
commands and frozen Wire Spec v1 conformance remain unchanged.

### Native v48 portable custody receipt chains (1.3.0)

Verify a bounded JSON array of existing `ailee-continuity-receipt/1`
objects without connecting to the custodian or trusting a publisher's pin.
The array begins with the independently retained receipt, followed by zero
to 64 contiguous extension receipts (65 total, at most 1,363,968 input bytes).
Each signed record's closed schema, canonical JSON preimage, domain-separated
SHA-256 digest, Ed25519 signature, exact scope, monotonic head/counter values,
predecessor and prior-state/witness/accepted-head links are checked. Unknown or
duplicated fields, malformed values, wrong scope, wrong pin, gapped/reordered
records, duplicate request IDs and invalid signatures fail closed.

```sh
ailee-verify verify-custody-chain --receipts ./receipt-chain.json \
  --custodian-key "$CUSTODIAN_PUBLIC_KEY" --custodian-id "$CUSTODIAN_ID" \
  --run-id "$RUN_ID" --peer-id "$PEER_ID" --enrollment-digest "$ENROLLMENT_DIGEST" \
  --retained-seq "$RETAINED_SEQ" --retained-digest "$RETAINED_RECORD_DIGEST"
```

If you independently know a terminal receipt, require its exact sequence and
digest as well (the flags must be supplied together):

```sh
ailee-verify verify-custody-chain --receipts ./receipt-chain.json \
  --custodian-key "$CUSTODIAN_PUBLIC_KEY" --custodian-id "$CUSTODIAN_ID" \
  --run-id "$RUN_ID" --peer-id "$PEER_ID" --enrollment-digest "$ENROLLMENT_DIGEST" \
  --retained-seq "$RETAINED_SEQ" --retained-digest "$RETAINED_RECORD_DIGEST" \
  --expected-head-seq "$EXPECTED_HEAD_SEQ" --expected-head-digest "$EXPECTED_HEAD_DIGEST"
```

The input is just a JSON array of receipts, not a new runtime wire envelope.
If you have a separately retained receipt and a recorded
`ailee-continuity-read/2` response, for example, extract its
`extension_receipts` (the optional `jq` command is not a verifier dependency):

```sh
jq -s '.[0:1] + .[1].extension_receipts' retained-receipt.json read-v2.json \
  > receipt-chain.json
```

The outer read response and challenge are not verified by this command.
The first receipt must match the retained digest, and all receipts are
verified individually. Keep the chain and pins outside publisher control.
Expect `custody_chain_verified: true`, `retained_anchor_matched: true`,
the matched head coordinates, receipt count and `extension_steps`.
When the optional terminal pin is omitted, a shorter valid prefix may be
accepted; an alternative validly signed extension may also exist.
Even with terminal pinning, this is **offline evidence**, not proof of
the current live head, independent administration, correctness of the
scheduler's state transitions, physical execution, exact time, global
non-equivocation, full execution history, or Bitcoin finality. No trust or
retained state is mutated, and no local execution is authorized.

#### Reproducible public fixture demo

From the repository root, use the fixture public key and independently
listed fixture pins below. These are publicly reproducible synthetic test keys,
not operational trust roots. The three receipts were signed using the v48
Python custodian's own receipt-domain implementation; verification here is
entirely native Rust.

```sh
ailee-verify verify-custody-chain \
  --receipts sdk/ailee-verify/tests/fixtures/custody-v1/chain.json \
  --custodian-key 2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12 \
  --custodian-id cust-fixture --peer-id a \
  --run-id acba25512100f80b56fc3ccd14c65be55d94800cda77585c5f41a887e398f9be \
  --enrollment-digest 2791bd4394efbf10623f3cd301dc57f37ff18ff2a806b2c013403e85bc62c530 \
  --retained-seq 1 --retained-digest c96c8094f776b9d3fca4b03df64dd03fe7698f2f2324f997e45fd486da40dd2c \
  --expected-head-seq 3 --expected-head-digest cad92cf534a28ec0d202391651eb4dc7a25b23e7c5b5fe19d12be045defe1aa8
```

Expected: three verified receipts, two extension steps, terminal pin matched,
with all live freshness/execution/authority nonclaims false. The corresponding
`fixture-pins.json` is a convenience for testing only.


### Native v48 custody recovery transitions (1.7.0)

From a repository checkout, this fixed public lab fixture demonstrates the
supported profile. The separate fixture pins are intentionally published
for reproducibility; obtain real deployment pins independently, never from
the untrusted evidence. Both endpoint sequences (1 and 11) and the target
canonical import-row SHA-256 are mandatory.

```sh
F=sdk/ailee-verify/tests/fixtures/transitions-v1
ailee-verify verify-custody-transitions \
  --evidence "$F/evidence.json" \
  --custodian-key 04182431c25546a537827cd1717cf619253794656d5ee3688d58cdf47d106c71 \
  --custodian-id cust-c \
  --run-id dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd \
  --peer-id a \
  --enrollment-digest 298c5335473b8efa6528e0732dce745f0145451c49a3d6df75e0f9da8a8d037a \
  --retained-seq 1 \
  --retained-digest f8a124b61adfa58cd3b98e8948feb414d71debfe9ebf1703a6f0ec8a0007e9f4 \
  --expected-head-seq 11 \
  --expected-head-digest 21dc05143fd316257874ac1d55b632024ec875bf6a49d73702984bf8ce4b027b \
  --target-sha256 97e316a4b797769151bf8a04a8105f9bc5dfc34beeacfeaacaa3de8598b6431d
```

Expect `custody_chain_verified`, `transition_semantics_verified`,
`retained_anchor_matched` and `expected_head_matched` to be true,
`state_snapshots_verified: 10`, `control_transitions_verified: 2`,
`attempt_reservations_verified: 2`, `recovery_rounds_verified: 1` and
`accepted_version_advances: 1`. The result identifies the closed
`transition_scope`. `rpc_permit_consumption_verified`,
`listener_epoch_verified`, `clock_timing_verified`,
`package_replay_verified`, `decision_correctness_verified`,
`import_execution_verified`, `operational_authority`,
`operational_configuration_verified`, `runtime_callback_trace_verified`
and `independence_proven` remain false. No network call or retained-state
write is made.

The evidence is canonical compact ASCII JSON containing the public enrollment,
signed receipts and exact runtime snapshot strings (up to 256 KiB). Each
snapshot is bounded to 16 KiB. Unrecognized, partial, reordered or altered
traces refuse, including internally rehashed validly signed contradictions.
The fixture represents an isolated single-host synthetic-role lab; see the
qualification document for the regeneration procedure and the scope of the
new verdict.
