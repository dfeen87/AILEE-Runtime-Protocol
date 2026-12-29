> Historical research architecture and qualification context. Use CONTROL_CENTER.md for the current beta launcher and scope.

# Operator Control Center engineering review

**Decision** — Keep the reviewed verifier and free application intact. Add a launcher, one optional local controller and static presentation files. All 167 input files are retained byte for byte, including the original checksum list. No protocol, crate version, public site or wallet integration changed.

## User experience reference

The [ISLA Control Center instructions](https://github.com/dfeen87/ISLA/blob/main/README.md#isla-control-center--graphical-interface) describe an optional graphical entry point alongside the existing terminal. The reference reviewed was README blob `f6edfff214a9dc93ec8a971123a062e346c73bd9`. The same choice appears here through the root launcher. AILEE uses a browser on the local Mac so that the paired customer, browser accessibility tree and existing private review infrastructure can be reused. No ISLA implementation or audio resources are bundled.

## Which component holds authority

| Component | Responsibility |
|---|---|
| Root `ailee-verify` | POSIX dispatch for `window` and `control`. All other arguments pass unchanged through exec to the reviewed Rust binary. Original help describes its native commands. |
| `control_center.py` | Case lifecycle, single-owner lock, dedicated loopback origins, worker observations, presentation, reviewed actions, fixed command adapters and a same-user CLI client. |
| `ui/center.html`, `.css`, `.js` | Four views, forms, confirmation dialogs, keyboard navigation and downloads. No validation result originates here. |
| Existing `free.py`, `free_service.py`, `free_protocol.py` | Provisioning, customer view, signed offer and request chain, file release, reservation and attempt accounting, dispatch, customer replay and receipt validation. |
| Existing `relay.py` and `transport.py` | Local pairing, authenticated transport, encrypted messages, acknowledgements and replay of pending envelopes. |
| `bin/ailee-verify` | Authoritative native identity journal, service input contract, predicates, reports and native offline inbox. |
| `tests/center_*`, `tests/test_center.py` | Optional qualification only. Disposable nodes and wallet fixture are outside the application. |

The browser and concurrent `control` client use the same controller and revision. Operator decisions bind the current revision and full request fingerprint when present. The operator endpoint serializes decisions and synchronization. An acceptance never runs a job. The customer separately releases evidence. Running writes the attempt before invoking Rust. A cancellation after acceptance uses the existing decline transition. The display records an operator cancellation while the peer sees a decline. No new signed message type is introduced.

Only the five reviewed driver mappings are used. The application calls the existing manifest check and routes the unchanged inputs to the existing native command. The operator and customer independently invoke the same engine on one host.

| Service | Rust command | Required predicate |
|---|---|---|
| Web comparison | `verify-web-graph` | `graph_verified` |
| History replay | `verify-history-interchange` | `replay_verified` |
| Custody chain | `verify-custody-chain` | `custody_chain_verified` |
| Computation replay | `verify-web-computation` | `local_deterministic_output_matched` |
| Collective inclusion | `verify-collective-package` | `bitcoin_inclusion_verified` |

The control center reads the locally paired customer’s receipt archive through the existing application code. Only requests already known to the operator are eligible. It validates the chain and repeats native replay against the original inputs on first display, archive change, restart, export and explicit replay. The summary is cached by chain digest between reads. Pending files, one-time customer decisions and customer tip choices stay outside the operator projection. The displayed replay is an observation within this trusted local case. It does not establish independent administration or a remote acknowledgement.

## Storage, shutdown and trust boundaries

- The root uses mode 0700 and the existing exclusive case lock. The local CLI obtains the current operator port and token from an ephemeral owner-only file. Normal shutdown removes it. Private links change at each start. The browser and relay bind to ephemeral IPv4 loopback ports. Each UI role has its own origin and random 256-bit token in a URL fragment. Requests use the existing case header. Decisions require the exact origin, host, JSON type and a bounded body. The handler inherits no-store, no-referrer and a self-only script, style and connection policy. No external scripts, telemetry, cookie-based access or public administrative bind are needed.
- The original state files and SQLite relay remain authoritative for the free flow. Two optional operator display fields record the last stage per request and one replaceable external observation. They share the reviewed atomic state writer. They are presentation data without protocol authority. A terminal-created native journal and a window-created native journal use the same Rust format. A missing or unreadable journal is reported separately. The native identity and free-application signing identity remain distinct.
- Local pending evidence, role keys and case metadata can be sensitive. The host account, browser profile, package, terminal scrollback and case folder are trusted. The executable pin is a local consistency check. Its expected value travels with the code. There is no independent package signature, isolation from a privileged local user, encrypted endpoint store or anti-rollback hardware.
- The UI polls at 850 ms. Existing workers wait 480 ms between synchronization attempts. A heartbeat is the time of a successful local operator poll. A separate diagnostic records the last received envelope during this run. The controller requires a successful local poll within five seconds to enable, resume, accept or run. No poll proves a remote peer is reachable. The public directory is never queried by this interface. Existing terminal discovery retains its own explicit consent flow.
- The native journal snapshot has a two-second cache and supports immediate refresh. The bundled verifier hash is checked at startup, on explicit refresh, at intervals during polling and before enabling, resuming, accepting or running. Native calls use fixed command names. The existing verifier adapter bounds subprocess time to 45 seconds per invocation. Each decision remains synchronous. While a check holds the endpoint lock, another view may wait. No fabricated percentage is shown.
- Control-C, HUP, TERM and the confirmed stop action stop the workers, close the listeners and drain in-flight UI handlers before releasing the case lock. Saved encrypted envelopes can be retried on reopen. Hard interruption after an attempt is handled by the existing interrupted stage. There is no automatic redispatch.
- Native setup uses `service init --network regtest`. Existing external homes are display-only. Optional local registration uses `wallet register -` with the public address on stdin and no rotation. No user-selected executable, RPC route, signer, private wallet key, discovery or submission is exposed. A free offer can independently commit a public practice destination. A pasted observer note must match this case, replayed request and destination. Its txid, depth and amount remain untrusted historical claims. A matching address cannot prove wallet ownership, a unique payment association or settlement.

## Dependency review

| Layer | Dependency and impact |
|---|---|
| Terminal | Original 14,476,720-byte Apple Silicon Mach-O, version 2.5.0-rc.1. Zero new Cargo dependencies or native binary bytes. Direct invocation needs none of the window assets. |
| Window | Uses the reviewed Python environment and `cryptography`. New code imports only standard-library modules and existing candidate modules. The POSIX shell, Python, Unix file locking and macOS browser integration are required for this build. |
| Browser | HTML, CSS, inline vector paths and plain JavaScript using native dialog, Fetch and modern browser APIs. No package manager, framework, web font, CDN, extension or runtime download. The launcher, optional controller, desktop shortcut and three UI files total 74,108 bytes. |
| Qualification | Node 24.3.0, Playwright 1.66.1, Chrome 156.0.8078.80, axe-core 4.14.1, Bitcoin Core 30.2.0 for isolated fixtures, Rust and Cargo 1.93.1 for the locked crate suites. Python 3.13.13 and cryptography 51.0.1 on macOS 26.7.4 arm64. No test dependency is installed by the launcher. |

This review compares imported dependencies and runtime paths. It does not certify the dependency supply chain or provide a vulnerability audit. The original paid research, public-intake assets and reference materials remain in the full review package. The Control Center never launches those workflows.
