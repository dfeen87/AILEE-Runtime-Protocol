# V50B — Read-only mainnet observation sidecar

## Executable contract

The 50B increment collects a coherent bounded header window from two fixed
public HTTPS origins. It is deliberately a sidecar process, never a caller
inside the fast heartbeat or an operational execution authority. The GET
allowlist consists of genesis height, current tip hash/height, selected block
metadata, and raw block headers. No wallet, credentials, arbitrary endpoints,
redirects, proxies, transaction creation, signing, POST, or broadcast exist in
this transport. Per-response bytes, individual socket deadlines, one-round
monotonic deadline, and a separate supervisor process hard timeout are bounded.

Each source's initial and final reported tip hash/height must agree, selected
block metadata must bind height to hash, and all 12 requested historical header
bytes must match their requested hashes. The two collected windows must be
byte-identical. The 50A verifier independently checks mainnet PoW, linkage,
available MTP and difficulty consistency under the selected view, challenge,
digest and height policy. The supervisor replays the worker's exact evidence
and checks current time policy before returning an affirmative result.
A disagreement, moving tip, unavailable source, failed cryptographic check,
timeout or invalid child output returns a structured HOLD with no cached or
partial positive evidence. A HOLD does not infer orphaning.

Public explorer reads are not proof of independent validating-node
administration or a cryptographically signed fresh response. The two
observation records and pins are created locally from the returned evidence;
they are not out-of-band administrative attestations. All settlement, execution,
signing, finality, independently proven freshness and source independence
fields remain false. That distinction is a release invariant, not a footnote.

API contracts: [Blockstream Esplora](https://github.com/Blockstream/esplora/blob/master/API.md)
and [Mempool REST API](https://mempool.space/docs/api/rest).

## Actual public mainnet evidence (2026-12-26 22:09:03 UTC)

The standalone observer was executed against both fixed HTTPS origins,
without account credentials or any transaction mutation. Both agreed at
the same real public Bitcoin mainnet block:

- Tip height **981744**, hash
  `000000000000000000005646f2e74b23084be24d64db4e60c0faa191edef8eff`.
- Window 981733–981744, 12 genuine linked headers, segment work
  `0x5bddea8fe97b5ac139850`.
- Separate local observation timestamps 1798322942 and 1798322943.
- Result: `coherent_public_source_evidence`, not settlement.

The exact public result is retained at
`pilots/mainnet/tests/fixtures/public-mainnet-981744.json`, SHA-256
`bef83f04ed377bf0794587e67b0a0a7e7d8fde6c9041438c879163fe0de18ce4`.
It identifies public source labels, public block headers, timestamp, and
one-time challenge only; no account, local network, private key, or
operator credentials are present. Its replay proves archived evidence
consistency, never that the archived tip is currently fresh.

## Qualification

- 19 new executable 50B acceptance/refusal tests first ran RED against the
  deliberate scaffold.
- All 21 final 50B tests pass, including the exact live-capture replay,
  stale replay refusal and strict read-only route allowlist; together with
  39 50A tests, **60/60** pass.
- A separate controlled child was deliberately blocked while the actual
  existing native dual-clock executable (SIMULATED mode, pinned binary,
  private disposable state directory) advanced 60 → 120 ticks and completed
  two epochs. The observer timed out with HOLD and no settlement.
  This is process-isolation qualification, not proof of production runtime
  timing or already integrated mainnet heartbeat operation.

```sh
python -m pytest -q pilots/mainnet/tests
python -m pilots.mainnet.observer --request-nonce "$FRESH_NONCE" \
  --minimum-tip-height 900000 --timeout-s 60
# Optional local native isolation gate: pass an independently pinned build.
python -m pilots.mainnet.tests.qualify_clock_isolation "$CLOCK" "$CLOCK_SHA256"
```

No runtime version bump, release, deployment, transaction broadcast, or
production configuration changes. Next: authenticated node administration
and verifier-selected enrollment before a live settlement claim.
