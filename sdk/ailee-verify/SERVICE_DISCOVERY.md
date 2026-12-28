# Service discovery (research-only)

The operator directory and request catalog give AILEE a deterministic starting point
for coordinating voluntary service work. Operators declare supported native
drivers, capacity, proposed quotes and expiry. Requesters specify a driver,
evidence commitment, maximum quote and expiry. Each record explicitly opts in.

## Public opt-in directory

The separately hosted [AILEE Service Directory](https://dfeen87.github.io/AILEE-Service-Directory/) provides a static [signed feed](https://dfeen87.github.io/AILEE-Service-Directory/feed.json). Submit public service metadata only through its [participation process](https://github.com/dfeen87/AILEE-Service-Directory). Do not submit wallet addresses, secrets, credentials, or confidential evidence. Directory inclusion is not recognition of administrative independence, funding or work authority. Recipients independently choose and authenticate trusted role keys; use an appropriate catalog or independently selected issuer feed. The verifier remains opt-in and does not publish listings itself. No live customer demand or payment entitlement is established by the directory.

### Submit, renew or stop

In the candidate dashboard, choose 7 to export a new signed provider envelope.
Review the issuer key, network, driver quotes, combined slots and expiry.
Use the directory's participation instructions above only if you decide to
submit. Share only the signed JSON envelope. Keep the operator directory,
receiving registration and private trust file local.

For renewal, choose 7 with the same identity, review the terms again and
export to a different filename. Request replacement of the old entry before
it expires. Keep one entry per provider key in each feed, including expired
entries. Duplicates invalidate the feed. No automatic renewal occurs. To stop,
withhold renewal and request removal. Previously shared copies may persist.

## First run without a wallet

Start in `sdk/ailee-verify` or the unpacked crate root on Unix with Rust 1.93.1, native build tools
and the locked dependencies cached. Use the private binary path so an installed
verifier stays untouched. These sample times and offers are synthetic.

```sh
set -eu
umask 077
run=$(mktemp -d)
run=$(cd "$run" && pwd -P)
export RUSTUP_TOOLCHAIN=1.93.1 CARGO_TARGET_DIR="$run/target"
cargo build --release --locked --offline
v="$run/target/release/ailee-verify"
"$v" --version
"$v" service --help
"$v" service discover --requests examples/discovery/requests.json \
  --providers examples/discovery/providers.json --at 100
```

Expect two synthetic proposals. Discovery credits nothing and does not query a wallet. To create one local signed
advertisement, continue in the same shell with Python 3.11+. The temporary
service identity is separate from any Bitcoin key. Only this subshell
uses it. Nothing is sent. Keep the identity directory private.

```sh
(
  export AILEE_HOME="$run/operator"
  "$v" service init operator --network regtest > "$run/public.json"
  python3 -I -B - "$run" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
key = json.loads((d / "public.json").read_bytes())["key"]
entry = dict(provider_id=key, opt_in=True, capacity=1, expires_at=200,
             offers=[dict(driver="web", quote_sat=120)])
(d / "ad.json").write_text(json.dumps(dict(kind="provider", entry=entry)))
PY
  "$v" service sign-listing "$run/ad.json" --issued-at 100 > "$run/signed-ad.json"
)
printf 'Private demo directory: %s\n' "$run"
```

**Distribution and stop.** A consenting directory maintainer can assemble
volunteered signed envelopes into an array, including requests from customers.
Share only the intended signed metadata with agreed recipients. An operator
advertisement uses no deposit or on-chain fee. A recipient supplies its own
role trust file, then reads a local feed or explicitly chooses an approved
HTTPS feed. The CLI has no publisher or background polling. Exit after one
run or interrupt with Ctrl-C. Stop offering by withholding renewals and
requesting removal from any agreed directory. Copies may persist until
expiry. This does not revoke signed obligations. Remove disposable identity
files only when finished with this exercise.

**Standing policy.** The optional local rehearsal is documented in
`research/service-exchange/LOCAL_REHEARSAL.md` in the full repository or
review kit. It uses a separate archive outside the crate.
The buyer signs requests bound to the agreed manifest slots. The operator
separately retains the approved agreement digest. `service select-local`
uses the signed feed and recipient trust to filter by both parties, input,
price, capacity, resource limits and expiry. It runs once on regtest metadata.
It neither dispatches a job nor reserves resources across runs. Only the
explicit rehearsal harness runs a fixed offline Web comparison. It uses
separate disposable identities on one host. A recipient can verify that
delivery separately with `verify-web-graph` and independently retained pins.

**Payment stays separate.** No listing, match, comparison, local tick or
heartbeat creates credit. A paid standing service requires an actual
consenting buyer, funded order, agreed acceptance and independently checked
payment. The customer's external wallet remains under its owner's control.
The [native batch](SERVICE.md) has additional requirements including
distinct drivers and review. A standalone Web comparison cannot qualify.

## Optional local cost floor

Add `--cost-policy costs.json` to `service select-local` to narrow its
unpaid candidate list. Omit the flag for the original selection and JSON.
The file is a private operator input, separate from the signed feed and
agreement. Keep the resulting cost assessment private too.

**Hypothetical assumptions only.** Each number is a nonnegative whole
sat-equivalent estimate. Supply every field. The file limit is 4 KiB.

```json
{
  "version": "ailee-local-costs/1",
  "time_sat_per_job": 800,
  "compute_sat_per_job": 20,
  "support_sat_per_job": 50,
  "allocated_overhead_sat_per_job": 100,
  "operator_network_sat_per_job": 0,
  "fixed_batch_sat": 360,
  "min_margin_sat_per_job": 100
}
```

Count each cost once. Exclude customer-paid fees, hypothetical anchor
savings, and time already counted as support. Include an expected operator
network expense only if the operator would bear it. The estimate never
authorizes spending. Enter a fixed cost only for a cost incurred once
when this group runs. Account separately for idle or sunk costs.

For n eligible slots after all existing limits, sum the five per-job costs,
add the per-job minimum margin and add the fixed cost divided by n, rounded
up. The quote must also satisfy the existing agreement and requester limits.
Every candidate here has the same provider, driver and price. The filter
keeps the whole group at or above the floor. Otherwise it clears the
selection and its quote total. The assessment preserves the pre-filter
figures and assumes full collection. Zero slots have no floor or active cost.
Values and the aggregate required quote must fit the native monetary bound.

This estimate is for one planning snapshot. Capacity and funding are not
reserved. Rerun when actual volume, costs or collection assumptions change.
If several jobs are not jointly assured, test the smallest credible volume.
There is no automatic reuse discount, new payout, or change to service terms.

## Discovery from illustrative catalogs

The planner processes the earliest-expiring requests first, breaking ties by
request ID. It selects the lowest eligible quote, breaking ties by provider ID,
and consumes only the capacity in that planning snapshot. Expired and non-opted-in
records are excluded. Unsupported drivers and unavailable offers remain unmatched;
there is no global optimality or persistent reservation claim. The reference time
is caller-supplied, not proof of current Bitcoin or heartbeat time.

The example is synthetic and has no customer, money, or genuine provider attached.
Catalog IDs are content-shaped identifiers, not authenticated identities or
evidence of funding. An output is a proposal for the existing authenticated
customer/operator admission, terms, quote, funding reservation and service
acceptance flow described in SERVICE.md. It is not an executable job, funded
offer, signed grant, wallet instruction, or evidence of earnings. The planner
does not load wallet state, contact a node, execute a verification, publish
anything or make payments. Authenticated transport, independent enrollment,
durable distributed queue/reservations, customer consent, and funding assurance
remain required for a network service. No central broker or new token is assumed.

The two example catalogs are deliberately portable; use only explicitly obtained
data, do not publish personal wallet details in catalogs, and do not infer
demand from the number of matching synthetic records.

## Portable authenticated exchange

For an opt-in, separately controlled exchange, a requester and a provider each
create an AILEE service identity via `service init`. No Bitcoin receiving address
or wallet is necessary to advertise interest. The requester writes a single
`{"kind":"request","entry":{...}}` listing using the request fields above.
A provider writes `{"kind":"provider","entry":{...}}` using the provider
fields above, with `provider_id` equal to that identity's public key. Sign
explicitly in each role's own private AILEE_HOME:

```sh
"$v" service sign-listing listing.json --issued-at 100 > signed-listing.json
```

Here 100 is an example Unix timestamp, and the listing's expiry must be later
than issuance and within seven days. These are domain-separated AILEE signatures
over a typed listing, network and public key, **not Bitcoin transaction signatures
or authorizations**. No wallet address is included. Share only the signed listing,
not the local identity directory, and assemble a JSON array of volunteered signed
listings. The recipient independently retains its trusted requester/provider public
keys in a separate JSON file:

```json
{"version":"ailee-discovery-trust/1","network":"regtest",
 "requesters":["<trusted 64-character public key>"],
 "providers":["<trusted 64-character public key>"]}
```

```sh
"$v" service discover-signed --feed signed-feed.json --trust trusted-keys.json --at 100
```

Use the correct network and time for your own listings. The planner verifies
each signature against the supplied recipient trust roles and rejects overlapping
roles in this profile. A valid signature identifies the key, not an independent
person, actual work availability, fresh time, payment or solvent funding. Match
reports retain authenticated public source identities but never authorize work,
spending or earnings. The source of trust is caller supplied, and global
independence, revocation, persistent reservations, independent freshness and
live availability remain unverified. A published or shared JSON feed can carry
these records at an explicitly agreed location. The CLI can observe an explicitly
selected public HTTPS feed, but does not itself publish one or create financial obligations from it. No public marketplace or
demand is claimed.

## Read a shared feed or replay its snapshot

The live read-only connector uses the existing AILEE public HTTPS observation
profile (one caller-provided URL, no link traversal or redirects, bounded response
and deadline). Serve the signed JSON array from a voluntarily maintained HTTPS
endpoint with HTTP 200 and application/json content type. Recipient trust keys are
local and are not transmitted. The URL must not contain account credentials or
private information.

```sh
"$v" service discover-url --url https://YOUR-OPT-IN-HOST/feed.json \
  --trust trusted-keys.json --at 100
```

For offline replay, retain the original response using the existing
`inspect-url --snapshot` option and independently retain the exact body digest.
Then use:

```sh
"$v" service discover-snapshot --snapshot feed-snapshot.json \
  --expected-sha256 <retained-body-digest> --trust trusted-keys.json --at 100
```

Both commands pass the same typed signed listing feed through the same matcher.
The report includes the observation assessment and exact body digest, separates
live HTTPS authentication from archived content consistency, and does not infer
publisher identity, funding, independent administration, authority or earnings
from transport or signatures. Timestamp 100 is illustrative only; the caller must
supply a relevant reference time. The native regression uses a synthetic JSON
response; no live market or actual customer is established. Persistent refresh,
distributed reservations, and customer payment require separate operational
qualification and consent.
