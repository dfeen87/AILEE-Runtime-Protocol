# Service discovery (research-only)

The operator directory and request catalog give AILEE a deterministic starting point
for coordinating voluntary service work. Operators declare supported native
drivers, capacity, proposed quotes and expiry. Requesters specify a driver,
evidence commitment, maximum quote and expiry. Each record explicitly opts in.

Run the two illustrative catalogs with an explicit reference time:

```sh
ailee-verify service discover --requests examples/discovery/requests.json \
  --providers examples/discovery/providers.json --at 100
```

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
ailee-verify service sign-listing listing.json --issued-at 100 > signed-listing.json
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
ailee-verify service discover-signed --feed signed-feed.json --trust trusted-keys.json --at 100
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
ailee-verify service discover-url --url https://YOUR-OPT-IN-HOST/feed.json \
  --trust trusted-keys.json --at 100
```

For offline replay, retain the original response using the existing
`inspect-url --snapshot` option and independently retain the exact body digest.
Then use:

```sh
ailee-verify service discover-snapshot --snapshot feed-snapshot.json \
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
