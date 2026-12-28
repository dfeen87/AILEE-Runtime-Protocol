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
