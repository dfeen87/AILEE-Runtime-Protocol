# AILEE opt-in service directory (research)

This folder is the portable skeleton for a voluntarily maintained, read-only
verification-service feed. It contains no genuine customer requests, operator
addresses, payments or claims of earnings. The initial `feed.json` is an empty
array. The directory can be hosted free as static JSON on an approved public
GitHub repository; this artifact has not been published.

## Participate

- A requester or provider may opt in by generating a signed AILEE listing
  with the research CLI, using a separate service identity and no Bitcoin keys.
- Share the signed listing only if you knowingly consent to making its public
  service key and request or capability metadata visible. Do not include
  wallet addresses, private keys, credentials, customer confidential data,
  payment instructions or personal information.
- The host assembles a bounded metadata feed from explicit records. Each
  receiving operator chooses and independently authenticates its own trusted
  requester and provider public keys. There is no automatic entitlement or
  central financial authority. In this strict profile each consumed feed must
  contain only issuers trusted by that recipient, or it is refused.
- A match is an invitation to discuss authorised work under the existing
  service protocol, not a funded order, executable request, invoice or settlement.
  Research participation is unpaid. No customer funds are accepted by the feed.

## Maintain and read

```sh
python3 -B assemble_feed.py --listings listings > feed.json
python3 -B -m unittest test_assemble_feed.py
ailee-verify service discover-signed --feed feed.json --trust trust.example.json --at 100
```

The assembler only transports signed envelopes in a deterministic array. It
does not authenticate any signature or recipient, perform work or move money.
The native verifier is responsible for signature verification and matching
against independently retained trust keys. The example trust file has no keys;
it correctly accepts the empty mainnet feed only. Populate a separate private
trust configuration with keys the recipient has authenticated for a real trial.

After an approved HTTPS host is available, the connector can read its JSON
feed without sending the trust file or wallet information:

```sh
ailee-verify service discover-url --url https://YOUR-OPT-IN-HOST/feed.json \
  --trust /path/to/your/trusted-keys.json --at "$(date +%s)"
```

One observation returns a planning result, not a durable reservation. No
funding, execution, settlement, global independence or freshness claims are
established. Publication requires the maintainer's approval and a clear
participant consent/retention process. The source-side directory does not
collect money, and no actual orders or earnings are present.

For a one-host, regtest-only selection exercise with separate local consent,
see [the offline rehearsal](LOCAL_REHEARSAL.md). It uses disposable listings
and a pinned archived report. The directory above stays empty.
