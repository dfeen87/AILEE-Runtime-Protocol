# AILEE Service Directory — opt-in research pilot

A public, static discovery feed for [AILEE Verify 2.0](https://crates.io/crates/ailee-verify). Operators may advertise verification capabilities, and requesters may submit signed descriptions of authorized work. The directory is an invitation to coordinate, not a payment processor, broker, job executor, or guarantee of earnings.

- Machine-readable feed: [feed.json](feed.json).
- Initial listing: one Web verification slot at an indicative quote of 1,250 sats. It expires at the timestamp in the signed record. No customer orders or funds are presently represented.
- To participate, open a pull request with one signed listing JSON under `listings/`. Explicitly consent to public retention of its service public key and metadata. Provide only the signed listing, no wallet address, private keys, credentials, personal information, or private evidence. Use your own service identity and only request work you are authorized to commission.
- Maintainers review submissions; the scheduled publication candidate assembles approved records automatically. An operator independently approves trusted requester/provider keys and selects an appropriate subset of records; a signed listing is not proof of identity independence, solvency, or authority. The 2.0 strict verifier refuses untrusted issuers. Do not import the whole catalog as trusted by default.
- Quotes are nonbinding; any paid work requires a separate mutually agreed scope, verified funding, and acceptance. The directory never signs Bitcoin transactions, takes deposits, or collects payment. No automatic execution or payout is enabled.
- Request removal through a pull request or GitHub issue; an expired listing is ineligible. Public Git history and copies may persist. Renewals require a fresh signed listing and consent.

Read [the service guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/SERVICE.md) and [discovery guide](https://github.com/dfeen87/AILEE-Runtime-Protocol/blob/main/sdk/ailee-verify/SERVICE_DISCOVERY.md). No changes to Bitcoin consensus or on-chain advertising transactions are required.

## Scheduled publication candidate

Once this candidate passes review, the maintainer can change this separate repository's Pages source from **Deploy from a branch** to **GitHub Actions**. The workflow rebuilds a clean, bounded read-only feed on approved main updates, on dispatch and hourly. It verifies signed metadata with release 2.0.0 before deploying. No GitHub secret or Bitcoin key is involved. PRs can validate but cannot publish. A failed validation leaves the preceding deployment intact; operators still enforce expiry locally. Public hosting is best-effort, not a real-time scheduling guarantee.

`status.json` binds the refreshed feed bytes to a source commit and build timestamp. This is a publisher consistency statement, not an independent trust pin. `issuers/<service-public-key>.json` restricts a read to one issuer's active listings when the recipient already knows and trusts that key. The full feed is an open directory and may include untrusted issuers; never infer trust from inclusion. The website uses a text-only count and checks status/feed byte consistency, but the independent native verifier still validates signatures and trust roles.

Renewal: sign a replacement listing using your own local AILEE identity (`service sign-listing` with fresh issuance and expiry), then submit the replacement JSON for review. No key, automatic signing, or new financial authority is delegated to the directory. Use the existing listing filename for replacements rather than adding duplicates. Expired and opted-out listings are excluded at the next rebuild; clients enforce the signed expiry on every read even before deployment updates. Existing public Git history may retain copies.
