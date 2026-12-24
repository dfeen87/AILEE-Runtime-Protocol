# Governed automatic observatory publication

## Deployment boundary

The existing `calintio-observatory` Hosting site and original Calintio
homepage/privacy route remain separate from the new isolated **Spark**
Firebase project `calintio-ailee-observatory` (project number 34013425531).
The new site is initially seeded with the verified main workflow
51555083000 (merge checkout 45d750bf7ebd86b39f0731851cc0a5bba9e58809), and its independent
provider URL is https://calintio-ailee-observatory.web.app/. No billing
account, database, Functions, wallet, signing endpoint or persistent
service-account key is needed. Custom-domain migration is a separate
operational decision, after successful publication qualification.

## Gates

- The existing normal and heartbeat CI jobs remain required. The additional
  read-only promotion verification job downloads all five artifacts by the
  exact same-run snapshot ID, repeats full independent qualification, matches
  the checkout SHA/run/attempt, reconstructs the 12-file site, and matches its
  digest to the real browser report.
- Only the exact repository ID 1112431576, owner ID 158860247, main branch
  and the CI workflow on main can obtain a short-lived Google identity,
  restricted to push, schedule and workflow_dispatch events. PR and tag
  runs cannot publish. The additional GitHub repository variable
  `OBSERVATORY_AUTO_PUBLISH=true` is an explicit activation gate.
- The cloud service account has Hosting Admin and CLI API Keys Viewer
  only in the dedicated empty project, never in the existing Calintio
  project. There are no user-managed service-account keys.
- Promotion runs serially, rejects a superseded main head, verifies the
  existing live inventory, and admits only a strictly newer reported
  timestamp within the 48-hour window. Identical snapshot digest is a no-op.
  Failure to retrieve or verify current evidence fails closed.
- The credential-bearing job downloads only its own qualified artifact,
  verifies its exact digest and bounded inventory, and deploys only
  `hosting:ailee-observatory` in project `calintio-ailee-observatory`.
  Every hosted file must equal the verified bytes and advertise no-store.
  Backup of the last verified release is cloned to a separate rollback
  channel before promotion; on a deploy or post-deploy verification failure
  the previous release is restored and independently rechecked. Persistent
  rollback failures are surfaced, never treated as successful publication.
- This is periodic publication of completed simulated research snapshots,
  not a continuous Bitcoin network feed, authenticated observation of
  producer identity, production settlement, or a real-time hosting guarantee.

## Activation

Review and merge the change only after read-only promotion verification
passes on the PR. Seed and verify the isolated live site first; enable
`OBSERVATORY_AUTO_PUBLISH` only when the author authorizes activation.
The next successful main push, daily scheduled run, or explicit main
workflow dispatch then attempts a promotion. The custom domain must remain
on the original known-good site until the first keyless promotion succeeds
and the migration is separately approved. Disable the variable to stop
automatic promotion; the last complete release remains available.
