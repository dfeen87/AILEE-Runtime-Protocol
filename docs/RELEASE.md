# Release Process (Draft)

## Release candidate: 39.0.0

The v39.0.0 candidate adds dual-clock governed execution, structural trust
analysis, epoch recovery, isolated regtest and the static Network Observatory.
The previous v38.0.0 BEDROCK release remains the historical baseline. The
pre-reconciliation hosted H.6 checkpoint passed both jobs; after the authorized
metadata reconciliation, the exact merge candidate must pass fresh CI. No
release tag or public deployment has been created at this checkpoint.

See [v39 qualification and readiness](V39_PROPOSED_RELEASE_REPORT.md),
[historical BEDROCK](V38_BEDROCK_RELEASE.md), and
[public deployment handoff](v39/PUBLIC_OBSERVATORY_DEPLOYMENT.md).

## Versioning

We follow **Semantic Versioning** (`MAJOR.MINOR.PATCH`):
- **MAJOR**: incompatible API or behavior changes
- **MINOR**: backward-compatible functionality
- **PATCH**: backward-compatible bug fixes

Version 39.0.0 represents a major research architecture and stricter authority contract. Preserve explicit legacy advisory interfaces; do not infer production compatibility or security from the version number.

## Release Checklist

1. Update `CHANGELOG.md` with a summary of changes.
2. Ensure `docs/BUILD.md` steps pass on supported platforms.
3. Pass both hosted jobs on the exact release head, including mandatory regtest, scientific qualification, dated snapshot, and actual browser gate. Obtain author approval before merging/tagging.
4. Tag the release:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin vX.Y.Z
   ```
5. Create a GitHub release with notes and any artifacts.

## Supported Platforms

Document the currently supported compilers and operating systems in `docs/BUILD.md`.
