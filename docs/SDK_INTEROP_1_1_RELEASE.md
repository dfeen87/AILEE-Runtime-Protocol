# ailee-interop 1.1.0 — standalone history interchange

This additive SDK candidate is based on merged ARP v47, commit
`8078e9c0f6b24f661d1c7bba4d4c9f72ed35eac6`. The installed package preserves
the six Wire Spec v1 commands and frozen protocol/conformance bytes, and adds
`ailee-interop history` and the POSIX `ailee_interop.history` interface.

The private packaged v47 implementation is a 19-file snapshot with namespace
rewrites and the CLI program label as the only code-text transformations.
The shipped source manifest records both source and packaged SHA-256 digests.
The original pilots and released Rust verifier are unchanged. Verify/import
uses an explicit independently installed Rust verifier 1.1.0, not a Python
reconstruction of execution. The container builds the published locked verifier
and includes Node 24 for the two fixed local workloads; runs non-root and
does not start a peer server by default.

## Local evidence

- Source and installed artifact version: 1.1.0; runtime remains 47.0.0.
- Wheel and sdist built from an out-of-repository copy; both passed twine check.
- Installed wheel: 19 SDK tests including two-direction export/stage/fetch/import,
  persistent witness, duplicate verdict, unchanged recipient local state/trust,
  malformed-package refusal, and source-manifest checks. The standalone smoke printed all three PASS lines on a second run.
- Frozen Wire Spec v1 conformance: 43/43; portal/registry tests: 14/14; metadata regressions: 13/13; workflow YAML parsed.
- All three Docker base image manifests resolved. Local Docker daemon unavailable; Docker build and installed-history smoke
  must pass in hosted CI before release. No image/package publication yet.

## Release gates

1. Review the draft PR, validate hosted wheel, portal, frozen conformance and
   Linux/macOS pilot gates and the non-root Docker smoke.
2. Merge only after author approval and green checks.
3. Create `ailee-interop-v1.1.0` on the merged commit only after author
   authorization. This tag triggers both the PyPI OIDC and GHCR container
   workflows. The registry version is derived from package metadata rather
   than hardcoded 1.0.0. Preserve existing published artifacts.
4. Verify PyPI version and GHCR `1.1.0` tag/digest and provenance. The public
   portal reports the actual SDK version it uses; its automatic heartbeat is
   separate from publishing the SDK.

Qualification remains bounded to the two existing deterministic Wasm
workloads and isolated local operators. No separate-host or independently
administered network, arbitrary Wasm, global non-equivocation, physical
execution proof or live Bitcoin finality is claimed.
