# AILEE Control Center local public beta source

The reviewed companion is distributed separately for Apple Silicon macOS from the
AILEE Verify v2.6.0 release assets. The terminal-only crate has no GUI dependency.
This source tree intentionally does not include the packaged Rust binary, native
reference binaries, package checksums, local cases, or historical private logs.

The packaged native binary is checked against its exact reviewed digest. Build
and qualify the companion as a separate release artifact; do not bypass the pin
to run an arbitrary binary. Use the reviewed download and its CONTROL_CENTER.md
guide. All default requests are paired local free rehearsals; optional tipping
and quoted payment use test sats only. Public remote operation and payment
remain unqualified.

## 2.7 private connectivity beta

The 2.7 companion research distribution is a separately packaged Apple Silicon macOS sample rehearsal, using the byte-identical previously qualified 2.6.0 verifier. The standalone 2.7.0 crate has identical native verification algorithms; the new companion is not embedded in that crate. Use the two Start Private launchers in the reviewed distribution and see [the connectivity guide](PRIVATE_CONNECTIVITY.md). The public walkthrough is static; off-host operation, independently administered machines, and real payments are unqualified. Never substitute an arbitrary binary or relax the companion pin.

## 2.8 guided terminal beta

Use the matching separately packaged guided operator kit with the 2.8 native CLI. The paired verifier remains pinned to the exact reviewed 2.6.0 executable. See the [crate README walkthrough](../../sdk/ailee-verify/README.md#280--guided-operator-terminal). The source alone is not a qualified distribution.
