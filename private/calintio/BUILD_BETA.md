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
