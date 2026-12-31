# Ready private companion packaging layout

AILEE Verify 2.9 distributes two platform-specific private evaluation kits: `Ready-macOS-arm64.zip` and `Ready-Linux-aarch64.zip`. The qualified targets are Apple Silicon macOS and Ubuntu 24.04 ARM64 (glibc 2.39, virtualized in local qualification). Other targets remain unqualified.

These files are the tested outer launchers. In each distributed `Ready/` folder, place the outer launcher sources at the root, matching native 2.9 CLI under `bin/ailee-verify`, and the reviewed complete companion under `pilot/`. The companion uses the independently pinned 2.6.0 engine under `pilot/bin/ailee-verify`, with fixed platform-specific `TARGET` and inner manifest verified by the native 2.9 CLI. Never regenerate inner manifests to authorize different code or engines. Rebuild and qualify intentionally when changing pinned material. Source checkouts are not complete executable kits.

Keep the earlier reviewed companion history intact. The root archive includes the matching source, guide, example, and SHA256SUMS. Do not include case state, identity keys, wallet data, or local credentials. Use the matching published review package when available.
