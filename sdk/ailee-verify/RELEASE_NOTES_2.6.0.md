# AILEE Verify 2.6.0 — Evidence Interpretation & Reproducible Reporting

## What is included

- Native, deterministic `render-report` across all five verification drivers.
- Practical conclusions, per-check findings, scope, limitations and independent offline replay instructions.
- HTML (offline and printable), Markdown, text and structured JSON exports; redacted by default.
- Clear separate outcomes for verification, mismatch, incomplete evidence and refusal. The original native result and signed receipt remain authoritative; rendering saved JSON does not authenticate it.
- Report views and export in the optional Apple Silicon macOS Control Center beta; archived examples for Calintio.
- Existing verification algorithms, signed receipt schemas, Bitcoin proof semantics, Runtime 51.0.0 and frozen Wire Spec v1 remain unchanged. No payment development, real settlement, public dispatch or mainnet spending is added.

## Install and explore

```sh
cargo +1.93.1 install ailee-verify --version 2.6.0 --locked
ailee-verify render-report --help
ailee-verify dashboard
```

Use the original evidence, independently retained pins and native receipt when replaying a report. The separate Control Center beta is local and paired; broader platform, manual accessibility, independent administration and live-network qualification remain outstanding. Review redacted reports before sharing because retained fingerprints and metadata can identify records.
