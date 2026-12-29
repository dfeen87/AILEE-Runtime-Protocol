# AILEE Verify 2.5.0 — Free-First Verification & Operator Control Center Beta

## What is included

- Native terminal dashboard option 9 and `window --help` discover the optional graphical companion. Customer Services and Service Inbox use 10 and 11, retaining C/I aliases.
- Separate public-download beta for local, paired customer/operator verification on Apple Silicon macOS. Five drivers, deliberate evidence disclosure, signed deliveries, independently replayable receipts, workload bounds, cancellation, and recovery. Free checks require no wallet.
- Regtest voluntary tipping preview and quoted-payment research remain separate; no automated spending, custody, remote execution authorization, or real-world settlement claims.
- Existing offline verifier, service, evidence, and Bitcoin proof commands retained. Runtime 51.0.0 and Wire Spec v1 unchanged.

## Install

```sh
cargo +1.93.1 install ailee-verify --version 2.5.0 --locked
ailee-verify dashboard
```

The crate does not install Python or browser assets. Obtain the optional reviewed Control Center beta separately, extract it, and use its launcher or `ailee-verify window --companion /absolute/path/to/AILEE-Control-Center`. Option 9 works directly from the companion's terminal command. No wallet required. If the companion is absent, the CLI prints setup guidance and remains usable.

## Boundaries

Local beta on one host; broader platforms, independent administrative custody, remote availability and production settlement remain unqualified. No fees charged by Calintio for the free workflow. Test sats are not money. No claims of earnings or publisher truth. No changes to Bitcoin consensus.
