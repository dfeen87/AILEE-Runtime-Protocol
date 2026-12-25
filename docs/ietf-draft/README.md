# AILEE Individual IETF Internet-Draft (`draft-feeney-ailee-federated-idempotency-00`)

This directory contains the RFCXML v3 (RFC 7991) source for the AILEE Runtime Protocol Wire Spec v1 individual Internet-Draft, ready for zero-cost submission via IETF Datatracker.

## Local Structural Validation (Zero External Dependencies)

```bash
python docs/ietf-draft/validate_rfcxml.py \
  --xml docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml
```

## Optional Local Rendering with `xml2rfc`

```bash
pip install xml2rfc
xml2rfc --v3 --text --html docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml
```

## IETF Datatracker Submission Checklist ($0 Cost)

1. Verify `validate_rfcxml.py` and (optionally) `xml2rfc --v3 --text` succeed with zero errors or unresolved `<xref>` targets.
2. Confirm all 6 epistemic non-claims (`private_workload_verified = false`, `independence_proven = false`, `lost connection != new authority`, etc.) match frozen `spec/v1/`.
3. Upload `docs/ietf-draft/draft-feeney-ailee-federated-idempotency-00.xml` directly to https://datatracker.ietf.org/submit/ (IETF Datatracker accepts RFCXML v3 at no cost).
4. Complete the automated email confirmation sent to the listed submitter address.
