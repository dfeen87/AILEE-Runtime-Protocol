# Public v49 anchor evidence regression

These eight canonical JSON files are the public inclusion attachments and
selected tip records extracted from the disposable Bitcoin Core 30.2 regtest
49F selective-recovery qualification on 2026-12-26. No wallet, credential,
private key, operator state, or private execution data is included.

- Original: A at height 102, B at height 103, selected tip 105.
- Fork: A remains at 102, B's original block is invalidated, selected tip 104.
- Requalified: A remains at 102, B's identical transaction is mined at 105,
  selected tip 107. A has six confirmations, B three.

The independent commitment and canonical tip SHA-256 pins for this fixed
test are literal constants in `tests/bridge_regtest.rs`. The files are
compact JSON without a trailing newline by the released v49 contract;
do not reformat them. They are synthetic qualification evidence, not
production trust inputs or a proof of independently administered operators.
