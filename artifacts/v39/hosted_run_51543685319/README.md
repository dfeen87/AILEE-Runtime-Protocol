# Frozen hosted H.6 qualification checkpoint

- PR head: `556d7c7377770793c3411c24196691e0d8537e82`
- CI checkout (GitHub synthetic merge commit): `b77e185a7acfb56b7fe837510f834b12bbb046a3`
- [Run 51543685319, attempt 1](https://github.com/dfeen87/AILEE-Runtime-Protocol/actions/runs/51543685319)
- Both build-and-test and heartbeat-ignite jobs completed successfully.
- This is the pre-release-metadata-reconciliation checkpoint (38.0.0 metadata).
  It is not a claim that a later source/metadata commit has passed CI.

Original files were obtained from GitHub Actions and preserved byte-for-byte:

| Original artifact | ID | Archived files |
|---|---:|---|
| Static site candidate | 17751291994 | observatory-site.zip (complete original ZIP), site-manifest.json (extract) |
| Scientific qualification | 17750794787 | observatory-qualification.json |
| Browser qualification | 17751522352 | observatory-browser-qualification.json |
| Isolated Bitcoin Core regtest qualification | 17750878028 | regtest-qualification.xml, regtest-qualification-context.json |

The site archive SHA-256 is
`f25eb83cc6918a407eb94765e50611e0f01edf2ac26d3a777012c710bad080dc`;
the site manifest payload digest is
`98aafb3fa68093aa0f481d8346f25e10922e6d72ba91759768009976ea8dad76`.
The full packaged qualification report is byte-identical to the separate
scientific report. The actual Chrome report references this same site
manifest payload digest.

To independently verify the frozen site, extract the ZIP into a new empty
directory outside this archive, and use the matching trusted source checkout
at the qualified head (or the release candidate if its qualification
implementation/viewer bytes have not changed):

```bash
archive=artifacts/v39/hosted_run_51543685319
dest="$(mktemp -d)"
unzip -q "$archive/observatory-site.zip" -d "$dest"
python3 scripts/observatory_site.py verify \
  --package "$dest/evidence" --qualification "$dest/qualification.json" \
  --regtest-report "$archive/regtest-qualification.xml" \
  --regtest-context "$archive/regtest-qualification-context.json" --directory "$dest"
```

The archived JUnit metadata refers only to the executed isolated regtest
runner. No wallet files, private test key files, live node credentials or
transactions are included. This archive records a static candidate and bounded
regression evidence, not public deployment, producer authentication, or
production security certification. Re-run CI for every new release head;
never overwrite this archive or the historical evidence in `artifacts/v12/`.
