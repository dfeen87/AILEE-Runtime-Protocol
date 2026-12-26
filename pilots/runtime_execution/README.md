# Bounded i32 catalog — experimental scaffold

This is not an ARP execution path and must not be used to issue evidence. The caller-supplied allowlist is not an authorization decision. There is no durable reservation, receipt, history binding, Rust replay, or verifier verdict here. `run_uncommitted` returns raw bytes only. Integration must authenticate and bind the complete request before using this component.

Profile `ailee-bounded-i32/1-experimental` recognizes only two exact 41-byte Wasm binaries: add (`f61fd62f57c41269c3c23f360eeaf1090b1db9c38651106674d48bc65dba88ba`) and mul (`887740eb3ee4bdebda9e3c13e06046464ae634f6e66cb537acb5fd2131ed2cf0`). Each has one exported function, two i32 inputs and one i32 output, encoded little-endian. Arithmetic wraps modulo 2^32. Exact bytes are in `profile.py` and independently checked in the Node worker. Any other bytes or digest are refused.

Neither module imports anything, accesses guest memory, loops, calls another function, or uses WASI. Each executes two local.get instructions, one integer operation and end. The input is exactly 8 bytes and output exactly 4 bytes. The worker is allowed Node majors 20, 22, 24 and 26; the parent enforces a 3-second deadline and a bounded response with visible EOF. This is not a host memory, process-tree or OS sandbox limit and is not a claim about historical execution or exact elapsed time.

Repeat the scaffold tests: `python3 -m pytest -o addopts='' -q pilots/runtime_execution/tests`. Node and pytest must already be installed. Tests are not qualification of the requested integrated system.

The Rust verifier tree contains a test-only isolated interpreter scaffold for
these exact two bodies. Repeat: `cargo test --offline --manifest-path sdk/ailee-verify/Cargo.toml experimental_wasm`.
It is not connected to any verifier command, signed history, authority pins,
or verdict. Raw reproduction is not authentication or evidence of execution.
