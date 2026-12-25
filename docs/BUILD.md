# Build Instructions

### Proof FFI build selection

`-DAILEE_USE_RUST_PROVER=ON` links the Rust compatibility FFI.
`-DAILEE_USE_RUST_PROVER=OFF` links the C++ fallback. Both builds report
real ZK proof generation and verification as unavailable. The Rust archive
hash identifies a build artifact. Metadata also reports L2 state
transition verification and application as unavailable. Heartbeat execution
uses deterministic local commitments independently of either proof FFI.


## Requirements
- CMake ≥ 3.16
- C++17 compiler
- libcurl
- ZeroMQ
- jsoncpp

## Build
```bash
mkdir build
cd build
cmake ..
make
ctest
```

## Tests
Unit tests are optional and can be enabled with:
```bash
cmake -S . -B build -DBUILD_TESTS=ON
cmake --build build
ctest --test-dir build
```

If GoogleTest is not installed on your system, it will be fetched automatically during the configure step.
