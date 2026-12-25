set(RUST_PROVER_TARGET_DIR "${CMAKE_BINARY_DIR}/rust-prover-target")

add_custom_command(
    OUTPUT "${RUST_PROVER_LIB_PATH}"
    COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${RUST_PROVER_TARGET_DIR}"
            cargo build --release --locked
    COMMAND ${CMAKE_COMMAND} -E copy
            "${RUST_PROVER_TARGET_DIR}/release/libailee_rust_prover.a"
            "${RUST_PROVER_LIB_PATH}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    DEPENDS Cargo.toml Cargo.lock src/lib.rs
    VERBATIM
)
add_custom_target(cargo_build_rust_prover DEPENDS "${RUST_PROVER_LIB_PATH}")
