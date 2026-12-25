cmake_minimum_required(VERSION 3.16)
project(AILEE_Core VERSION 45.0.0 LANGUAGES CXX)

include_directories(/opt/homebrew/include)
link_directories(/opt/homebrew/lib)

# ============================================================================
# Compiler & Standard Settings
# ============================================================================

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ============================================================================
# Build Metadata Generation (Deterministic)
# ============================================================================
execute_process(
    COMMAND git rev-parse --short HEAD
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    OUTPUT_VARIABLE AILEE_COMMIT_HASH
    OUTPUT_STRIP_TRAILING_WHITESPACE
    ERROR_QUIET
)
if(NOT AILEE_COMMIT_HASH)
    set(AILEE_COMMIT_HASH "unknown")
endif()

# Fallbacks for deterministic build variables that can be overridden via CMake
if(NOT AILEE_BUILD_NUMBER)
    set(AILEE_BUILD_NUMBER "0")
endif()
if(NOT AILEE_PROTOCOL_VERSION)
    set(AILEE_PROTOCOL_VERSION "45.0.0")
endif()

# Build type default to Release for performance
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Compiler optimization flags (Critical for TPS Engine)
if(MSVC)
    add_compile_options(/W4 /permissive-)
else()
    # Global safe strictness (macOS-friendly)
    add_compile_options(-Wall -Wextra -Wpedantic)

    # Optional: target-specific hardening (recommended for energy runtime)
    # target_compile_options(ailee_energy_lib PRIVATE -Wconversion -Wshadow -Wnon-virtual-dtor)

    set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
    set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG -march=native") # Optimize for local CPU
endif()


# ============================================================================
# Dependencies
# ============================================================================

find_library(SECP256K1_LIB secp256k1 PATHS /opt/homebrew/lib)

# 1. OpenSSL (Required for SHA256 in Recovery Protocol & Gold Bridge)
find_package(OpenSSL REQUIRED)

# 2. CURL (Required for BitcoinRPCClient.h & BitcoinAdapter RPC)
find_package(CURL REQUIRED)

# 3. ZeroMQ & cppzmq (optional Bitcoin notification transport).
# Ubuntu 22.04 ships both zmq.h and zmq.hpp in libzmq3-dev.
# Determine availability from the same target/headers/library used for linking,
# not ZeroMQ_FOUND, which can be false when manual discovery succeeds.
option(AILEE_REQUIRE_ZMQ "Require ZeroMQ support at configure time" OFF)
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(PC_LIBZMQ QUIET libzmq)
endif()

find_package(ZeroMQ QUIET)
find_package(cppzmq QUIET)

set(AILEE_ZMQ_AVAILABLE FALSE)
if(TARGET cppzmq)
    add_library(ailee_zmq INTERFACE)
    target_link_libraries(ailee_zmq INTERFACE cppzmq)
    set(AILEE_ZMQ_AVAILABLE TRUE)
else()
    find_path(ZeroMQ_INCLUDE_DIR zmq.h HINTS ${PC_LIBZMQ_INCLUDE_DIRS})
    find_path(CPPZMQ_INCLUDE_DIR zmq.hpp HINTS ${PC_LIBZMQ_INCLUDE_DIRS})
    find_library(ZeroMQ_LIBRARY zmq HINTS ${PC_LIBZMQ_LIBRARY_DIRS})
    if(ZeroMQ_INCLUDE_DIR AND CPPZMQ_INCLUDE_DIR AND ZeroMQ_LIBRARY)
        add_library(ailee_zmq INTERFACE)
        target_include_directories(ailee_zmq INTERFACE ${ZeroMQ_INCLUDE_DIR} ${CPPZMQ_INCLUDE_DIR})
        target_link_libraries(ailee_zmq INTERFACE ${ZeroMQ_LIBRARY})
        set(AILEE_ZMQ_AVAILABLE TRUE)
    endif()
endif()
if(AILEE_ZMQ_AVAILABLE)
    target_compile_definitions(ailee_zmq INTERFACE AILEE_HAS_ZMQ=1)
elseif(AILEE_REQUIRE_ZMQ)
    message(FATAL_ERROR "ZeroMQ was required, but libzmq and the C++ headers could not be found")
endif()

# 4. JsonCpp (For RPC parsing in BitcoinAdapter)
find_package(jsoncpp CONFIG QUIET)

# 5. nlohmann/json (Header-only JSON for multi-chain adapters)
find_package(nlohmann_json QUIET)

# 6. yaml-cpp (Required for policy config hot-reload system)
find_package(yaml-cpp QUIET)

# 7. Threads (Required for running ZMQ listener in background)
find_package(Threads REQUIRED)

find_package(OpenSSL REQUIRED)

if(NOT TARGET OpenSSL::SSL)
    add_library(OpenSSL::SSL INTERFACE IMPORTED)
    set_target_properties(OpenSSL::SSL PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "${OPENSSL_LIBRARIES}/libssl.dylib"
    )
endif()

if(NOT TARGET OpenSSL::Crypto)
    add_library(OpenSSL::Crypto INTERFACE IMPORTED)
    set_target_properties(OpenSSL::Crypto PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "${OPENSSL_LIBRARIES}/libcrypto.dylib"
    )
endif()

# Try pkg-config for libsecp256k1 first
if(PKG_CONFIG_FOUND)
    pkg_check_modules(libsecp256k1 QUIET libsecp256k1)
endif()
if(NOT libsecp256k1_FOUND)
    # Fallback to normal find_library
    find_library(libsecp256k1_LIBRARY NAMES secp256k1)
    find_path(libsecp256k1_INCLUDE_DIR NAMES secp256k1.h)
    if(libsecp256k1_LIBRARY AND libsecp256k1_INCLUDE_DIR)
        set(libsecp256k1_FOUND TRUE)
        set(libsecp256k1_LIBRARIES ${libsecp256k1_LIBRARY})
        set(libsecp256k1_INCLUDE_DIRS ${libsecp256k1_INCLUDE_DIR})
    endif()
endif()
if(libsecp256k1_FOUND)
    message(STATUS "Found libsecp256k1: ${libsecp256k1_LIBRARIES}")
    include_directories(${libsecp256k1_INCLUDE_DIRS})
else()
    message(FATAL_ERROR "libsecp256k1 is required but not found")
endif()

# 8. RocksDB (Optional - for persistent storage)
# Robust detection logic prioritizing pkg-config for Linux CI environments
set(ROCKSDB_LINK_LIBS "")
set(RocksDB_FOUND FALSE)

# Try pkg-config first (most reliable on Ubuntu/Debian)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(PC_ROCKSDB QUIET rocksdb)
    if(PC_ROCKSDB_FOUND)
        set(RocksDB_FOUND TRUE)
        set(ROCKSDB_LINK_LIBS ${PC_ROCKSDB_LIBRARIES})
        include_directories(${PC_ROCKSDB_INCLUDE_DIRS})
        message(STATUS "RocksDB found via pkg-config: ${ROCKSDB_LINK_LIBS}")
    endif()
endif()

# ============================================================
# macOS OpenSSL Fix — Create Imported Targets Manually
# ============================================================

find_package(OpenSSL REQUIRED)

if(NOT TARGET OpenSSL::SSL)
    add_library(OpenSSL::SSL INTERFACE IMPORTED)
    set_target_properties(OpenSSL::SSL PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "${OPENSSL_LIBRARIES}/libssl.dylib"
    )
endif()

if(NOT TARGET OpenSSL::Crypto)
    add_library(OpenSSL::Crypto INTERFACE IMPORTED)
    set_target_properties(OpenSSL::Crypto PROPERTIES
        INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}"
        INTERFACE_LINK_LIBRARIES "${OPENSSL_LIBRARIES}/libcrypto.dylib"
    )
endif()

# Fallback to CMake find_package
if(NOT RocksDB_FOUND)
    find_package(RocksDB QUIET)
    if(RocksDB_FOUND)
        message(STATUS "RocksDB found via find_package")
        if(TARGET RocksDB::rocksdb)
            set(ROCKSDB_LINK_LIBS RocksDB::rocksdb)
        elseif(TARGET rocksdb::rocksdb)
            set(ROCKSDB_LINK_LIBS rocksdb::rocksdb)
        elseif(TARGET rocksdb)
            set(ROCKSDB_LINK_LIBS rocksdb)
        elseif(DEFINED ROCKSDB_LIBRARIES)
            set(ROCKSDB_LINK_LIBS ${ROCKSDB_LIBRARIES})
        elseif(DEFINED RocksDB_LIBRARIES)
            set(ROCKSDB_LINK_LIBS ${RocksDB_LIBRARIES})
        else()
            set(ROCKSDB_LINK_LIBS rocksdb)
        endif()

        if(DEFINED ROCKSDB_INCLUDE_DIR)
            include_directories(${ROCKSDB_INCLUDE_DIR})
        elseif(DEFINED RocksDB_INCLUDE_DIR)
            include_directories(${RocksDB_INCLUDE_DIR})
        endif()
    endif()
endif()

# Manual fallback: locate rocksdb library and headers directly via CMake search
if(NOT RocksDB_FOUND)
    find_library(ROCKSDB_LIBRARY_PATH NAMES rocksdb)
    find_path(ROCKSDB_HEADER_PATH rocksdb/db.h)
    if(ROCKSDB_LIBRARY_PATH AND ROCKSDB_HEADER_PATH)
        set(RocksDB_FOUND TRUE)
        set(ROCKSDB_LINK_LIBS ${ROCKSDB_LIBRARY_PATH})
        include_directories(${ROCKSDB_HEADER_PATH})
        message(STATUS "RocksDB found via manual search: ${ROCKSDB_LIBRARY_PATH}")
    endif()
endif()

# 9. libp2p (Optional - for P2P networking)
# Add cmake module path for custom FindLibp2p
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
find_package(Libp2p QUIET)
if(LIBP2P_FOUND)
    message(STATUS "libp2p found: ${LIBP2P_LIBRARIES}")
else()
    message(WARNING "libp2p not found - P2P networking will use stub implementation")
    message(STATUS "To enable libp2p: Install cpp-libp2p from https://github.com/libp2p/cpp-libp2p")
endif()

# ============================================================================
# Include Directories
# ============================================================================

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/include # Best practice to keep headers here
    ${CMAKE_CURRENT_SOURCE_DIR}/config
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/l1
    ${CMAKE_CURRENT_SOURCE_DIR}/src/l2
    ${CMAKE_CURRENT_SOURCE_DIR}/src/core
    ${CMAKE_CURRENT_SOURCE_DIR}/src/security
    ${CMAKE_CURRENT_SOURCE_DIR}/src/telemetry
    ${CMAKE_CURRENT_SOURCE_DIR}/src/recovery
    ${CMAKE_CURRENT_SOURCE_DIR}/src/storage
    ${CMAKE_CURRENT_SOURCE_DIR}/src/network
    ${CMAKE_CURRENT_SOURCE_DIR}/src/metrics
    ${CMAKE_CURRENT_SOURCE_DIR}/src/orchestration
    ${CMAKE_CURRENT_SOURCE_DIR}/econ  # For ILedger.h and economic model headers
    ${OPENSSL_INCLUDE_DIR}
    ${CURL_INCLUDE_DIRS}
)

if(ZeroMQ_INCLUDE_DIR)
    include_directories(${ZeroMQ_INCLUDE_DIR})
endif()

# Add yaml-cpp include if found
if(yaml-cpp_FOUND)
    include_directories(${YAML_CPP_INCLUDE_DIR})
endif()

# Add RocksDB include if found
if(RocksDB_FOUND)
    include_directories(${RocksDB_INCLUDE_DIRS})
endif()

# Add libp2p include if found
if(LIBP2P_FOUND)
    include_directories(${LIBP2P_INCLUDE_DIRS})
endif()

# ============================================================================
# Source & Header Files
# ============================================================================

# Explicitly list headers so they appear in IDEs (VS Code / CLion)
set(AILEE_HEADERS
    src/l2/ailee_tps_engine.h
    src/l2/ailee_gold_bridge.h
    src/recovery/ailee_recovery_protocol.h
    src/l1/BitcoinZMQListener.h
    src/rpc/BitcoinRPCClient.h
    src/governor/GovernorEngine.h
    src/governor/PolicyRules.h
    src/governor/TransferValidator.h
    src/rpc/RpcSandboxSimulator.h
    src/telemetry/ailee_energy_telemetry.h
    src/security/ailee_circuit_breaker.h
    src/l2/ailee_sidechain_bridge.h
    include/ailee_dao_governance.h
    include/Global_Seven.h
    include/AmbientAI.h
    include/L2State.h
    include/BlockProducer.h
    include/AILEEWebServer.h
    include/BuildInfo.h
    include/ConfigInfo.h
    include/L1Reflection.h
    include/HeartbeatLog.h
    include/StateLog.h
    include/MeshCoherence.h
)

# Policy System Headers (new files)
set(POLICY_HEADERS
    include/policies.h
    include/metrics.h
    include/expr.h
    config/config_types.h
    config/config_loader.h
    config/config_hot_reload.h
    include/config_types.h
    include/config_loader.h
    include/config_hot_reload.h
)

# Adapter implementation sources
file(GLOB AMBIENT_NODE_SOURCES "src/ambient_node/*.cpp")
file(GLOB AMBIENT_MESH_SOURCES "src/ambient_mesh/*.cpp")
file(GLOB PARTICIPATION_SOURCES "src/participation/*.cpp")
file(GLOB CONSENSUS_SOURCES "src/consensus/*.cpp")
file(GLOB RUNTIME_SOURCES "src/runtime/ambient_*.cpp" "src/runtime/BitVM*.cpp" "src/runtime/Wasm*.cpp")
file(GLOB PROTOCOL_SOURCES "src/protocol/*.cpp")
file(GLOB ENERGY_SOURCES "src/energy/*.cpp")
file(GLOB AMBIENT_SOURCES_2 "src/ambient/*.cpp")
file(GLOB ANCHORING_SOURCES "src/anchoring/*.cpp")
file(GLOB IDENTITY_SOURCES "src/identity/*.cpp")

set(ADAPTER_SOURCES
    src/l1/BitcoinZMQListener.cpp
    src/l1/BitcoinAdapter.cpp
    src/l1/EthereumAdapter.cpp
    src/l1/PolygonAdapter.cpp
    src/l1/SolanaAdapter.cpp
    src/l1/AvalancheAdapter.cpp
    src/l1/LitecoinAdapter.cpp
    src/l1/DogecoinAdapter.cpp
    src/l1/AdapterRegistry.cpp
    src/l1/AILEEMempoolAdapter.cpp
    src/l1/AILEENetworkAdapter.cpp
    src/l1/AILEEEnergyAdapter.cpp
    src/l1/EvmBaseAdapter.cpp
    src/l1/CardanoAdapter.cpp
    src/l1/PolkadotAdapter.cpp
)

# AmbientAI & Federated Learning Sources (mesh intelligence + FL coordination)
set(AMBIENT_SOURCES
    src/AmbientAI.cpp
    src/fl/FederatedLearning.cpp
)

# WNN Sources (Wave Native Network V11)
set(WNN_SOURCES
    src/wnn/core/wave_native_network_core.cpp
    src/wnn/propagation/wave_phase_propagation.cpp
    src/wnn/resonance/wave_resonance_profiles.cpp
    src/wnn/identity/wave_identity_phase_binding.cpp
    src/wnn/state_machine/wave_epoch_phase_state_machine.cpp
    src/wnn/routing/wave_native_routing_layer.cpp
    src/wnn/mesh/wave_mesh_integration.cpp
)

# AILEE CORE Integration Sources
set(AILEE_CORE_SOURCES
    src/semantics/SemanticsTypes.cpp
    src/semantics/EpochSemantics.cpp
    src/semantics/ClockSemantics.cpp
    src/semantics/MeshCoherenceSemantics.cpp
    src/semantics/AttachmentSemantics.cpp
    src/semantics/ReplaySemantics.cpp
    src/semantics/MetadataSemantics.cpp
    src/semantics/BackendActivationSemantics.cpp
    src/l6/ZKMockBackend.cpp
    src/l6/Halo2Backend.cpp
    src/l6/PlonkBackend.cpp
    src/l6/ZKBackendFactory.cpp
    src/l6/RuntimeEnvironment.cpp
    src/ReflectionLayer.cpp
    src/NodeIdentity.cpp
    src/MeshCoherence.cpp
    src/ailee_core/runtime/ailee_core_runtime.cpp
    src/ailee_core/identity/ailee_core_identity.cpp
    src/ailee_core/participation/ailee_core_participation.cpp
    src/ailee_core/consensus/ailee_core_consensus.cpp
    src/ailee_core/mesh/ailee_core_mesh.cpp
    src/ailee_core/anchoring/ailee_core_anchoring.cpp
    src/taproot/TaprootScript.cpp
    src/taproot/TaprootTxBuilder.cpp
    src/taproot/TaprootSigner.cpp
    src/taproot/TaprootUtils.cpp
    src/anchor/AnchorRecord.cpp
    src/anchor/AnchorMetadata.cpp
    src/anchor/AnchorMetadataEncoder.cpp
    src/anchor/AnchorCommitTxBuilder.cpp
    src/anchor/AnchorCommitValidator.cpp
    src/clock/ConsensusClock.cpp
    src/zk/ZKReplayCircuit.cpp
    src/zk/ZKWiring.cpp
    src/l2/DeterministicEngine.cpp
    src/l2/EpochScheduler.cpp
    src/l2/StateRootPipeline.cpp
    src/l2/RecoveryPayload.cpp
    src/l2/ExecutionContext.cpp
    src/heartbeat/WavePhaseController.cpp
    src/heartbeat/EpochScheduler.cpp
    src/heartbeat/DeterministicEpochExecutorWrapper.cpp
    src/heartbeat/BitcoinAnchoringInterface.cpp
    src/heartbeat/HeartbeatOrchestrator.cpp
    src/heartbeat/HeartbeatRunner.cpp
)


# New Infrastructure Sources
set(INFRASTRUCTURE_SOURCES
    src/storage/PersistentStorage.cpp
    src/network/P2PNetwork.cpp
    src/network/LogicalClock.cpp
    src/network/ReputationRateLimiter.cpp
    src/network/MainnetDiscovery.cpp
    src/orchestration/DistributedTaskProtocol.cpp
    src/metrics/PrometheusExporter.cpp
    src/build/BuildInfo.cpp
)

# Policy System Sources
set(POLICY_SOURCES
    src/security/policies.cpp
    src/telemetry/metrics.cpp
    src/policies.cpp
    src/metrics.cpp
    src/expr.cpp
    src/config_loader.cpp
    src/config_hot_reload.cpp
)

set(AILEE_L2_SOURCES
    src/core_spine/ailee_api.cpp
    src/posture_engine/posture_engine.cpp
    src/policy_layer/policy_layer.cpp
    src/policy_layer/config_parser.cpp
    src/runtime/BitVMInterpreter.cpp
)

# Main Executable Sources
set(CORE_SOURCES
    src/main.cpp
    src/rpc/RpcSandboxSimulator.cpp
    src/governor/GovernorEngine.cpp
    src/governor/PolicyRules.cpp
    src/governor/TransferValidator.cpp
    src/orchestration/Orchestrator.cpp
    src/orchestration/ProverSwarm.cpp
    src/security/ailee_circuit_breaker.cpp
    src/security/zk_proofs.cpp
    src/l3/NetworkReflection.cpp
    src/l3/NetworkBinding.cpp
    src/l3/GossipLayer.cpp
    src/l3/PeerSync.cpp
    src/l3/NetworkDriver.cpp
    src/l1/AnchorCommitment.cpp
    src/broadcast/BroadcastEngine.cpp
    ${ADAPTER_SOURCES}
    ${AMBIENT_NODE_SOURCES}
    ${AMBIENT_MESH_SOURCES}
    ${PARTICIPATION_SOURCES}
    ${CONSENSUS_SOURCES}
    ${RUNTIME_SOURCES}
    ${PROTOCOL_SOURCES}
    ${ENERGY_SOURCES}
    ${AMBIENT_SOURCES_2}
    ${ANCHORING_SOURCES}
    ${IDENTITY_SOURCES}
    ${AMBIENT_SOURCES}
    ${WNN_SOURCES}
    ${AILEE_CORE_SOURCES}
    ${INFRASTRUCTURE_SOURCES}
    ${POLICY_SOURCES}
    ${AILEE_HEADERS}
    ${POLICY_HEADERS}
)

# Swarm Support (Prover Registration)
set(SWARM_SOURCES
    src/orchestration/SwarmConfigLoader.cpp
    src/orchestration/SwarmConfig.cpp
    src/orchestration/ProverRegistry.cpp
    src/orchestration/SwarmHttpServer.cpp
    src/orchestration/SwarmRuntime.cpp
)

# ---------------------------------------------------------
# Protocol Layer Sources
# ---------------------------------------------------------
set(PROTOCOL_SOURCES
    src/protocol/AmbientProtocol.cpp
    src/protocol/ConsensusRules.cpp
    src/protocol/StateTransition.cpp
    ${PROTOCOL_SOURCES}
    src/protocol/ProtocolFrame.cpp       # <-- ADD HERE
)

set(PROTOCOL_HEADERS
    src/protocol/AmbientProtocol.hpp
    src/protocol/ConsensusRules.hpp
    src/protocol/StateTransition.hpp
    ${PROTOCOL_HEADERS}
    src/protocol/ProtocolFrame.hpp       # <-- ADD HERE
)

# ============================================================================
# Build Targets
# ============================================================================

add_executable(ailee_node ${CORE_SOURCES})
add_dependencies(ailee_node generate_metadata_hpp)

target_link_libraries(ailee_node
    PRIVATE
        ailee_adapters
        ailee_l5_compression
        OpenSSL::SSL
        OpenSSL::Crypto
        ${SECP256K1_LIB}
        ${CURL_LIBRARIES}
        jsoncpp_lib
        ${ROCKSDB_LINK_LIBS}
        Threads::Threads
        $<IF:$<BOOL:${AILEE_USE_RUST_PROVER}>,ailee_rust_prover,ailee_rust_ffi_fallback>
)

target_include_directories(ailee_node PRIVATE src/broadcast src/json)

# ============================================================================
# Fallback Rust FFI Library
# ============================================================================

add_library(ailee_rust_ffi_fallback STATIC
    src/security/ailee_rust_ffi_fallback.cpp
)

# ============================================================================
# Proof FFI compatibility integration
# ============================================================================

option(AILEE_USE_RUST_PROVER "Link the Rust compatibility FFI instead of the C++ fallback" ON)

set(PROOF_FFI rust)
if(AILEE_USE_RUST_PROVER)
    message(STATUS "Using Rust compatibility FFI. Real ZK verification is unavailable.")

    set(RUST_PROVER_LIB_PATH "${CMAKE_BINARY_DIR}/libailee_rust_prover.a")
    set(RUST_PROVER_SOURCE_DIR "${CMAKE_SOURCE_DIR}/src/rust_prover")
    set(RUST_PROVER_TARGET_DIR "${CMAKE_BINARY_DIR}/rust-prover-target")
    add_custom_command(
        OUTPUT "${RUST_PROVER_LIB_PATH}"
        COMMAND ${CMAKE_COMMAND} -E env "CARGO_TARGET_DIR=${RUST_PROVER_TARGET_DIR}"
                cargo build --release --locked
        COMMAND ${CMAKE_COMMAND} -E copy
                "${RUST_PROVER_TARGET_DIR}/release/libailee_rust_prover.a"
                "${RUST_PROVER_LIB_PATH}"
        WORKING_DIRECTORY "${RUST_PROVER_SOURCE_DIR}"
        DEPENDS "${RUST_PROVER_SOURCE_DIR}/Cargo.toml"
                "${RUST_PROVER_SOURCE_DIR}/Cargo.lock"
                "${RUST_PROVER_SOURCE_DIR}/src/lib.rs"
        VERBATIM
    )
    add_custom_target(cargo_build_rust_prover DEPENDS "${RUST_PROVER_LIB_PATH}")
    add_library(ailee_rust_prover STATIC IMPORTED GLOBAL)
    add_dependencies(ailee_rust_prover cargo_build_rust_prover)
    set_target_properties(ailee_rust_prover PROPERTIES IMPORTED_LOCATION "${RUST_PROVER_LIB_PATH}")
    set(PROOF_FFI_ARCHIVE_ARG --rust-prover-lib "${RUST_PROVER_LIB_PATH}")
    set(VERIFY_PROOF_FFI_ARCHIVE_ARG --rust-prover "${RUST_PROVER_LIB_PATH}")
else()
    set(PROOF_FFI cpp-fallback)
    message(STATUS "Using C++ compatibility FFI. Real ZK verification is unavailable.")
endif()

include_directories(${CMAKE_BINARY_DIR})

set(PROOF_FFI_CONFIG "${CMAKE_BINARY_DIR}/proof_ffi.config")
file(GENERATE OUTPUT "${PROOF_FFI_CONFIG}" CONTENT "${PROOF_FFI}\n")
set(BUILD_METADATA_SCRIPT "${CMAKE_SOURCE_DIR}/scripts/generate_build_metadata.py")

add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/build_metadata.hpp
    COMMAND python3 "${BUILD_METADATA_SCRIPT}"
            --out-json /dev/null
            --out-hpp ${CMAKE_BINARY_DIR}/build_metadata.hpp
            --proof-ffi-provider "${PROOF_FFI}" ${PROOF_FFI_ARCHIVE_ARG}
    DEPENDS "${BUILD_METADATA_SCRIPT}" "${PROOF_FFI_CONFIG}" ${RUST_PROVER_LIB_PATH}
    VERBATIM
)

add_custom_target(generate_metadata_hpp DEPENDS ${CMAKE_BINARY_DIR}/build_metadata.hpp)

add_custom_command(
    OUTPUT ${CMAKE_BINARY_DIR}/metadata.json
    COMMAND python3 "${BUILD_METADATA_SCRIPT}"
            --out-json ${CMAKE_BINARY_DIR}/metadata.json
            --out-hpp /dev/null
            --node-bin $<TARGET_FILE:ailee_node>
            --service-bin $<TARGET_FILE:ailee_service>
            --proof-ffi-provider "${PROOF_FFI}" ${PROOF_FFI_ARCHIVE_ARG}
    DEPENDS ailee_node ailee_service "${BUILD_METADATA_SCRIPT}" "${PROOF_FFI_CONFIG}" ${RUST_PROVER_LIB_PATH}
    VERBATIM
)

add_custom_target(generate_metadata ALL DEPENDS ${CMAKE_BINARY_DIR}/metadata.json)

add_custom_target(verify_build ALL
    COMMAND python3 ${CMAKE_SOURCE_DIR}/scripts/verify_build_hashes.py
            --metadata ${CMAKE_BINARY_DIR}/metadata.json
            --node $<TARGET_FILE:ailee_node>
            --service $<TARGET_FILE:ailee_service>
            ${VERIFY_PROOF_FFI_ARCHIVE_ARG}
    DEPENDS generate_metadata ailee_node ailee_service
    VERBATIM
)

# --- Layer-2 Service Executable ---
add_executable(ailee_service
    src/integration/ailee_service.cpp
    ${AILEE_L2_SOURCES}
)
add_dependencies(ailee_service generate_metadata_hpp)

target_link_libraries(ailee_service
    PRIVATE
        Threads::Threads
        OpenSSL::SSL
        OpenSSL::Crypto
        ${SECP256K1_LIB}
        ${libsecp256k1_LIBRARIES}
)
if(nlohmann_json_FOUND)
    target_link_libraries(ailee_service PRIVATE nlohmann_json::nlohmann_json)
endif()

target_compile_definitions(ailee_node PRIVATE
    AILEE_COMMIT_HASH=\"${AILEE_COMMIT_HASH}\"
    AILEE_BUILD_NUMBER=\"${AILEE_BUILD_NUMBER}\"
    AILEE_PROTOCOL_VERSION=\"${AILEE_PROTOCOL_VERSION}\"
)

if(jsoncpp_FOUND)
    target_compile_definitions(ailee_node PRIVATE AILEE_HAS_JSONCPP=1)
endif()

# --- 2. L2 Verification Tool ---
add_executable(ailee_l2_verify
    src/tools/ailee_l2_verify.cpp
    src/l2/DeterministicEngine.cpp
    src/l2/EpochScheduler.cpp
    src/l2/ExecutionContext.cpp
    src/l2/RecoveryPayload.cpp
    src/l2/StateRootPipeline.cpp
    src/ReflectionLayer.cpp
    src/MeshCoherence.cpp
    src/NodeIdentity.cpp
    src/security/zk_proofs.cpp
    src/l3/NetworkReflection.cpp
    src/l3/NetworkBinding.cpp
    src/l3/GossipLayer.cpp
    src/l3/PeerSync.cpp
    src/l3/NetworkDriver.cpp
    src/l1/AnchorCommitment.cpp
    src/l2/L2State.cpp
    src/network/MainnetDiscovery.cpp
    src/protocol/ProtocolFrame.cpp
)

target_link_libraries(ailee_l2_verify
    PRIVATE
        ${CURL_LIBRARIES}
        jsoncpp_lib
        ${SECP256K1_LIB}
        ${libsecp256k1_LIBRARIES}
        $<IF:$<BOOL:${AILEE_USE_RUST_PROVER}>,ailee_rust_prover,ailee_rust_ffi_fallback>
        OpenSSL::SSL
        OpenSSL::Crypto
)

add_executable(ailee_dual_clock
    src/tools/ailee_dual_clock_cli.cpp
)
target_include_directories(ailee_dual_clock PRIVATE include src)
target_link_libraries(ailee_dual_clock
    PRIVATE
        ailee_adapters
        ailee_l5_compression
        OpenSSL::SSL
        OpenSSL::Crypto
        ${CURL_LIBRARIES}
        Threads::Threads
)

add_executable(ailee_independence_audit
    src/tools/ailee_independence_cli.cpp
)
target_include_directories(ailee_independence_audit PRIVATE include src)
target_link_libraries(ailee_independence_audit
    PRIVATE
        ailee_adapters
        OpenSSL::SSL
        OpenSSL::Crypto
        ${CURL_LIBRARIES}
        Threads::Threads
)

add_executable(ailee_resilience_lab
    src/tools/ailee_resilience_lab.cpp
)
target_include_directories(ailee_resilience_lab PRIVATE include src)
target_link_libraries(ailee_resilience_lab
    PRIVATE
        ailee_adapters
        ailee_l5_compression
        OpenSSL::SSL
        OpenSSL::Crypto
        ${CURL_LIBRARIES}
        Threads::Threads
)

add_executable(ailee_recovery_probe
    src/tools/ailee_recovery_probe.cpp
)
target_include_directories(ailee_recovery_probe PRIVATE include src)
target_link_libraries(ailee_recovery_probe
    PRIVATE
        ailee_adapters
        ailee_l5_compression
        OpenSSL::SSL
        OpenSSL::Crypto
        ${CURL_LIBRARIES}
        Threads::Threads
)

# Link yaml-cpp if found (for policy system)
if(yaml-cpp_FOUND)
    target_link_libraries(ailee_node PRIVATE yaml-cpp)
else()
    message(WARNING "yaml-cpp not found - policy hot-reload system will be disabled")
endif()

# Link RocksDB if found (for persistent storage)
if(RocksDB_FOUND)
    target_compile_definitions(ailee_node PRIVATE AILEE_HAS_ROCKSDB=1)
    message(STATUS "RocksDB support enabled (Libs: ${ROCKSDB_LINK_LIBS})")
else()
    message(WARNING "RocksDB not found - persistent storage will be disabled")
endif()

# Link libp2p if found (for P2P networking)
if(LIBP2P_FOUND)
    target_link_libraries(ailee_node PRIVATE ${LIBP2P_LIBRARIES})
    target_compile_definitions(ailee_node PRIVATE AILEE_HAS_LIBP2P=1)
    message(STATUS "libp2p support enabled")
else()
    message(WARNING "libp2p not found - P2P networking will use stub implementation")
endif()

# Share the exact same ZeroMQ feature definition across both native targets.
if(AILEE_ZMQ_AVAILABLE)
    target_link_libraries(ailee_node PRIVATE ailee_zmq)
endif()

# --- 2. Adapter Library (Static) ---
# Useful for testing adapters without running the full node
add_library(ailee_adapters STATIC 
    src/ailee/ledger/AlcoaLedger.cpp
    src/ailee/posture/PostureEngine.cpp
    src/ailee/interpretation/InterpretationEngine.cpp
    src/ailee/compartments/CompartmentStateMachine.cpp
    src/ailee/approval/ApprovalGate.cpp
    src/ailee/auth/AuthorizationEnvelope.cpp
    src/ailee/auth/CryptoVerifier.cpp
    src/ailee/independence/TrustGraph.cpp
    src/ailee/independence/IndependenceOracle.cpp
    src/ailee/protocol/RuntimeProtocol.cpp
    src/ailee/protocol/EpochLifecycleManager.cpp
    src/ailee/dual_clock/DualClockTypes.cpp
    src/ailee/dual_clock/BitcoinRpcObserver.cpp
    src/ailee/dual_clock/ObservationJournal.cpp
    src/ailee/dual_clock/CheckpointStateMachine.cpp
    src/ailee/dual_clock/DualClockRuntime.cpp
    src/webserver/RouteRegistry.cpp
    src/kernel/Hooks.cpp
    src/runtime/StateProjection.cpp
    src/AILEEWebServer.cpp
    src/l2/L2State.cpp
    src/l2/BlockProducer.cpp
    src/l2/Mempool.cpp
    src/l1/ReorgDetector.cpp
    src/l1/SettlementIngestion.cpp
    src/l1_sync/mainnet_sync.cpp
    src/simulation/validation/hice_contracts.cpp
    src/l1_sync/reorg_detector.cpp
    src/l1_sync/bitcoin_clock.cpp
    ${ADAPTER_SOURCES}
    ${AMBIENT_NODE_SOURCES}
    ${AMBIENT_MESH_SOURCES}
    ${PARTICIPATION_SOURCES}
    ${CONSENSUS_SOURCES}
    ${RUNTIME_SOURCES}
    ${PROTOCOL_SOURCES}
    ${ENERGY_SOURCES}
    ${AMBIENT_SOURCES_2}
    ${ANCHORING_SOURCES}
    ${IDENTITY_SOURCES}
    ${AMBIENT_SOURCES}
    ${WNN_SOURCES}
    ${AILEE_CORE_SOURCES}
    ${INFRASTRUCTURE_SOURCES}
    ${POLICY_SOURCES}
    src/security/zk_proofs.cpp
    src/l3/NetworkReflection.cpp
    src/l3/NetworkBinding.cpp
    src/l3/GossipLayer.cpp
    src/l3/PeerSync.cpp
    src/l3/NetworkDriver.cpp
    src/l1/AnchorCommitment.cpp
    src/l4/ClusterSim.cpp
    src/l4/DeterministicScheduler.cpp
    src/l4/RecoveryCoordinator.cpp
    src/l4/MeshAnchor.cpp
    src/l4/StateRootPropagation.cpp
    src/l4/DeterministicTransport.cpp
    src/l4/DeterministicTelemetry.cpp
    src/l4/DeterministicDashboard.cpp
    src/l4/ReplayBuffer.cpp
    src/l4/ReplayEngine.cpp
    src/l4/FederationConfig.cpp
    src/l4/ClusterFederationView.cpp
    src/l4/MultiClusterSim.cpp
    src/l6/StateRootBuilder.cpp
    src/l4/ReplayTick.cpp
    src/l6/ExternalSchema.cpp
    src/l6/JsonBindings.cpp
    src/l6/ReplayExport.cpp
    src/l6/FederationExport.cpp
    src/l6/AnchorSerializer.cpp
    src/l6/AnchorVerifier.cpp
    src/l6/OnChainReplayVerifier.cpp
    src/l6/DeterministicEpochAnchoring.cpp
    src/l6/ParameterGovernor.cpp
    src/l6/ProofScheduling.cpp
    src/policy/PolicyEngine.cpp
    src/l6/AnchorZKMetadata.cpp
    src/l6/ZKOrchestrationManager.cpp
    src/l6/IslaRuntimeOrchestrator.cpp
    src/l6/isla/IslaModeEngine.cpp
    src/l6/isla/IslaMetrics.cpp
    src/l6/ZKRecursionManager.cpp
    src/l6/MeshCoherenceEngine.cpp src/l6/auditor/TemporalAuditor.cpp src/l6/erl/TemporalEnergyCoordinator.cpp src/l6/iao/IntelligenceAssistedOrchestrator.cpp
    src/l6/ZKMetadata.cpp
    src/l6/ZKDeterministicValidator.cpp
    src/l6/ZKProvingBackend.cpp
    src/l6/ZKMockBackend.cpp
    src/l6/Halo2Backend.cpp
    src/l6/PlonkBackend.cpp
    src/l6/ZKBackendFactory.cpp
    src/l6/RuntimeEnvironment.cpp
)

add_library(ailee_l5_compression STATIC
    src/l5/CompressionConfig.cpp
    src/l5/DeterministicCompressor.cpp
)
target_include_directories(ailee_l5_compression PUBLIC include)

# ailee_adapters includes ReplayTick which is needed by compression
target_link_libraries(ailee_l5_compression PRIVATE ailee_adapters)

target_link_libraries(ailee_adapters
    PRIVATE
        $<IF:$<BOOL:${AILEE_USE_RUST_PROVER}>,ailee_rust_prover,ailee_rust_ffi_fallback>
        OpenSSL::SSL
        OpenSSL::Crypto
        ${SECP256K1_LIB}
        ${CURL_LIBRARIES}
        ${libsecp256k1_LIBRARIES}
        Threads::Threads
)

target_compile_definitions(ailee_adapters PUBLIC
    AILEE_COMMIT_HASH=\"${AILEE_COMMIT_HASH}\"
    AILEE_BUILD_NUMBER=\"${AILEE_BUILD_NUMBER}\"
    AILEE_PROTOCOL_VERSION=\"${AILEE_PROTOCOL_VERSION}\"
)

if(jsoncpp_FOUND)
    target_link_libraries(ailee_adapters PUBLIC jsoncpp_lib)
    target_compile_definitions(ailee_adapters PUBLIC AILEE_HAS_JSONCPP=1)
endif()

# Link nlohmann/json if available (header-only)
if(nlohmann_json_FOUND)
    target_link_libraries(ailee_adapters PUBLIC nlohmann_json::nlohmann_json)
endif()

# Link yaml-cpp to library as well
if(yaml-cpp_FOUND)
    target_link_libraries(ailee_adapters PUBLIC yaml-cpp)
endif()

# Link RocksDB to library as well
if(RocksDB_FOUND)
    target_link_libraries(ailee_adapters PUBLIC ${ROCKSDB_LINK_LIBS})
    target_compile_definitions(ailee_adapters PUBLIC AILEE_HAS_ROCKSDB=1)
endif()

# Link libp2p to library as well
if(LIBP2P_FOUND)
    target_link_libraries(ailee_adapters PUBLIC ${LIBP2P_LIBRARIES})
    target_compile_definitions(ailee_adapters PUBLIC AILEE_HAS_LIBP2P=1)
endif()

# Propagate the same ZeroMQ headers, link library and feature definition.
if(AILEE_ZMQ_AVAILABLE)
    target_link_libraries(ailee_adapters PUBLIC ailee_zmq)
endif()

# ============================================================================
# Heartbeat Orchestrator Activation Gate
# ============================================================================

option(ENABLE_HEARTBEAT "Enable Heartbeat Orchestrator bounded simulation and daemon heartbeat mode" OFF)
if(ENABLE_HEARTBEAT)
    target_compile_definitions(ailee_node PRIVATE AILEE_ENABLE_HEARTBEAT=1)
    target_compile_definitions(ailee_adapters PUBLIC AILEE_ENABLE_HEARTBEAT=1)
    message(STATUS "Heartbeat Mode: ENABLED")
else()
    target_compile_definitions(ailee_node PRIVATE AILEE_ENABLE_HEARTBEAT=0)
    target_compile_definitions(ailee_adapters PUBLIC AILEE_ENABLE_HEARTBEAT=0)
    message(STATUS "Heartbeat Mode: DISABLED")
endif()

# ============================================================================
# Bitcoin Write Safety Gate
# ============================================================================

option(AILEE_BITCOIN_WRITE_ENABLED "Enable Bitcoin write operations (sendrawtransaction, sign, etc.)" OFF)
if(NOT AILEE_BITCOIN_WRITE_ENABLED)
    target_compile_definitions(ailee_node PRIVATE AILEE_BITCOIN_WRITE_DISABLED=1)
    target_compile_definitions(ailee_adapters PUBLIC AILEE_BITCOIN_WRITE_DISABLED=1)
    message(STATUS "Bitcoin write operations: DISABLED (shadow/read-only mode)")
else()
    message(STATUS "Bitcoin write operations: ENABLED")
endif()

# ============================================================================
# AILEE Energy Runtime (Deterministic Battery Optimization)
# ============================================================================

option(AILEE_ENABLE_ENERGY "Enable AILEE Energy Runtime" ON)
if(AILEE_ENABLE_ENERGY)
    message(STATUS "AILEE Energy Runtime: ENABLED")
    add_library(ailee_energy_lib STATIC
        src/energy/energy_engine.cpp
        src/energy/energy_config.cpp
        src/energy/hlv_battery_model.cpp
        src/energy/hlv_entropy.cpp
        src/energy/hlv_torque_manager.cpp
    )
    target_include_directories(ailee_energy_lib PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
else()
    message(STATUS "AILEE Energy Runtime: DISABLED")
endif()

# ============================================================================
# Unit Tests (Optional)
# ============================================================================
set(GTest_FOUND FALSE)

option(BUILD_TESTS "Build unit tests" OFF)
if(BUILD_TESTS)

    find_package(GTest QUIET)
    if(NOT GTest_FOUND)
        add_library(minigtest STATIC
            tests/minigtest/minigtest.cpp
        )
        target_include_directories(minigtest PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/minigtest
        )

        add_library(minigtest_main STATIC
            tests/minigtest/minigtest_main.cpp
        )
        target_link_libraries(minigtest_main PUBLIC minigtest)

        add_library(GTest::gtest ALIAS minigtest)
        add_library(GTest::gtest_main ALIAS minigtest_main)
    endif()

    enable_testing()

    add_executable(anchor_commit_tapleaf_tests
        tests/test_anchor_commit_tapleaf.cpp
    )
    target_link_libraries(anchor_commit_tapleaf_tests
        PRIVATE
        ailee_adapters
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME AnchorCommitTapleafTests COMMAND anchor_commit_tapleaf_tests)

    add_executable(ailee_tests
        tests/NodeIdentityTests.cpp
        tests/AdapterRegistryTests.cpp
        tests/BitVMInterpreterTests.cpp
        tests/MeshCoherenceTests.cpp
        tests/ReflectionLayerTests.cpp
        tests/DeterministicEngineTests.cpp
        tests/NetworkIntegrationTests.cpp
        tests/l3/GossipLayerTests.cpp
        tests/l3/PeerSyncTests.cpp
        tests/l4/test_cluster_sim.cpp
        tests/l4/test_deterministic_scheduler.cpp
        tests/l4/test_recovery_coordinator.cpp
        tests/l4/test_mesh_anchor.cpp
        tests/l4/test_state_root_propagation.cpp
        tests/l4/test_deterministic_transport.cpp
        tests/l4/test_deterministic_telemetry.cpp
        tests/l4/test_deterministic_dashboard.cpp
        tests/l4/test_deterministic_replay.cpp
        tests/l4/test_multi_cluster_sim.cpp
        tests/l5/test_deterministic_compression.cpp
        tests/l6/test_external_bindings.cpp
        tests/l6/test_anchor_serializer.cpp
        tests/l6/test_anchor_verifier.cpp
        tests/l6/test_on_chain_replay_verifier.cpp
        tests/l6/test_deterministic_epoch_anchoring.cpp
        tests/l6/test_parameter_governor.cpp
        tests/l6/test_proof_scheduling.cpp
        tests/l6/test_zk_metadata.cpp
        tests/l6/test_zk_validation.cpp
        tests/l6/test_zk_backend_abstraction.cpp
        tests/l6/test_zk_backend_activation.cpp
        tests/l6/test_full_v23_pipeline.cpp
        tests/l6/test_zk_mock_backend.cpp
        tests/l6/test_zk_proving_integration.cpp
        tests/l6/test_zk_orchestration_integration.cpp
        tests/l6/test_anchor_commitment_integration.cpp
        tests/l6/test_isla_determinism.cpp
        tests/l6/test_zk_recursion.cpp
        tests/simulation/test_mainnet_sync_metrics.cpp
        tests/simulation/test_hice_contracts.cpp
        tests/simulation/test_v27_simulation_stress.cpp
        tests/taproot/TaprootScriptTests.cpp
        tests/taproot/TaprootSignerTests.cpp
        tests/test_anchor_commit_txbuilder.cpp
        tests/test_anchor_commit_signing.cpp
        tests/test_anchor_commit_validator.cpp
        tests/test_v35_capabilities.cpp
        tests/test_v37_protocol.cpp
        tests/test_v37_hardening.cpp
        tests/test_v37_stress.cpp
    )

    add_executable(anchor_metadata_tests
        tests/test_anchor_metadata.cpp
    )
    target_link_libraries(anchor_metadata_tests
        PRIVATE
        ailee_adapters
        ailee_l5_compression
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME AnchorMetadataTests COMMAND anchor_metadata_tests)

    target_link_libraries(ailee_tests
        PRIVATE
        ailee_adapters
        ailee_l5_compression
        GTest::gtest
        GTest::gtest_main
    )
    add_test(NAME AdapterTests COMMAND ailee_tests)

    # ReorgDetector tests (requires RocksDB)
    if(RocksDB_FOUND)
        add_executable(reorg_detector_tests 
            tests/ReorgDetectorTests.cpp
            tests/SettlementIngestionTests.cpp
            src/l1/ReorgDetector.cpp
            src/l1/SettlementIngestion.cpp
        )
        target_include_directories(reorg_detector_tests PRIVATE include)

        target_link_libraries(reorg_detector_tests
            PRIVATE
            ailee_adapters
            GTest::gtest
            GTest::gtest_main
        )

        add_test(NAME ReorgDetectorTests COMMAND reorg_detector_tests)
    endif()

    # Optional: Add policy system tests
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/PolicyTests.cpp")
        add_executable(policy_tests tests/PolicyTests.cpp)
        target_link_libraries(policy_tests
            PRIVATE
            ailee_adapters
            GTest::gtest
            GTest::gtest_main
        )
        add_test(NAME PolicyTests COMMAND policy_tests)
    endif()

endif()

# ============================================================================
# Installation
# ============================================================================

# Install the binaries
install(TARGETS ailee_node DESTINATION bin)

# Install the Library Headers (So others can build on AILEE)
install(FILES 
    ${AILEE_HEADERS}
    ${POLICY_HEADERS}
    DESTINATION include/ailee
)

# Install default config file
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/config.yaml")
    install(FILES config.yaml DESTINATION etc/ailee)
endif()

# ============================================================================
# Post-Build: Create output directories
# ============================================================================

# Create directories for policy system outputs
add_custom_command(TARGET ailee_node POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E make_directory 
        ${CMAKE_BINARY_DIR}/out
    COMMENT "Creating output directories for metrics"
)

# ============================================================================
# Package Configuration (Output Info)
# ============================================================================

message(STATUS "=============================================================")
message(STATUS "   AILEE Core v${PROJECT_VERSION} Build Configuration        ")
message(STATUS "=============================================================")
message(STATUS "   Build Type:       ${CMAKE_BUILD_TYPE}")
message(STATUS "   C++ Standard:     ${CMAKE_CXX_STANDARD}")
message(STATUS "   Optimization:     ${CMAKE_CXX_FLAGS_RELEASE}")
message(STATUS "-------------------------------------------------------------")
message(STATUS "   OpenSSL:          ${OPENSSL_VERSION}")
message(STATUS "   CURL:             ${CURL_VERSION_STRING}")
message(STATUS "   ZeroMQ:           ${AILEE_ZMQ_AVAILABLE}")
if(AILEE_ZMQ_AVAILABLE)
    if(TARGET cppzmq)
        message(STATUS "     - Provider:     cppzmq CMake target")
    else()
        message(STATUS "     - C headers:    ${ZeroMQ_INCLUDE_DIR}")
        message(STATUS "     - C++ headers:  ${CPPZMQ_INCLUDE_DIR}")
        message(STATUS "     - Library:      ${ZeroMQ_LIBRARY}")
    endif()
endif()
message(STATUS "   JsonCpp:          ${jsoncpp_FOUND}")
message(STATUS "   yaml-cpp:         ${yaml-cpp_FOUND}")
message(STATUS "-------------------------------------------------------------")
message(STATUS "   Core Modules:     TPS Engine, Recovery, Gold Bridge")
message(STATUS "   Network:          Sidechain Bridge, ZMQ Listener")
message(STATUS "   Governance:       DAO, Circuit Breaker")
message(STATUS "   Multi-Chain:      Global Seven (7+ adapters)")
message(STATUS "   AmbientAI:        Mesh Intelligence (Federated)")
message(STATUS "   Policy System:    ${yaml-cpp_FOUND}")
message(STATUS "   Heartbeat Mode:   ${ENABLE_HEARTBEAT}")
message(STATUS "   Web Server:       Enabled (port 8080)")
message(STATUS "   Build Tests:      ${BUILD_TESTS}")
message(STATUS "=============================================================")

# Warnings for missing optional dependencies
if(NOT yaml-cpp_FOUND)
    message(STATUS "")
    message(STATUS "⚠️  WARNING: yaml-cpp not found")
    message(STATUS "    Policy hot-reload system will be disabled")
    message(STATUS "    Install: sudo apt-get install libyaml-cpp-dev")
    message(STATUS "")
endif()

if(NOT AILEE_ZMQ_AVAILABLE)
    message(STATUS "")
    message(STATUS "⚠️  WARNING: ZeroMQ not found")
    message(STATUS "    Event listener disabled; RPC polling remains independent")
    message(STATUS "    Ubuntu 22.04: sudo apt-get install libzmq3-dev")
    message(STATUS "")
endif()

if(BUILD_TESTS)
    add_executable(bitcoin_clock_tests tests/l6/test_bitcoin_clock.cpp src/l6/BitcoinClock.cpp)
    target_include_directories(bitcoin_clock_tests PRIVATE include)
    target_link_libraries(bitcoin_clock_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME BitcoinClockTests COMMAND bitcoin_clock_tests)

    add_executable(replay_buffer_tests tests/l6/test_replay_buffer.cpp src/l6/ReplayBuffer.cpp)
    target_include_directories(replay_buffer_tests PRIVATE include)
    target_link_libraries(replay_buffer_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME ReplayBufferTests COMMAND replay_buffer_tests)

    add_executable(mesh_coherence_engine_tests tests/l6/test_mesh_coherence_engine.cpp src/l6/MeshCoherenceEngine.cpp src/l6/auditor/TemporalAuditor.cpp)
    target_include_directories(mesh_coherence_engine_tests PRIVATE include)
    target_link_libraries(mesh_coherence_engine_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME MeshCoherenceEngineTests COMMAND mesh_coherence_engine_tests)

    add_executable(policy_engine_tests tests/l6/test_policy_engine.cpp src/policy/PolicyEngine.cpp src/l6/MeshCoherenceEngine.cpp src/l6/auditor/TemporalAuditor.cpp src/MeshCoherence.cpp)
    target_include_directories(policy_engine_tests PRIVATE include)
    target_link_libraries(policy_engine_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME PolicyEngineTests COMMAND policy_engine_tests)

    add_executable(v28_hice_tests tests/l6/test_v28_hice_integration.cpp src/simulation/validation/hice_contracts.cpp ${AILEE_CORE_SOURCES})
    target_include_directories(v28_hice_tests PRIVATE include)
    target_link_libraries(v28_hice_tests PRIVATE ailee_adapters ailee_l5_compression GTest::gtest GTest::gtest_main)
    add_test(NAME V28HiceTests COMMAND v28_hice_tests)

    add_executable(test_iao tests/l6/iao/test_intelligence_assisted_orchestrator.cpp src/l6/iao/IntelligenceAssistedOrchestrator.cpp src/l6/auditor/TemporalAuditor.cpp)
    target_include_directories(test_iao PRIVATE include)
    target_link_libraries(test_iao PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME IAOTests COMMAND test_iao)

    add_executable(test_isla_mode tests/l6/isla/test_isla_mode_engine.cpp src/l6/isla/IslaModeEngine.cpp src/l6/isla/IslaMetrics.cpp)
    target_include_directories(test_isla_mode PRIVATE include src)
    target_link_libraries(test_isla_mode PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME IslaModeEngineTests COMMAND test_isla_mode)

    add_executable(heartbeat_tests tests/test_heartbeat_activation.cpp)
    target_include_directories(heartbeat_tests PRIVATE include src)
    target_link_libraries(heartbeat_tests PRIVATE ailee_adapters ailee_l5_compression GTest::gtest GTest::gtest_main)
    add_test(NAME HeartbeatTests COMMAND heartbeat_tests)

    add_executable(dual_clock_tests tests/test_dual_clock.cpp src/rpc/RpcSandboxSimulator.cpp)
    target_include_directories(dual_clock_tests PRIVATE include src)
    target_link_libraries(dual_clock_tests PRIVATE ailee_adapters ailee_l5_compression GTest::gtest GTest::gtest_main)
    add_test(NAME DualClockTests COMMAND dual_clock_tests)

    add_executable(v39_auth_tests tests/test_v39_auth.cpp)
    target_include_directories(v39_auth_tests PRIVATE include src)
    target_link_libraries(v39_auth_tests PRIVATE ailee_adapters ailee_l5_compression GTest::gtest GTest::gtest_main)
    add_test(NAME V39AuthTests COMMAND v39_auth_tests)

    add_executable(v39_independence_tests tests/test_v39_independence.cpp)
    target_include_directories(v39_independence_tests PRIVATE include src)
    target_link_libraries(v39_independence_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME V39IndependenceTests COMMAND v39_independence_tests)

    add_executable(v39_epoch_recovery_tests tests/test_v39_epoch_recovery.cpp)
    target_include_directories(v39_epoch_recovery_tests PRIVATE include src)
    target_link_libraries(v39_epoch_recovery_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME V39EpochRecoveryTests COMMAND v39_epoch_recovery_tests)

    add_executable(v39_laboratory_tests tests/test_v39_laboratory.cpp)
    target_include_directories(v39_laboratory_tests PRIVATE include src)
    target_link_libraries(v39_laboratory_tests PRIVATE ailee_adapters GTest::gtest GTest::gtest_main)
    add_test(NAME V39LaboratoryTests COMMAND v39_laboratory_tests)

    add_executable(fl_coordination_tests tests/test_fl_coordination.cpp)
    target_include_directories(fl_coordination_tests PRIVATE include src)
    target_link_libraries(fl_coordination_tests PRIVATE ailee_adapters OpenSSL::Crypto GTest::gtest GTest::gtest_main)
    add_test(NAME FLCoordinationTests COMMAND fl_coordination_tests)

    if(AILEE_ENABLE_ENERGY)
        add_executable(ailee_energy_tests
            tests/test_energy_runtime.cpp
            tests/test_energy_config.cpp
        )
        target_include_directories(ailee_energy_tests PRIVATE include src)
        target_link_libraries(ailee_energy_tests PRIVATE ailee_energy_lib GTest::gtest GTest::gtest_main)
        add_test(NAME AileeEnergyTests COMMAND ailee_energy_tests)
    endif()
endif()
