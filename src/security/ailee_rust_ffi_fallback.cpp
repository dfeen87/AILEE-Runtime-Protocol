// C++ ABI compatibility for builds without the Rust FFI archive.
#include "ailee_rust_ffi.h"

extern "C" {

int generate_halo2_proof_ffi(const char* task_id, const char* computation_hash, Halo2ProofOutput** out_proof) {
    if (!out_proof) return AILEE_HALO2_INVALID_ARGUMENT;
    *out_proof = nullptr;
    if (!task_id || !computation_hash) return AILEE_HALO2_INVALID_ARGUMENT;
    return AILEE_HALO2_UNAVAILABLE;
}

int verify_halo2_proof_ffi(const unsigned char* proof_data, size_t proof_len, const char* computation_hash) {
    if (!proof_data || proof_len == 0 || !computation_hash) return AILEE_HALO2_INVALID_ARGUMENT;
    return AILEE_HALO2_UNAVAILABLE;
}

void free_halo2_proof_ffi(Halo2ProofOutput* /*proof_ptr*/) {
    // This FFI does not allocate proof output.
}

int init_network_ffi() {
    return -1;
}

int broadcast_message_ffi(const char* /*topic*/, const unsigned char* /*payload*/, size_t /*payload_len*/) {
    return -1;
}

int subscribe_topic_ffi(const char* /*topic*/) {
    return -1;
}

}
