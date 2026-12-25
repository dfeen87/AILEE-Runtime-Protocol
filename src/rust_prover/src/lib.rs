// ABI compatibility for the proof and network FFI. These operations are unavailable.

use std::ffi::c_char;
use std::os::raw::c_int;
use std::ptr;

const INVALID_ARGUMENT: c_int = -1;
const UNAVAILABLE: c_int = -2;

#[repr(C)]
pub struct Halo2ProofOutput {
    pub commitment_ptr: *const u8,
    pub commitment_len: usize,
    pub proof_ptr: *const u8,
    pub proof_len: usize,
}

/// Clears the output slot and reports the absence of a proof backend.
///
/// # Safety
/// A non-null output pointer must point to a writable pointer slot.
#[no_mangle]
pub unsafe extern "C" fn generate_halo2_proof_ffi(
    task_id: *const c_char,
    computation_hash: *const c_char,
    out_proof: *mut *mut Halo2ProofOutput,
) -> c_int {
    if out_proof.is_null() {
        return INVALID_ARGUMENT;
    }
    unsafe { *out_proof = ptr::null_mut() };
    if task_id.is_null() || computation_hash.is_null() {
        return INVALID_ARGUMENT;
    }
    UNAVAILABLE
}

#[no_mangle]
pub extern "C" fn verify_halo2_proof_ffi(
    proof_data: *const u8,
    proof_len: usize,
    computation_hash: *const c_char,
) -> c_int {
    if proof_data.is_null() || proof_len == 0 || computation_hash.is_null() {
        return INVALID_ARGUMENT;
    }
    UNAVAILABLE
}

#[no_mangle]
pub extern "C" fn free_halo2_proof_ffi(_proof_ptr: *mut Halo2ProofOutput) {
    // This FFI does not allocate proof output.
}

#[no_mangle]
pub extern "C" fn init_network_ffi() -> c_int {
    -1
}

#[no_mangle]
pub extern "C" fn broadcast_message_ffi(
    _topic: *const c_char,
    _payload: *const u8,
    _payload_len: usize,
) -> c_int {
    -1
}

#[no_mangle]
pub extern "C" fn subscribe_topic_ffi(_topic: *const c_char) -> c_int {
    -1
}
