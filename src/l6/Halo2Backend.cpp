#include "l6/Halo2Backend.h"
#include "l6/Exceptions.h"

namespace ailee::l6 {

ZKProofArtifact Halo2Backend::generate_proof(
    const ZKBackendConfig&, const ZKConstraintSet&, const ZKTranscript&
) {
    throw DeterministicBackendException("Native Halo2 proof generation is unavailable");
}

bool Halo2Backend::verify_proof(
    const ZKBackendConfig&, const ZKProofArtifact&, const ZKConstraintSet&, const ZKTranscript&
) {
    return false;
}

ZKProofArtifact Halo2Backend::generate_recursive_proof(
    const ZKBackendConfig&, const ZKConstraintSet&, const ZKTranscript&, const ZKRecursionBundle&
) {
    throw DeterministicBackendException("Native Halo2 recursive proof generation is unavailable");
}

bool Halo2Backend::verify_recursive_proof(
    const ZKBackendConfig&, const ZKProofArtifact&, const ZKConstraintSet&,
    const ZKTranscript&, const ZKRecursionBundle&
) {
    return false;
}

} // namespace ailee::l6
