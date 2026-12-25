#include "l6/PlonkBackend.h"
#include "l6/Exceptions.h"

namespace ailee::l6 {

ZKProofArtifact PlonkBackend::generate_proof(
    const ZKBackendConfig&, const ZKConstraintSet&, const ZKTranscript&
) {
    throw DeterministicBackendException("Native PLONK proof generation is unavailable");
}

bool PlonkBackend::verify_proof(
    const ZKBackendConfig&, const ZKProofArtifact&, const ZKConstraintSet&, const ZKTranscript&
) {
    return false;
}

ZKProofArtifact PlonkBackend::generate_recursive_proof(
    const ZKBackendConfig&, const ZKConstraintSet&, const ZKTranscript&, const ZKRecursionBundle&
) {
    throw DeterministicBackendException("Native PLONK recursive proof generation is unavailable");
}

bool PlonkBackend::verify_recursive_proof(
    const ZKBackendConfig&, const ZKProofArtifact&, const ZKConstraintSet&,
    const ZKTranscript&, const ZKRecursionBundle&
) {
    return false;
}

} // namespace ailee::l6
