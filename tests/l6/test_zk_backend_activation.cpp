#include <gtest/gtest.h>
#include "l6/ZKBackendFactory.h"
#include "l6/ZKMockBackend.h"
#include "l6/Halo2Backend.h"
#include "l6/PlonkBackend.h"
#include "l6/IslaRuntimeOrchestrator.h"
#include "l6/RuntimeEnvironment.h"

using namespace ailee::l6;

TEST(ZKBackendActivationTest, FactoryCreatesMockBackend) {
    ZKBackendConfig config{ZKBackendType::MOCK, "test_circuit", "", "", ""};
    auto backend = make_backend(config);
    EXPECT_NE(dynamic_cast<ZKMockBackend*>(backend.get()), nullptr);
}

TEST(ZKBackendActivationTest, FactoryRejectsUnavailableOrUnknownBackends) {
    RuntimeEnvironment ci;
    ci.is_ci = true;
    for (const auto type : {ZKBackendType::HALO2_NATIVE, ZKBackendType::PLONK_NATIVE,
                            static_cast<ZKBackendType>(99)}) {
        ZKBackendConfig config{type, "test_circuit", "", "", ""};
        EXPECT_TRUE(select_backend_type(ci, config) == type);
        bool unavailable = false;
        try { make_backend(config); }
        catch (const DeterministicBackendException&) { unavailable = true; }
        EXPECT_TRUE(unavailable);
    }
}

TEST(ZKBackendActivationTest, DirectNativeBackendsDoNotAcceptStandInArtifacts) {
    ZKBackendConfig config{ZKBackendType::HALO2_NATIVE, "test_circuit", "", "", ""};
    Halo2Backend halo2;
    PlonkBackend plonk;
    ZKConstraintSet constraints{"constraint_1", 100};
    ZKTranscript transcript{"transcript_1", 10};
    ZKProofArtifact artifact;
    artifact.proof_bytes = std::vector<uint8_t>(32, 42);

    for (auto* backend : {static_cast<IZKProvingBackend*>(&halo2), static_cast<IZKProvingBackend*>(&plonk)}) {
        bool unavailable = false;
        try { backend->generate_proof(config, constraints, transcript); }
        catch (const DeterministicBackendException&) { unavailable = true; }
        EXPECT_TRUE(unavailable);
        EXPECT_FALSE(backend->verify_proof(config, artifact, constraints, transcript));
        EXPECT_FALSE(backend->verify_recursive_proof(config, artifact, constraints, transcript, {}));
    }
}

TEST(ZKBackendActivationTest, IslaThrowsOnInvalidActivationCI) {
    RuntimeEnvironment env;
    env.is_ci = true;
    IslaRuntimeOrchestrator isla(env);

    ZKBackendConfig halo2_config{ZKBackendType::HALO2_NATIVE, "test_circuit", "", "", ""};
    { bool threw_DeterministicBackendException = false; try { isla.attach_backend(halo2_config); } catch(const DeterministicBackendException&) { threw_DeterministicBackendException = true; } EXPECT_TRUE(threw_DeterministicBackendException); }

    ZKBackendConfig plonk_config{ZKBackendType::PLONK_NATIVE, "test_circuit", "", "", ""};
    { bool threw_DeterministicBackendException = false; try { isla.attach_backend(plonk_config); } catch(const DeterministicBackendException&) { threw_DeterministicBackendException = true; } EXPECT_TRUE(threw_DeterministicBackendException); }

    ZKBackendConfig mock_config{ZKBackendType::MOCK, "test_circuit", "", "", ""};
    { bool no_throw = true; try { isla.attach_backend(mock_config); } catch(...) { no_throw = false; } EXPECT_TRUE(no_throw); }
}

TEST(ZKBackendActivationTest, IslaThrowsOnInvalidActivationNonCI) {
    RuntimeEnvironment env;
    env.is_ci = false; // Maps to DEV environment in Semantics
    IslaRuntimeOrchestrator isla(env);

    // MOCK is allowed in DEV
    ZKBackendConfig mock_config{ZKBackendType::MOCK, "test_circuit", "", "", ""};
    { bool no_throw = true; try { isla.attach_backend(mock_config); } catch(...) { no_throw = false; } EXPECT_TRUE(no_throw); }

    ZKBackendConfig halo2_config{ZKBackendType::HALO2_NATIVE, "test_circuit", "", "", ""};
    { bool unavailable = false; try { isla.attach_backend(halo2_config); } catch(const DeterministicBackendException&) { unavailable = true; } EXPECT_TRUE(unavailable); }

    // PLONK is NOT allowed in DEV, only PROD
    ZKBackendConfig plonk_config{ZKBackendType::PLONK_NATIVE, "test_circuit", "", "", ""};
    { bool threw_DeterministicBackendException = false; try { isla.attach_backend(plonk_config); } catch(const DeterministicBackendException&) { threw_DeterministicBackendException = true; } EXPECT_TRUE(threw_DeterministicBackendException); }
}
