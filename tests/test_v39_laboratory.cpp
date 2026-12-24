#include "ailee/independence/IndependenceOracle.hpp"
#include "ailee/protocol/EpochLifecycleManager.hpp"
#include <gtest/gtest.h>
#include <vector>

TEST(V39LaboratoryTest, BoundedExhaustiveQuorumOracleAndCutEquivalence) {
    using namespace ailee::independence;
    size_t grid = 0;
    for (size_t n = 1; n <= 7; ++n) {
        for (size_t c = 0; c <= 2; ++c) {
            for (size_t f = 0; f <= 2; ++f) {
                ++grid;
                bool exists_q = false;
                for (size_t q = 1; q <= n; ++q) {
                    if (c < q && q + c + f <= n && n + c < 2 * q) {
                        exists_q = true;
                        break;
                    }
                }
                EXPECT_EQ(exists_q, (3 * c + 2 * f < n));
            }
        }
    }
    EXPECT_EQ(grid, 63u);

    TrustDependencyHypergraph g;
    g.add_root({"shared_cloud", TrustStratum::INFRASTRUCTURE});
    std::vector<std::string> sids;
    for (int i = 0; i < 5; ++i) {
        g.add_root({"k" + std::to_string(i), TrustStratum::KEY_STORE});
        const auto sid = "s" + std::to_string(i);
        g.add_component({sid, "VALIDATOR", "ALG_" + std::to_string(i), {"k" + std::to_string(i), "shared_cloud"}});
        sids.push_back(sid);
    }
    const auto res = IndependenceOracle::solve_and_cross_check(
        g, IndependenceOracle::build_threshold_target_family("q3_of_5", sids, 3)
    );
    EXPECT_TRUE(res.oracle_agreement);
    EXPECT_EQ(res.min_cut, 1u);
}
