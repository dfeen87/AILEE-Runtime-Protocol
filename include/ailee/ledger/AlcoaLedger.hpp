#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace ailee::ledger {

struct AlcoaEntry {
    // Attributable
    std::string operator_id;
    std::string system_id;
    std::string operator_signature;

    // Legible
    std::string human_readable_summary;
    std::string regime_label;
    std::string compartment_label;

    // Contemporaneous
    uint64_t timestamp_utc{0};
    uint64_t epoch_id{0};
    std::string epoch_hash;

    // Original
    std::string entry_id;
    std::string parent_entry_id;
    std::string source_system;

    // Accurate
    std::string posture_regime_id;
    double posture_score{0.0};
    std::string zk_recursion_root;
    double temporal_coherence_index{0.0};
    double signal_energy{0.0};
    double coherence_score{0.0};

    // Context-bound governance provenance (Phase 39C/39E)
    std::string policy_version;
    std::string policy_digest;
    std::string envelope_digest;
    std::string runtime_network_id;
    std::string transition_context;
    bool qualified_authorization{false};
    uint32_t distinct_verified_signers{0};
};

class AlcoaLedger {
public:
    AlcoaLedger() = default;

    std::string record_entry(AlcoaEntry entry);
    bool verify_entry(const std::string& entry_id) const;
    bool verify_chain() const;
    const std::vector<AlcoaEntry>& entries() const { return ledger_entries_; }
    AlcoaEntry get_latest_entry() const;
    size_t size() const { return ledger_entries_.size(); }

    /// Verifies hash & parent linkage across every restored entry before replacing ledger state.
    bool restore_verified_entries(std::vector<AlcoaEntry> entries, std::string* err = nullptr);

    static std::string compute_entry_hash(const AlcoaEntry& entry);

protected:
    std::vector<AlcoaEntry> ledger_entries_;
};

} // namespace ailee::ledger
