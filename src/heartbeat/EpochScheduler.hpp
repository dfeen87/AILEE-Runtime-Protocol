#ifndef AILEE_HEARTBEAT_EPOCH_SCHEDULER_HPP
#define AILEE_HEARTBEAT_EPOCH_SCHEDULER_HPP

#include <cstdint>

namespace ailee {
namespace heartbeat {

class EpochScheduler {
public:
    EpochScheduler();

    uint64_t get_current_epoch() const;
    uint64_t get_completed_epochs() const;

    // Overflow-safe epoch advancement. Throws std::overflow_error on UINT64_MAX.
    void advance_epoch();

    // Non-throwing overflow-safe epoch advancement.
    [[nodiscard]] bool try_advance_epoch();

    // Restore persisted epoch counters (for deterministic restart).
    void set_state(uint64_t current_epoch, uint64_t completed_epochs);

private:
    uint64_t current_epoch_;
    uint64_t completed_epochs_;
};

} // namespace heartbeat
} // namespace ailee

#endif // AILEE_HEARTBEAT_EPOCH_SCHEDULER_HPP
