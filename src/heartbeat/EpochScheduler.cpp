#include "EpochScheduler.hpp"
#include <limits>
#include <stdexcept>

namespace ailee {
namespace heartbeat {

EpochScheduler::EpochScheduler() : current_epoch_(0), completed_epochs_(0) {}

uint64_t EpochScheduler::get_current_epoch() const {
    return current_epoch_;
}

uint64_t EpochScheduler::get_completed_epochs() const {
    return completed_epochs_;
}

bool EpochScheduler::try_advance_epoch() {
    constexpr uint64_t kMaxEpoch = std::numeric_limits<uint64_t>::max();
    if (current_epoch_ == kMaxEpoch || completed_epochs_ == kMaxEpoch) {
        return false;
    }
    ++current_epoch_;
    ++completed_epochs_;
    return true;
}

void EpochScheduler::advance_epoch() {
    if (!try_advance_epoch()) {
        throw std::overflow_error("EpochScheduler epoch counter overflow at UINT64_MAX");
    }
}

void EpochScheduler::set_state(uint64_t current_epoch, uint64_t completed_epochs) {
    current_epoch_ = current_epoch;
    completed_epochs_ = completed_epochs;
}

} // namespace heartbeat
} // namespace ailee
