#include "l6/ZKBackendFactory.h"
#include "l6/Exceptions.h"
#include "l6/ZKMockBackend.h"
#include "Logging.h"

namespace ailee::l6 {

std::unique_ptr<IZKProvingBackend> make_backend(const ZKBackendConfig& config) {
    if (config.type != ZKBackendType::MOCK) {
        throw DeterministicBackendException("Requested ZK backend is unavailable");
    }
    auto logger = ailee::log::getLogger("L6");
    LOG_INFO(logger, "ZK backend: MOCK (qualification only)");
    return std::make_unique<ZKMockBackend>();
}

} // namespace ailee::l6
