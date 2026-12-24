#pragma once

// Compatibility include path. This must remain the same type as the public
// epoch model: duplicate vector/array layouts violate the C++ ODR and corrupt
// the commitment serializer when linked across translation units.
#include "../../include/ambient_ai_epoch.hpp"
