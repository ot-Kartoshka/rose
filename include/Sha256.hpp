#pragma once

#include <array>
#include <cstdint>
#include <span>

using Digest = std::array<uint8_t, 32>;

Digest Sha256( std::span<const uint8_t> data );
