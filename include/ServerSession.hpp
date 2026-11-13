#pragma once

#include <cstddef>
#include <string>
#include <string_view>

#include "Random.hpp"

struct ServerOptions {

    std::string keysDir = "keys";
    std::size_t bits = 256;
    std::size_t rounds = 30;
    bool strongPrimes = true;
};

std::string NormalizeHex( std::string_view text );

bool SameNumber( std::string_view a, std::string_view b );

bool IsTrue( std::string_view answer );

int RunServerSession( const ServerOptions& options, BbsGenerator& rng );
