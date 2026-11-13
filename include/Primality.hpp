#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Random.hpp"

struct SearchLog {

    struct Rejected {
        BigInt value;
        std::string reason;
    };

    std::vector<Rejected> rejected;
    std::string stage;
    size_t tested = 0;
    size_t byTrialDivision = 0;
    size_t byMillerRabin = 0;
};

uint32_t TrialDivisionPascal( const BigInt& n );

bool FermatTest( const BigInt& n, size_t rounds, BbsGenerator& rng );
bool SolovayStrassenTest( const BigInt& n, size_t rounds, BbsGenerator& rng );
bool MillerRabinTest( const BigInt& n, size_t rounds, BbsGenerator& rng, size_t* failedRound = nullptr );

bool IsProbablePrime( const BigInt& n, size_t rounds, BbsGenerator& rng );

std::expected<BigInt, Error> GeneratePrimeInInterval( const BigInt& low, const BigInt& high, BbsGenerator& rng,
                                                      size_t rounds, SearchLog* log = nullptr );

std::expected<BigInt, Error> GeneratePrime( size_t bits, BbsGenerator& rng, size_t rounds, SearchLog* log = nullptr );

std::expected<BigInt, Error> GenerateStrongPrime( size_t bits, BbsGenerator& rng, size_t rounds,
                                                  SearchLog* log = nullptr );
