#pragma once

#include <cstdint>
#include <functional>

#include "BigInt.hpp"

class BbsGenerator {

  public:
    BbsGenerator();
    explicit BbsGenerator( uint64_t seed );

    uint8_t NextByte();

    BigInt NextBits( size_t bits );

    BigInt NextInRange( const BigInt& low, const BigInt& high );

  private:
    BigInt modulus;
    BigInt state;

    void Seed( const std::function<uint64_t()>& next64 );
};
