#include <random>
#include <vector>

#include "NumberUtils.hpp"
#include "Random.hpp"

static constexpr const char* kP = "D5BBB96D30086EC484EBA3D7F9CAEB07";
static constexpr const char* kQ = "425D2B9BFDB25B9CF6C416CC6E37B59C1F";

BbsGenerator::BbsGenerator() {

    modulus = BigInt::FromHex( kP ).value() * BigInt::FromHex( kQ ).value();

    std::random_device rd;
    Seed( [&rd] { return ( static_cast<uint64_t>( rd() ) << 32 ) | rd(); } );
}

BbsGenerator::BbsGenerator( uint64_t seed ) {

    modulus = BigInt::FromHex( kP ).value() * BigInt::FromHex( kQ ).value();

    std::mt19937_64 gen( seed );
    Seed( [&gen] { return gen(); } );
}

void BbsGenerator::Seed( const std::function<uint64_t()>& next64 ) {

    const size_t words = ( modulus.BitLength() + 63 ) / 64;

    do {
        BigInt candidate;

        for ( size_t i = 0; i < words; ++i ) {
            candidate += BigInt( next64() ) << ( 64 * i );
        }

        state = candidate % modulus;
    } while ( state < BigInt( 2 ) || gcd( state, modulus ) != BigInt( 1 ) );
}

uint8_t BbsGenerator::NextByte() {

    state = modmul( state, state, modulus );
    return static_cast<uint8_t>( state.Low64() & 0xFF );
}

BigInt BbsGenerator::NextBits( size_t bits ) {

    if ( bits == 0 ) return BigInt();

    const size_t count = ( bits + 7 ) / 8;
    std::vector<uint8_t> raw( count );

    for ( auto& byte : raw )
        byte = NextByte();

    return BigInt::FromBytes( raw ) >> ( count * 8 - bits );
}

BigInt BbsGenerator::NextInRange( const BigInt& low, const BigInt& high ) {

    const BigInt width = high - low;
    const size_t bits = width.BitLength();

    while ( true ) {
        BigInt x = NextBits( bits );
        if ( x <= width ) return low + x;
    }
}
