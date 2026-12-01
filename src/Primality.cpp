#include <algorithm>
#include <array>
#include <string>

#include "NumberUtils.hpp"
#include "Primality.hpp"

namespace {

constexpr uint32_t kTrialLimit = 1000;
constexpr size_t kTableLimbs = 40;
constexpr size_t kMaxAttempts = 100000;

struct PascalTable {

    std::vector<uint32_t> primes;
    std::vector<std::vector<uint32_t>> residues;

    PascalTable() {

        std::vector<bool> composite( kTrialLimit + 1, false );

        for ( uint32_t i = 2; i <= kTrialLimit; ++i ) {

            if ( composite[i] ) continue;

            primes.push_back( i );
            for ( uint32_t j = i * i; j <= kTrialLimit; j += i )
                composite[j] = true;
        }

        for ( uint32_t m : primes ) {

            const uint64_t baseMod = ( 1ull << 32 ) % m;
            std::vector<uint32_t> r( kTableLimbs );
            r[0] = 1 % m;

            for ( size_t i = 1; i < kTableLimbs; ++i ) {
                r[i] = static_cast<uint32_t>( r[i - 1] * baseMod % m );
            }

            residues.push_back( std::move( r ) );
        }
    }
};

const PascalTable& GetTable() {

    static const PascalTable table;
    return table;
}

}

uint32_t TrialDivisionPascal( const BigInt& n ) {

    const PascalTable& table = GetTable();

    for ( size_t k = 0; k < table.primes.size(); ++k ) {

        const uint32_t m = table.primes[k];
        uint32_t residue = 0;

        if ( n.LimbCount() <= kTableLimbs ) {

            uint64_t sum = 0;
            for ( size_t i = 0; i < n.LimbCount(); ++i ) {
                sum += static_cast<uint64_t>( n.Limb( i ) ) * table.residues[k][i];
            }
            residue = static_cast<uint32_t>( sum % m );
        } else {
            residue = n.ModSmall( m );
        }

        if ( residue == 0 && n != BigInt( m ) ) return m;
    }

    return 0;
}

static BigInt RandomBase( const BigInt& n, BbsGenerator& rng ) {

    return rng.NextInRange( BigInt( 2 ), n - BigInt( 2 ) );
}

static int SmallCases( const BigInt& n ) {

    if ( n < BigInt( 2 ) ) return 0;
    if ( n == BigInt( 2 ) || n == BigInt( 3 ) ) return 1;
    if ( n.IsEven() ) return 0;
    if ( n == BigInt( 5 ) ) return 1;

    return 2;
}

bool FermatTest( const BigInt& n, size_t rounds, BbsGenerator& rng ) {

    if ( const int small = SmallCases( n ); small != 2 ) return small == 1;

    for ( size_t i = 0; i < rounds; ++i ) {

        const BigInt x = RandomBase( n, rng );

        if ( gcd( x, n ) != BigInt( 1 ) ) return false;
        if ( modpow( x, n - BigInt( 1 ), n ) != BigInt( 1 ) ) return false;
    }

    return true;
}

bool SolovayStrassenTest( const BigInt& n, size_t rounds, BbsGenerator& rng ) {

    if ( const int small = SmallCases( n ); small != 2 ) return small == 1;

    const BigInt half = ( n - BigInt( 1 ) ) >> 1;

    for ( size_t i = 0; i < rounds; ++i ) {

        const BigInt x = RandomBase( n, rng );

        if ( gcd( x, n ) != BigInt( 1 ) ) return false;

        const int jacobi = jacobi_symbol( x, n );
        const BigInt expected = ( jacobi == 1 ) ? BigInt( 1 ) : n - BigInt( 1 );

        if ( modpow( x, half, n ) != expected ) return false;
    }

    return true;
}

static bool StrongPseudoprime( const BigInt& n, const BigInt& x, const BigInt& d, size_t s ) {

    const BigInt minusOne = n - BigInt( 1 );
    BigInt y = modpow( x, d, n );

    if ( y == BigInt( 1 ) || y == minusOne ) return true;

    for ( size_t r = 1; r < s; ++r ) {

        y = modmul( y, y, n );

        if ( y == minusOne ) return true;
        if ( y == BigInt( 1 ) ) return false;
    }

    return false;
}

bool MillerRabinTest( const BigInt& n, size_t rounds, BbsGenerator& rng, size_t* failedRound ) {

    if ( const int small = SmallCases( n ); small != 2 ) return small == 1;

    BigInt d = n - BigInt( 1 );
    size_t s = 0;

    while ( d.IsEven() ) {
        d >>= 1;
        ++s;
    }

    for ( size_t i = 0; i < rounds; ++i ) {

        const BigInt x = RandomBase( n, rng );

        if ( gcd( x, n ) != BigInt( 1 ) || !StrongPseudoprime( n, x, d, s ) ) {
            if ( failedRound ) *failedRound = i + 1;
            return false;
        }
    }

    return true;
}

bool IsProbablePrime( const BigInt& n, size_t rounds, BbsGenerator& rng ) {

    if ( TrialDivisionPascal( n ) != 0 ) return false;
    return MillerRabinTest( n, rounds, rng );
}

static bool CheckCandidate( const BigInt& n, size_t rounds, BbsGenerator& rng, SearchLog* log ) {

    if ( log ) ++log->tested;

    const std::string prefix = ( log && !log->stage.empty() ) ? log->stage + ": " : "";

    if ( const uint32_t divisor = TrialDivisionPascal( n ); divisor != 0 ) {
        if ( log ) {
            ++log->byTrialDivision;
            log->rejected.push_back( { n, prefix + "ділиться на " + std::to_string( divisor ) } );
        }
        return false;
    }

    size_t failed = 0;

    if ( !MillerRabinTest( n, rounds, rng, &failed ) ) {
        if ( log ) {
            ++log->byMillerRabin;
            log->rejected.push_back( { n, prefix + "Міллер-Рабін, раунд " + std::to_string( failed ) } );
        }
        return false;
    }

    return true;
}

std::expected<BigInt, Error> GeneratePrimeInInterval( const BigInt& low, const BigInt& high, BbsGenerator& rng,
                                                      size_t rounds, SearchLog* log ) {

    if ( high < low ) return std::unexpected( Error::InvalidInterval );
    if ( high < BigInt( 2 ) ) return std::unexpected( Error::InvalidInterval );
    if ( high < low || high < BigInt( 3 ) ) return std::unexpected( Error::InvalidInterval );

    for ( size_t attempt = 0; attempt < kMaxAttempts; ++attempt ) {

        const BigInt x = rng.NextInRange( low, high );
        BigInt m = x.IsOdd() ? x : x + BigInt( 1 );

        for ( ; m <= high; m += BigInt( 2 ) ) {
            if ( CheckCandidate( m, rounds, rng, log ) ) return m;
        }
    }

    return std::unexpected( Error::PrimeNotFound );
}

std::expected<BigInt, Error> GeneratePrime( size_t bits, BbsGenerator& rng, size_t rounds, SearchLog* log ) {

    if ( bits < 2 ) return std::unexpected( Error::InvalidBitLength );

    const BigInt low = BigInt( 1 ) << ( bits - 1 );
    const BigInt high = ( BigInt( 1 ) << bits ) - BigInt( 1 );

    return GeneratePrimeInInterval( low, high, rng, rounds, log );
}

std::expected<BigInt, Error> GenerateStrongPrime( size_t bits, BbsGenerator& rng, size_t rounds, SearchLog* log ) {

    if ( bits < 32 ) return std::unexpected( Error::InvalidBitLength );

    const BigInt low = BigInt( 1 ) << ( bits - 1 );
    const BigInt high = ( BigInt( 1 ) << bits ) - BigInt( 1 );

    for ( size_t attempt = 0; attempt < kMaxAttempts; ++attempt ) {

        if ( log ) log->stage = "p'";

        const auto primeBase = GeneratePrime( bits - 16, rng, rounds, log );
        if ( !primeBase ) return std::unexpected( primeBase.error() );

        if ( log ) log->stage = "p";

        const BigInt step = *primeBase << 1;

        const BigInt iMin = ( low - BigInt( 1 ) ) / step + BigInt( 1 );
        const BigInt iMax = ( high - BigInt( 1 ) ) / step;

        if ( iMin > iMax ) continue;

        for ( size_t tries = 0; tries < 20; ++tries ) {

            BigInt p = step * rng.NextInRange( iMin, iMax ) + BigInt( 1 );

            for ( ; p <= high; p += step ) {
                if ( CheckCandidate( p, rounds, rng, log ) ) {
                    if ( log ) log->stage.clear();
                    return p;
                }
            }
        }
    }

    return std::unexpected( Error::PrimeNotFound );
}
