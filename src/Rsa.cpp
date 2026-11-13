#include <utility>

#include "NumberUtils.hpp"
#include "Rsa.hpp"
#include "Sha256.hpp"

static const BigInt kFixedExponent( ( 1u << 16 ) + 1 );

BigInt Modulus( const PrivateKey& key ) {

    return key.p * key.q;
}

BigInt EulerPhi( const PrivateKey& key ) {

    return ( key.p - BigInt( 1 ) ) * ( key.q - BigInt( 1 ) );
}

std::expected<PrimePairs, Error> GeneratePrimePairs( size_t bits, BbsGenerator& rng, size_t rounds, bool strong ) {

    PrimePairs result;
    std::array<BigInt, 4> primes;

    for ( size_t i = 0; i < 4; ++i ) {

        while ( true ) {

            auto prime = strong ? GenerateStrongPrime( bits, rng, rounds, &result.logs[i] )
                                : GeneratePrime( bits, rng, rounds, &result.logs[i] );
            if ( !prime ) return std::unexpected( prime.error() );

            if ( i % 2 == 1 && *prime == primes[i - 1] ) {
                result.logs[i] = SearchLog();
                continue;
            }

            primes[i] = *prime;
            break;
        }
    }

    if ( primes[0] * primes[1] > primes[2] * primes[3] ) {
        std::swap( primes[0], primes[2] );
        std::swap( primes[1], primes[3] );
        std::swap( result.logs[0], result.logs[2] );
        std::swap( result.logs[1], result.logs[3] );
    }

    result.p = primes[0];
    result.q = primes[1];
    result.p1 = primes[2];
    result.q1 = primes[3];

    return result;
}

std::expected<KeyPair, Error> GenerateKeyPair( const BigInt& p, const BigInt& q, BbsGenerator& rng,
                                               ExponentMode mode ) {

    if ( p == q || p < BigInt( 3 ) || q < BigInt( 3 ) || p.IsEven() || q.IsEven() ) {
        return std::unexpected( Error::InvalidPrimes );
    }

    const BigInt phi = ( p - BigInt( 1 ) ) * ( q - BigInt( 1 ) );
    BigInt e;

    if ( mode == ExponentMode::Fixed && kFixedExponent < phi && gcd( kFixedExponent, phi ) == BigInt( 1 ) ) {
        e = kFixedExponent;
    } else {
        do {
            e = rng.NextInRange( BigInt( 2 ), phi - BigInt( 1 ) );
        } while ( gcd( e, phi ) != BigInt( 1 ) );
    }

    auto d = mod_inverse( e, phi );
    if ( !d ) return std::unexpected( d.error() );

    return KeyPair{ { p * q, e }, { *d, p, q } };
}

std::expected<BigInt, Error> Encrypt( const BigInt& message, const PublicKey& key ) {

    if ( message >= key.n ) return std::unexpected( Error::OutOfRange );

    return modpow( message, key.e, key.n );
}

std::expected<BigInt, Error> DecryptPlain( const BigInt& cipher, const PrivateKey& key ) {

    const BigInt n = Modulus( key );
    if ( cipher >= n ) return std::unexpected( Error::OutOfRange );

    return modpow( cipher, key.d, n );
}

std::expected<BigInt, Error> Decrypt( const BigInt& cipher, const PrivateKey& key ) {

    const BigInt n = Modulus( key );
    if ( cipher >= n ) return std::unexpected( Error::OutOfRange );

    const BigInt dp = key.d % ( key.p - BigInt( 1 ) );
    const BigInt dq = key.d % ( key.q - BigInt( 1 ) );

    auto qInverse = mod_inverse( key.q, key.p );
    if ( !qInverse ) return std::unexpected( Error::InvalidKey );

    const BigInt m1 = modpow( cipher % key.p, dp, key.p );
    const BigInt m2 = modpow( cipher % key.q, dq, key.q );

    const BigInt diff = ( m1 + key.p - ( m2 % key.p ) ) % key.p;
    const BigInt h = modmul( *qInverse, diff, key.p );

    return m2 + h * key.q;
}

std::expected<BigInt, Error> Sign( const BigInt& message, const PrivateKey& key ) {

    return Decrypt( message, key );
}

bool Verify( const BigInt& message, const BigInt& signature, const PublicKey& key ) {

    if ( message >= key.n || signature >= key.n ) return false;

    return modpow( signature, key.e, key.n ) == message;
}

std::expected<BigInt, Error> SignData( std::span<const uint8_t> data, const PrivateKey& key ) {

    const Digest digest = Sha256( data );

    return Sign( BigInt::FromBytes( digest ) % Modulus( key ), key );
}

bool VerifyData( std::span<const uint8_t> data, const BigInt& signature, const PublicKey& key ) {

    const Digest digest = Sha256( data );

    return Verify( BigInt::FromBytes( digest ) % key.n, signature, key );
}

std::expected<KeyPackage, Error> SendKey( const BigInt& k, const PrivateKey& sender, const PublicKey& receiver ) {

    const BigInt n = Modulus( sender );

    if ( k.IsZero() || k >= n ) return std::unexpected( Error::OutOfRange );
    if ( receiver.n < n ) return std::unexpected( Error::ModulusTooSmall );

    auto signature = Sign( k, sender );
    if ( !signature ) return std::unexpected( signature.error() );

    auto k1 = Encrypt( k, receiver );
    auto s1 = Encrypt( *signature, receiver );

    if ( !k1 ) return std::unexpected( k1.error() );
    if ( !s1 ) return std::unexpected( s1.error() );

    return KeyPackage{ *k1, *s1 };
}

std::expected<BigInt, Error> ReceiveKey( const KeyPackage& package, const PrivateKey& receiver,
                                         const PublicKey& sender ) {

    auto k = Decrypt( package.k1, receiver );
    auto signature = Decrypt( package.s1, receiver );

    if ( !k ) return std::unexpected( k.error() );
    if ( !signature ) return std::unexpected( signature.error() );

    if ( !Verify( *k, *signature, sender ) ) return std::unexpected( Error::SignatureInvalid );

    return *k;
}
