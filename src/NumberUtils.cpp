#include <utility>

#include "NumberUtils.hpp"

BigInt modmul( const BigInt& a, const BigInt& b, const BigInt& mod ) {

    return ( a * b ) % mod;
}

BigInt modpow( const BigInt& base, const BigInt& exp, const BigInt& mod ) {

    if ( mod == BigInt( 1 ) ) return BigInt( 0 );

    const BigInt x = base % mod;
    BigInt y( 1 );

    for ( size_t i = exp.BitLength(); i-- > 0; ) {

        y = modmul( y, y, mod );
        if ( exp.Bit( i ) ) y = modmul( y, x, mod );
    }

    return y;
}

BigInt gcd( BigInt a, BigInt b ) {

    while ( !b.IsZero() ) {
        BigInt r = a % b;
        a = std::move( b );
        b = std::move( r );
    }

    return a;
}

std::expected<BigInt, Error> mod_inverse( const BigInt& a, const BigInt& mod ) {

    if ( mod.IsZero() || mod == BigInt( 1 ) ) return std::unexpected( Error::NoInverse );

    BigInt r0 = mod;
    BigInt r1 = a % mod;
    BigInt t0( 0 );
    BigInt t1( 1 );

    while ( !r1.IsZero() ) {

        BigInt q = r0 / r1;
        BigInt r2 = r0 - q * r1;

        BigInt shift = ( q * t1 ) % mod;
        BigInt t2 = ( t0 + mod - shift ) % mod;

        r0 = std::move( r1 );
        r1 = std::move( r2 );
        t0 = std::move( t1 );
        t1 = std::move( t2 );
    }

    if ( r0 != BigInt( 1 ) ) return std::unexpected( Error::NoInverse );
    return t0;
}

int jacobi_symbol( BigInt a, BigInt n ) {

    if ( n == BigInt( 1 ) ) return 1;

    a = a % n;
    int result = 1;

    while ( !a.IsZero() ) {

        while ( a.IsEven() ) {
            a >>= 1;
            const uint32_t r8 = n.ModSmall( 8 );
            if ( r8 == 3 || r8 == 5 ) result = -result;
        }

        std::swap( a, n );

        if ( a.ModSmall( 4 ) == 3 && n.ModSmall( 4 ) == 3 ) result = -result;
        a = a % n;
    }

    return ( n == BigInt( 1 ) ) ? result : 0;
}
