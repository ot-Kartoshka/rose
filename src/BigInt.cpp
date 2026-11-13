#include <algorithm>
#include <bit>
#include <cassert>

#include "BigInt.hpp"

static std::string_view trim( std::string_view s ) {

    while ( !s.empty() && ( s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n' ) )
        s.remove_prefix( 1 );
    while ( !s.empty() && ( s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n' ) )
        s.remove_suffix( 1 );

    return s;
}

static bool has_prefix( std::string_view s, char letter ) {

    return s.size() >= 2 && s[0] == '0' && ( s[1] == letter || s[1] == letter - 32 );
}

BigInt::BigInt( uint64_t value ) {

    if ( value != 0 ) {
        limbs.push_back( static_cast<uint32_t>( value ) );
        if ( value >> 32 ) limbs.push_back( static_cast<uint32_t>( value >> 32 ) );
    }
}

void BigInt::Trim() noexcept {

    while ( !limbs.empty() && limbs.back() == 0 )
        limbs.pop_back();
}

void BigInt::MulAddSmall( uint32_t mul, uint32_t add ) {

    uint64_t carry = add;

    for ( auto& limb : limbs ) {
        uint64_t cur = static_cast<uint64_t>( limb ) * mul + carry;
        limb = static_cast<uint32_t>( cur );
        carry = cur >> 32;
    }

    if ( carry ) limbs.push_back( static_cast<uint32_t>( carry ) );
}

uint32_t BigInt::DivModSmall( uint32_t d ) noexcept {

    uint64_t rest = 0;

    for ( size_t i = limbs.size(); i-- > 0; ) {
        uint64_t cur = ( rest << 32 ) | limbs[i];
        limbs[i] = static_cast<uint32_t>( cur / d );
        rest = cur % d;
    }

    Trim();
    return static_cast<uint32_t>( rest );
}

std::expected<BigInt, Error> BigInt::FromHex( std::string_view text ) {

    text = trim( text );
    if ( has_prefix( text, 'x' ) ) text.remove_prefix( 2 );
    if ( text.empty() ) return std::unexpected( Error::InvalidInput );

    BigInt result;
    result.limbs.assign( ( text.size() + 7 ) / 8, 0 );

    for ( size_t i = 0; i < text.size(); ++i ) {

        char c = text[text.size() - 1 - i];
        uint32_t digit = 0;

        if ( c >= '0' && c <= '9' )
            digit = c - '0';
        else if ( c >= 'a' && c <= 'f' )
            digit = c - 'a' + 10;
        else if ( c >= 'A' && c <= 'F' )
            digit = c - 'A' + 10;
        else
            return std::unexpected( Error::NotANumber );

        result.limbs[i / 8] |= digit << ( 4 * ( i % 8 ) );
    }

    result.Trim();
    return result;
}

std::expected<BigInt, Error> BigInt::Parse( std::string_view text ) {

    text = trim( text );
    if ( text.empty() ) return std::unexpected( Error::InvalidInput );

    if ( has_prefix( text, 'x' ) ) return FromHex( text );

    uint32_t base = 10;

    if ( has_prefix( text, 'b' ) ) {
        base = 2;
        text.remove_prefix( 2 );
    }

    if ( text.empty() ) return std::unexpected( Error::ParseError );

    BigInt result;

    for ( char c : text ) {

        if ( c < '0' || c >= static_cast<char>( '0' + base ) ) return std::unexpected( Error::NotANumber );
        result.MulAddSmall( base, static_cast<uint32_t>( c - '0' ) );
    }

    return result;
}

BigInt BigInt::FromBytes( std::span<const uint8_t> bytes ) {

    BigInt result;
    result.limbs.assign( ( bytes.size() + 3 ) / 4, 0 );

    for ( size_t j = 0; j < bytes.size(); ++j ) {
        result.limbs[j / 4] |= static_cast<uint32_t>( bytes[bytes.size() - 1 - j] ) << ( 8 * ( j % 4 ) );
    }

    result.Trim();
    return result;
}

std::string BigInt::ToHex() const {

    if ( IsZero() ) return "0";

    static const char digits[] = "0123456789ABCDEF";
    std::string out;

    for ( size_t i = limbs.size(); i-- > 0; ) {
        for ( int shift = 28; shift >= 0; shift -= 4 ) {
            out.push_back( digits[( limbs[i] >> shift ) & 0xF] );
        }
    }

    return out.substr( out.find_first_not_of( '0' ) );
}

std::string BigInt::ToDec() const {

    if ( IsZero() ) return "0";

    BigInt rest = *this;
    std::vector<uint32_t> chunks;

    while ( !rest.IsZero() ) {
        chunks.push_back( rest.DivModSmall( 1'000'000'000u ) );
    }

    std::string out = std::to_string( chunks.back() );

    for ( size_t i = chunks.size() - 1; i-- > 0; ) {
        std::string part = std::to_string( chunks[i] );
        out += std::string( 9 - part.size(), '0' ) + part;
    }

    return out;
}

size_t BigInt::BitLength() const noexcept {

    if ( limbs.empty() ) return 0;
    return ( limbs.size() - 1 ) * 32 + ( 32 - std::countl_zero( limbs.back() ) );
}

bool BigInt::Bit( size_t index ) const noexcept {

    if ( index / 32 >= limbs.size() ) return false;
    return ( limbs[index / 32] >> ( index % 32 ) ) & 1u;
}

void BigInt::SetBit( size_t index ) {

    if ( index / 32 >= limbs.size() ) limbs.resize( index / 32 + 1, 0 );
    limbs[index / 32] |= 1u << ( index % 32 );
}

uint64_t BigInt::Low64() const noexcept {

    uint64_t result = 0;

    if ( limbs.size() > 0 ) result = limbs[0];
    if ( limbs.size() > 1 ) result |= static_cast<uint64_t>( limbs[1] ) << 32;

    return result;
}

uint32_t BigInt::ModSmall( uint32_t m ) const noexcept {

    uint64_t rest = 0;

    for ( size_t i = limbs.size(); i-- > 0; ) {
        rest = ( ( rest << 32 ) | limbs[i] ) % m;
    }

    return static_cast<uint32_t>( rest );
}

BigInt& BigInt::operator+=( const BigInt& rhs ) {

    if ( limbs.size() < rhs.limbs.size() ) limbs.resize( rhs.limbs.size(), 0 );

    uint64_t carry = 0;

    for ( size_t i = 0; i < limbs.size(); ++i ) {

        if ( i >= rhs.limbs.size() && carry == 0 ) break;

        uint64_t sum = carry + limbs[i];
        if ( i < rhs.limbs.size() ) sum += rhs.limbs[i];

        limbs[i] = static_cast<uint32_t>( sum );
        carry = sum >> 32;
    }

    if ( carry ) limbs.push_back( static_cast<uint32_t>( carry ) );
    return *this;
}

BigInt& BigInt::operator-=( const BigInt& rhs ) {

    assert( *this >= rhs );

    int64_t borrow = 0;

    for ( size_t i = 0; i < limbs.size(); ++i ) {

        if ( i >= rhs.limbs.size() && borrow == 0 ) break;

        int64_t diff = static_cast<int64_t>( limbs[i] ) - borrow;
        if ( i < rhs.limbs.size() ) diff -= rhs.limbs[i];

        if ( diff < 0 ) {
            diff += ( 1ll << 32 );
            borrow = 1;
        } else
            borrow = 0;

        limbs[i] = static_cast<uint32_t>( diff );
    }

    Trim();
    return *this;
}

BigInt& BigInt::operator<<=( size_t bits ) {

    if ( IsZero() || bits == 0 ) return *this;

    const size_t whole = bits / 32;
    const unsigned part = bits % 32;

    limbs.insert( limbs.begin(), whole, 0 );

    if ( part ) {

        uint32_t carry = 0;

        for ( auto& limb : limbs ) {
            uint32_t next = limb >> ( 32 - part );
            limb = ( limb << part ) | carry;
            carry = next;
        }

        if ( carry ) limbs.push_back( carry );
    }

    return *this;
}

BigInt& BigInt::operator>>=( size_t bits ) {

    const size_t whole = bits / 32;
    const unsigned part = bits % 32;

    if ( whole >= limbs.size() ) {
        limbs.clear();
        return *this;
    }

    limbs.erase( limbs.begin(), limbs.begin() + whole );

    if ( part ) {
        for ( size_t i = 0; i < limbs.size(); ++i ) {
            uint32_t upper = ( i + 1 < limbs.size() ) ? limbs[i + 1] << ( 32 - part ) : 0;
            limbs[i] = ( limbs[i] >> part ) | upper;
        }
    }

    Trim();
    return *this;
}

BigInt operator*( const BigInt& lhs, const BigInt& rhs ) {

    if ( lhs.IsZero() || rhs.IsZero() ) return BigInt();

    BigInt result;
    result.limbs.assign( lhs.limbs.size() + rhs.limbs.size(), 0 );

    for ( size_t i = 0; i < lhs.limbs.size(); ++i ) {

        uint64_t carry = 0;

        for ( size_t j = 0; j < rhs.limbs.size(); ++j ) {
            uint64_t cur = static_cast<uint64_t>( lhs.limbs[i] ) * rhs.limbs[j] + result.limbs[i + j] + carry;
            result.limbs[i + j] = static_cast<uint32_t>( cur );
            carry = cur >> 32;
        }

        result.limbs[i + rhs.limbs.size()] = static_cast<uint32_t>( carry );
    }

    result.Trim();
    return result;
}

BigInt operator/( const BigInt& lhs, const BigInt& rhs ) {

    BigInt quotient, remainder;
    BigInt::DivMod( lhs, rhs, quotient, remainder );

    return quotient;
}

BigInt operator%( const BigInt& lhs, const BigInt& rhs ) {

    BigInt quotient, remainder;
    BigInt::DivMod( lhs, rhs, quotient, remainder );

    return remainder;
}

std::strong_ordering operator<=>( const BigInt& lhs, const BigInt& rhs ) noexcept {

    if ( lhs.limbs.size() != rhs.limbs.size() ) return lhs.limbs.size() <=> rhs.limbs.size();

    for ( size_t i = lhs.limbs.size(); i-- > 0; ) {
        if ( lhs.limbs[i] != rhs.limbs[i] ) return lhs.limbs[i] <=> rhs.limbs[i];
    }

    return std::strong_ordering::equal;
}

void BigInt::DivMod( const BigInt& a, const BigInt& b, BigInt& quotient, BigInt& remainder ) {

    assert( !b.IsZero() );

    if ( a < b ) {
        BigInt rest = a;
        quotient = BigInt();
        remainder = std::move( rest );
        return;
    }

    if ( b.limbs.size() == 1 ) {
        BigInt whole = a;
        uint32_t rest = whole.DivModSmall( b.limbs[0] );
        quotient = std::move( whole );
        remainder = BigInt( rest );
        return;
    }

    const int shift = std::countl_zero( b.limbs.back() );
    const BigInt v = b << shift;
    BigInt u = a << shift;

    const size_t n = v.limbs.size();
    const size_t m = a.limbs.size() - n;
    const uint64_t base = 1ull << 32;

    u.limbs.resize( a.limbs.size() + 1, 0 );
    std::vector<uint32_t> q( m + 1, 0 );

    for ( size_t j = m + 1; j-- > 0; ) {

        uint64_t top = ( static_cast<uint64_t>( u.limbs[j + n] ) << 32 ) | u.limbs[j + n - 1];
        uint64_t qhat = top / v.limbs[n - 1];
        uint64_t rhat = top % v.limbs[n - 1];

        while ( qhat >= base || qhat * v.limbs[n - 2] > ( ( rhat << 32 ) | u.limbs[j + n - 2] ) ) {
            --qhat;
            rhat += v.limbs[n - 1];
            if ( rhat >= base ) break;
        }

        int64_t borrow = 0;
        uint64_t carry = 0;

        for ( size_t i = 0; i < n; ++i ) {
            uint64_t product = qhat * v.limbs[i] + carry;
            carry = product >> 32;

            int64_t diff =
                static_cast<int64_t>( u.limbs[i + j] ) - borrow - static_cast<int64_t>( product & 0xFFFFFFFFull );
            u.limbs[i + j] = static_cast<uint32_t>( diff );
            borrow = ( diff < 0 ) ? 1 : 0;
        }

        int64_t last = static_cast<int64_t>( u.limbs[j + n] ) - borrow - static_cast<int64_t>( carry );
        u.limbs[j + n] = static_cast<uint32_t>( last );

        if ( last < 0 ) {

            --qhat;
            uint64_t back = 0;

            for ( size_t i = 0; i < n; ++i ) {
                uint64_t sum = static_cast<uint64_t>( u.limbs[i + j] ) + v.limbs[i] + back;
                u.limbs[i + j] = static_cast<uint32_t>( sum );
                back = sum >> 32;
            }

            u.limbs[j + n] += static_cast<uint32_t>( back );
        }

        q[j] = static_cast<uint32_t>( qhat );
    }

    u.limbs.resize( n );
    u.Trim();
    u >>= shift;

    quotient.limbs = std::move( q );
    quotient.Trim();
    remainder = std::move( u );
}
