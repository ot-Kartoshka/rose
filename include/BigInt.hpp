#pragma once

#include <compare>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "Errors.hpp"

class BigInt {

  public:
    BigInt() = default;
    BigInt( uint64_t value );

    static std::expected<BigInt, Error> FromHex( std::string_view text );
    static std::expected<BigInt, Error> Parse( std::string_view text );
    static BigInt FromBytes( std::span<const uint8_t> bytes );

    std::string ToHex() const;
    std::string ToDec() const;

    bool IsZero() const noexcept { return limbs.empty(); }
    bool IsOdd() const noexcept { return !limbs.empty() && ( limbs[0] & 1u ); }
    bool IsEven() const noexcept { return !IsOdd(); }

    size_t BitLength() const noexcept;
    bool Bit( size_t index ) const noexcept;
    void SetBit( size_t index );

    size_t LimbCount() const noexcept { return limbs.size(); }
    uint32_t Limb( size_t index ) const noexcept { return limbs[index]; }
    uint64_t Low64() const noexcept;
    uint32_t ModSmall( uint32_t m ) const noexcept;

    BigInt& operator+=( const BigInt& rhs );
    BigInt& operator-=( const BigInt& rhs );
    BigInt& operator<<=( size_t bits );
    BigInt& operator>>=( size_t bits );

    friend BigInt operator+( BigInt lhs, const BigInt& rhs ) {
        lhs += rhs;
        return lhs;
    }
    friend BigInt operator-( BigInt lhs, const BigInt& rhs ) {
        lhs -= rhs;
        return lhs;
    }
    friend BigInt operator<<( BigInt lhs, size_t bits ) {
        lhs <<= bits;
        return lhs;
    }
    friend BigInt operator>>( BigInt lhs, size_t bits ) {
        lhs >>= bits;
        return lhs;
    }
    friend BigInt operator*( const BigInt& lhs, const BigInt& rhs );
    friend BigInt operator/( const BigInt& lhs, const BigInt& rhs );
    friend BigInt operator%( const BigInt& lhs, const BigInt& rhs );

    friend bool operator==( const BigInt& lhs, const BigInt& rhs ) noexcept { return lhs.limbs == rhs.limbs; }
    friend std::strong_ordering operator<=>( const BigInt& lhs, const BigInt& rhs ) noexcept;

    static void DivMod( const BigInt& a, const BigInt& b, BigInt& quotient, BigInt& remainder );

  private:
    std::vector<uint32_t> limbs;

    void Trim() noexcept;
    void MulAddSmall( uint32_t mul, uint32_t add );
    uint32_t DivModSmall( uint32_t d ) noexcept;
};
