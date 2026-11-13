#pragma once

#include <expected>

#include "BigInt.hpp"
#include "Errors.hpp"

BigInt modmul( const BigInt& a, const BigInt& b, const BigInt& mod );

BigInt modpow( const BigInt& base, const BigInt& exp, const BigInt& mod );

BigInt gcd( BigInt a, BigInt b );

std::expected<BigInt, Error> mod_inverse( const BigInt& a, const BigInt& mod );

int jacobi_symbol( BigInt a, BigInt n );
