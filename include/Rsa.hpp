#pragma once

#include <array>
#include <expected>
#include <span>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Primality.hpp"
#include "Random.hpp"

struct PublicKey {
    BigInt n;
    BigInt e;
};

struct PrivateKey {
    BigInt d;
    BigInt p;
    BigInt q;
};

struct KeyPair {
    PublicKey publicKey;
    PrivateKey privateKey;
};

struct KeyPackage {
    BigInt k1;
    BigInt s1;
};

struct PrimePairs {
    BigInt p, q, p1, q1;
    std::array<SearchLog, 4> logs;
};

enum class ExponentMode { Fixed, Random };

BigInt Modulus( const PrivateKey& key );
BigInt EulerPhi( const PrivateKey& key );

std::expected<PrimePairs, Error> GeneratePrimePairs( size_t bits, BbsGenerator& rng, size_t rounds, bool strong );

std::expected<KeyPair, Error> GenerateKeyPair( const BigInt& p, const BigInt& q, BbsGenerator& rng,
                                               ExponentMode mode = ExponentMode::Fixed );

std::expected<BigInt, Error> Encrypt( const BigInt& message, const PublicKey& key );
std::expected<BigInt, Error> Decrypt( const BigInt& cipher, const PrivateKey& key );

std::expected<BigInt, Error> DecryptPlain( const BigInt& cipher, const PrivateKey& key );

std::expected<BigInt, Error> Sign( const BigInt& message, const PrivateKey& key );
bool Verify( const BigInt& message, const BigInt& signature, const PublicKey& key );

std::expected<BigInt, Error> SignData( std::span<const uint8_t> data, const PrivateKey& key );
bool VerifyData( std::span<const uint8_t> data, const BigInt& signature, const PublicKey& key );

std::expected<KeyPackage, Error> SendKey( const BigInt& k, const PrivateKey& sender, const PublicKey& receiver );
std::expected<BigInt, Error> ReceiveKey( const KeyPackage& package, const PrivateKey& receiver,
                                         const PublicKey& sender );
