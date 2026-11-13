#pragma once

#include <expected>
#include <string_view>

#include "Errors.hpp"
#include "Random.hpp"
#include "Rsa.hpp"

std::expected<void, Error> SavePublicKey( std::string_view path, const PublicKey& key );
std::expected<void, Error> SavePrivateKey( std::string_view path, const PrivateKey& key );

std::expected<PublicKey, Error> LoadPublicKey( std::string_view path );
std::expected<PrivateKey, Error> LoadPrivateKey( std::string_view path );

std::expected<KeyPair, Error> LoadOrCreateKeyPair( std::string_view directory, std::string_view name, BbsGenerator& rng,
                                                   std::size_t bits, std::size_t rounds, bool* created = nullptr );
