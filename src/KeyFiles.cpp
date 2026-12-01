#include <filesystem>
#include <fstream>
#include <map>
#include <string>

#include "KeyFiles.hpp"
#include "Primality.hpp"

static std::expected<std::map<std::string, BigInt>, Error> ReadFields( std::string_view path ) {

    const std::string filePath( path );
    std::ifstream file( filePath );
    if ( !file ) return std::unexpected( Error::FileReadError );

    std::map<std::string, BigInt> fields;
    std::string line;

    while ( std::getline( file, line ) ) {

        size_t eq = line.find( '=' );
        if ( eq == std::string::npos ) continue;

        std::string name = line.substr( 0, eq );
        size_t first = name.find_first_not_of( " \t" );
        if ( first == std::string::npos ) continue;
        name = name.substr( first, name.find_last_not_of( " \t" ) - first + 1 );

        auto value = BigInt::FromHex( line.substr( eq + 1 ) );
        if ( !value ) return std::unexpected( Error::InvalidKey );

        fields[name] = *value;
    }

    return fields;
}

static std::expected<void, Error> WriteFields( std::string_view path,
                                               const std::vector<std::pair<std::string, BigInt>>& fields ) {

    const std::string filePath( path );
    std::ofstream file( filePath );
    if ( !file ) return std::unexpected( Error::FileWriteError );

    for ( const auto& [name, value] : fields ) {
        file << name << " = " << value.ToHex() << '\n';
    }

    if ( !file ) return std::unexpected( Error::FileWriteError );
    return {};
}

std::expected<void, Error> SavePublicKey( std::string_view path, const PublicKey& key ) {

    return WriteFields( path, { { "n", key.n }, { "e", key.e } } );
}

std::expected<void, Error> SavePrivateKey( std::string_view path, const PrivateKey& key ) {

    return WriteFields( path, { { "d", key.d }, { "p", key.p }, { "q", key.q } } );
}

std::expected<PublicKey, Error> LoadPublicKey( std::string_view path ) {

    auto fields = ReadFields( path );
    if ( !fields ) return std::unexpected( fields.error() );

    if ( !fields->contains( "n" ) || !fields->contains( "e" ) ) return std::unexpected( Error::InvalidKey );

    PublicKey key{ fields->at( "n" ), fields->at( "e" ) };
    if ( key.n < BigInt( 3 ) || key.e < BigInt( 2 ) ) return std::unexpected( Error::InvalidKey );

    return key;
}

std::expected<PrivateKey, Error> LoadPrivateKey( std::string_view path ) {

    auto fields = ReadFields( path );
    if ( !fields ) return std::unexpected( fields.error() );

    if ( !fields->contains( "d" ) || !fields->contains( "p" ) || !fields->contains( "q" ) )
        return std::unexpected( Error::InvalidKey );

    PrivateKey key{ fields->at( "d" ), fields->at( "p" ), fields->at( "q" ) };
    if ( key.d.IsZero() || key.p < BigInt( 3 ) || key.q < BigInt( 3 ) || key.p == key.q )
        return std::unexpected( Error::InvalidKey );

    return key;
}

std::expected<KeyPair, Error> LoadOrCreateKeyPair( std::string_view directory, std::string_view name, BbsGenerator& rng,
                                                   std::size_t bits, std::size_t rounds, bool* created ) {

    const std::filesystem::path dir( std::string{ directory } );
    const std::string pubPath = ( dir / ( std::string( name ) + ".pub" ) ).string();
    const std::string privPath = ( dir / ( std::string( name ) + ".key" ) ).string();

    if ( created ) *created = false;

    const auto pub = LoadPublicKey( pubPath );
    const auto priv = LoadPrivateKey( privPath );

    if ( pub && priv ) return KeyPair{ *pub, *priv };

    auto p = GenerateStrongPrime( bits, rng, rounds );
    if ( !p ) return std::unexpected( p.error() );

    std::expected<BigInt, Error> q = std::unexpected( Error::PrimeNotFound );

    do {
        q = GenerateStrongPrime( bits, rng, rounds );
        if ( !q ) return std::unexpected( q.error() );
    } while ( *q == *p );

    auto keys = GenerateKeyPair( *p, *q, rng );
    if ( !keys ) return std::unexpected( keys.error() );

    std::error_code ec;
    std::filesystem::create_directories( dir, ec );

    if ( !SavePublicKey( pubPath, keys->publicKey ) || !SavePrivateKey( privPath, keys->privateKey ) ) {
        return std::unexpected( Error::FileWriteError );
    }

    if ( created ) *created = true;
    return *keys;
}
