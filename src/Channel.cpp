#include <algorithm>
#include <charconv>
#include <map>

#include "Channel.hpp"
#include "Console.hpp"
#include "NumberUtils.hpp"
#include "Sha256.hpp"

namespace {

constexpr size_t kMaxPayload = 1u << 16;

std::string ToHexBytes( std::string_view data ) {

    static const char digits[] = "0123456789ABCDEF";
    std::string out;

    for ( char c : data ) {
        uint8_t b = static_cast<uint8_t>( c );
        out.push_back( digits[b >> 4] );
        out.push_back( digits[b & 0xF] );
    }

    return out;
}

int HexDigit( char c ) {

    if ( c >= '0' && c <= '9' ) return c - '0';
    if ( c >= 'a' && c <= 'f' ) return c - 'a' + 10;
    if ( c >= 'A' && c <= 'F' ) return c - 'A' + 10;

    return -1;
}

std::optional<std::string> FromHexBytes( std::string_view text ) {

    if ( text.size() % 2 != 0 ) return std::nullopt;

    std::string out;

    for ( size_t i = 0; i < text.size(); i += 2 ) {

        int high = HexDigit( text[i] );
        int low = HexDigit( text[i + 1] );

        if ( high < 0 || low < 0 ) return std::nullopt;
        out.push_back( static_cast<char>( high * 16 + low ) );
    }

    return out;
}

std::vector<std::string> SplitLines( std::string_view text ) {

    std::vector<std::string> parts;
    size_t start = 0;

    while ( true ) {

        size_t end = text.find( '\n', start );

        if ( end == std::string_view::npos ) {
            parts.emplace_back( text.substr( start ) );
            break;
        }

        parts.emplace_back( text.substr( start, end - start ) );
        start = end + 1;
    }

    return parts;
}

std::expected<std::map<std::string, BigInt>, Error> ParseFields( std::string_view text ) {

    std::map<std::string, BigInt> fields;

    for ( const auto& line : SplitLines( text ) ) {

        size_t eq = line.find( '=' );
        if ( eq == std::string::npos ) return std::unexpected( Error::MalformedMessage );

        const auto value = BigInt::FromHex( line.substr( eq + 1 ) );
        if ( !value ) return std::unexpected( Error::MalformedMessage );

        fields[line.substr( 0, eq )] = *value;
    }

    return fields;
}

std::array<uint8_t, 32> DeriveKey( const BigInt& secret ) {

    const std::string input = "rose-session-key:" + secret.ToHex();
    return Sha256( std::span<const uint8_t>( reinterpret_cast<const uint8_t*>( input.data() ), input.size() ) );
}

std::string Keystream( const std::array<uint8_t, 32>& key, uint8_t direction, uint64_t seq, std::string_view data ) {

    std::string out( data.size(), '\0' );

    for ( size_t block = 0; block * 32 < data.size(); ++block ) {

        std::vector<uint8_t> input( key.begin(), key.end() );
        input.push_back( direction );

        for ( int shift = 56; shift >= 0; shift -= 8 )
            input.push_back( static_cast<uint8_t>( seq >> shift ) );
        for ( int shift = 24; shift >= 0; shift -= 8 )
            input.push_back( static_cast<uint8_t>( block >> shift ) );

        const Digest pad = Sha256( input );

        for ( size_t i = 0; i < 32 && block * 32 + i < data.size(); ++i ) {
            out[block * 32 + i] = static_cast<char>( static_cast<uint8_t>( data[block * 32 + i] ) ^ pad[i] );
        }
    }

    return out;
}

std::vector<uint8_t> SignedBytes( uint8_t direction, uint64_t seq, std::string_view cipher ) {

    std::vector<uint8_t> bytes;
    bytes.push_back( direction );

    for ( int shift = 56; shift >= 0; shift -= 8 )
        bytes.push_back( static_cast<uint8_t>( seq >> shift ) );
    for ( char c : cipher )
        bytes.push_back( static_cast<uint8_t>( c ) );

    return bytes;
}

}

std::string EncodeFrame( const Frame& frame ) {

    uint32_t length = static_cast<uint32_t>( frame.payload.size() );
    std::string out;

    out.push_back( static_cast<char>( length >> 24 ) );
    out.push_back( static_cast<char>( length >> 16 ) );
    out.push_back( static_cast<char>( length >> 8 ) );
    out.push_back( static_cast<char>( length ) );
    out.push_back( static_cast<char>( frame.type ) );
    out += frame.payload;

    return out;
}

void FrameReader::Feed( const char* data, size_t size ) {

    if ( !broken ) buffer.append( data, size );
}

std::optional<Frame> FrameReader::Next() {

    if ( broken || buffer.size() < 5 ) return std::nullopt;

    uint32_t length = ( static_cast<uint32_t>( static_cast<uint8_t>( buffer[0] ) ) << 24 ) |
                      ( static_cast<uint32_t>( static_cast<uint8_t>( buffer[1] ) ) << 16 ) |
                      ( static_cast<uint32_t>( static_cast<uint8_t>( buffer[2] ) ) << 8 ) |
                      static_cast<uint32_t>( static_cast<uint8_t>( buffer[3] ) );
    uint8_t type = static_cast<uint8_t>( buffer[4] );

    if ( length > kMaxPayload || type < 1 || type > 5 ) {
        broken = true;
        return std::nullopt;
    }

    if ( buffer.size() < 5 + static_cast<size_t>( length ) ) return std::nullopt;

    Frame frame{ static_cast<FrameType>( type ), buffer.substr( 5, length ) };
    buffer.erase( 0, 5 + static_cast<size_t>( length ) );

    return frame;
}

std::string EncodePublicKey( const PublicKey& key ) {

    return "n=" + key.n.ToHex() + "\ne=" + key.e.ToHex();
}

std::expected<PublicKey, Error> DecodePublicKey( std::string_view text ) {

    const auto fields = ParseFields( text );
    if ( !fields || !fields->contains( "n" ) || !fields->contains( "e" ) )
        return std::unexpected( Error::MalformedMessage );

    PublicKey key{ fields->at( "n" ), fields->at( "e" ) };
    if ( key.n < BigInt( 3 ) || key.e < BigInt( 2 ) ) return std::unexpected( Error::MalformedMessage );

    return key;
}

std::string Fingerprint( const PublicKey& key ) {

    const std::string input = key.n.ToHex() + ":" + key.e.ToHex();
    const Digest digest =
        Sha256( std::span<const uint8_t>( reinterpret_cast<const uint8_t*>( input.data() ), input.size() ) );

    const std::string hex = ToHexBytes( std::string_view( reinterpret_cast<const char*>( digest.data() ), 16 ) );
    std::string out;

    for ( size_t i = 0; i < hex.size(); i += 4 ) {
        if ( i ) out += ' ';
        out += hex.substr( i, 4 );
    }

    return out;
}

bool IsKeySender( const PublicKey& own, const PublicKey& peer, bool weAreClient ) {

    if ( own.n < peer.n ) return true;
    if ( own.n > peer.n ) return false;

    return weAreClient;
}

std::string ConfirmationTag( const BigInt& secret ) {

    const std::string input = "rose-confirm:" + secret.ToHex();
    const Digest digest =
        Sha256( std::span<const uint8_t>( reinterpret_cast<const uint8_t*>( input.data() ), input.size() ) );

    return ToHexBytes( std::string_view( reinterpret_cast<const char*>( digest.data() ), digest.size() ) );
}

SecureChannel::SecureChannel( const BigInt& secret, bool weAreClient, PrivateKey ownKey, PublicKey peerKey )
    : key( DeriveKey( secret ) ), sendDirection( weAreClient ? 0 : 1 ), receiveDirection( weAreClient ? 1 : 0 ),
      own( std::move( ownKey ) ), peer( std::move( peerKey ) ) {}

std::expected<std::string, Error> SecureChannel::Build( std::string_view text, bool corruptSignature ) {

    uint64_t seq = sendSeq;
    const std::string cipher = Keystream( key, sendDirection, seq, text );

    auto signature = SignData( SignedBytes( sendDirection, seq, cipher ), own );
    if ( !signature ) return std::unexpected( signature.error() );

    BigInt s = *signature;
    if ( corruptSignature ) s = ( s + BigInt( 1 ) ) % Modulus( own );

    if ( !corruptSignature ) ++sendSeq;

    return std::to_string( seq ) + "\n" + ToHexBytes( cipher ) + "\n" + s.ToHex();
}

std::expected<std::string, Error> SecureChannel::Seal( std::string_view text ) {

    return Build( text, false );
}

std::expected<std::string, Error> SecureChannel::SealWithBadSignature( std::string_view text ) {

    return Build( text, true );
}

std::expected<std::string, Error> SecureChannel::Open( std::string_view payload ) {

    const auto parts = SplitLines( payload );
    if ( parts.size() != 3 ) return std::unexpected( Error::MalformedMessage );

    uint64_t seq = 0;
    const auto [end, ec] = std::from_chars( parts[0].data(), parts[0].data() + parts[0].size(), seq );
    if ( ec != std::errc() || end != parts[0].data() + parts[0].size() )
        return std::unexpected( Error::MalformedMessage );

    const auto cipher = FromHexBytes( parts[1] );
    const auto signature = BigInt::FromHex( parts[2] );
    if ( !cipher || !signature ) return std::unexpected( Error::MalformedMessage );

    if ( seq < receiveSeq ) return std::unexpected( Error::ReplayDetected );

    if ( !VerifyData( SignedBytes( receiveDirection, seq, *cipher ), *signature, peer ) ) {
        return std::unexpected( Error::SignatureInvalid );
    }

    if ( seq == UINT64_MAX ) return std::unexpected( Error::ReplayDetected );

    receiveSeq = seq + 1;
    return Keystream( key, receiveDirection, seq, *cipher );
}

namespace {

std::expected<Frame, Error> Expect( Transport& transport, FrameType type ) {

    auto frame = transport.receive();

    if ( !frame ) return std::unexpected( Error::NetworkError );
    if ( frame->type != type ) return std::unexpected( Error::MalformedMessage );

    return *frame;
}

std::expected<PublicKey, Error> ExchangeKeys( Transport& transport, bool weAreClient, const PublicKey& ours ) {

    const Frame mine{ FrameType::PublicKey, EncodePublicKey( ours ) };

    if ( weAreClient && !transport.send( mine ) ) return std::unexpected( Error::NetworkError );

    const auto frame = Expect( transport, FrameType::PublicKey );
    if ( !frame ) return std::unexpected( frame.error() );

    if ( !weAreClient && !transport.send( mine ) ) return std::unexpected( Error::NetworkError );

    return DecodePublicKey( frame->payload );
}

}

std::expected<HandshakeResult, Error> RunHandshake( Transport& transport, bool weAreClient, const KeyPair& own,
                                                    BbsGenerator& rng, const StepReporter& report ) {

    const auto peer = ExchangeKeys( transport, weAreClient, own.publicKey );
    if ( !peer ) return std::unexpected( peer.error() );

    report( "Крок 1. Обмін відкритими ключами",
            {
                "  наш n   (" + std::to_string( own.publicKey.n.BitLength() ) + " біт) = " + own.publicKey.n.ToHex(),
                "  наш e   = " + own.publicKey.e.ToHex(),
                "  наш відбиток     : " + Fingerprint( own.publicKey ),
                "  n співрозмовника (" + std::to_string( peer->n.BitLength() ) + " біт) = " + peer->n.ToHex(),
                "  e співрозмовника = " + peer->e.ToHex(),
                "  відбиток співрозмовника: " + Fingerprint( *peer ),
            } );

    bool sender = IsKeySender( own.publicKey, *peer, weAreClient );

    report( "Крок 2. Роль у протоколі розсилання ключів",
            {
                sender ? "  Наш модуль n менший => ми відправник ключа."
                       : "  Модуль співрозмовника менший => ми отримувач.",
                "  Виконується умова протоколу n1 >= n.",
            } );

    if ( sender ) {

        const BigInt k = rng.NextInRange( BigInt( 1 ), own.publicKey.n - BigInt( 1 ) );

        const auto signature = Sign( k, own.privateKey );
        const auto package = SendKey( k, own.privateKey, *peer );

        if ( !signature ) return std::unexpected( signature.error() );
        if ( !package ) return std::unexpected( package.error() );

        report( "Крок 3. SendKey: підпис і шифрування ключа k", {
                                                                    "  k  = " + k.ToHex(),
                                                                    "  S  = k^d mod n      = " + signature->ToHex(),
                                                                    "  k1 = k^e1 mod n1    = " + package->k1.ToHex(),
                                                                    "  S1 = S^e1 mod n1    = " + package->s1.ToHex(),
                                                                    "  Відправляємо (k1, S1) відкритим каналом.",
                                                                } );

        if ( !transport.send(
                 Frame{ FrameType::KeyPackage, "k1=" + package->k1.ToHex() + "\ns1=" + package->s1.ToHex() } ) ) {
            return std::unexpected( Error::NetworkError );
        }

        const auto confirm = Expect( transport, FrameType::Confirm );
        if ( !confirm ) return std::unexpected( confirm.error() );

        bool same = confirm->payload == ConfirmationTag( k );

        report( "Крок 4. Підтвердження від отримувача", {
                                                            "  отримано : " + confirm->payload,
                                                            "  очікувано: " + ConfirmationTag( k ),
                                                            "  спільний ключ підтверджено  " + verdict( same ),
                                                        } );

        if ( !same ) return std::unexpected( Error::InvalidKey );

        return HandshakeResult{ k, *peer, true };
    }

    const auto frame = Expect( transport, FrameType::KeyPackage );
    if ( !frame ) return std::unexpected( frame.error() );

    const auto fields = ParseFields( frame->payload );
    if ( !fields || !fields->contains( "k1" ) || !fields->contains( "s1" ) )
        return std::unexpected( Error::MalformedMessage );

    const KeyPackage package{ fields->at( "k1" ), fields->at( "s1" ) };

    const auto k = Decrypt( package.k1, own.privateKey );
    const auto s = Decrypt( package.s1, own.privateKey );
    const auto received = ReceiveKey( package, own.privateKey, *peer );

    report( "Крок 3. ReceiveKey: розшифрування і перевірка підпису",
            {
                "  k1 = " + package.k1.ToHex(),
                "  S1 = " + package.s1.ToHex(),
                "  k = k1^d1 mod n1 = " + ( k ? k->ToHex() : std::string( "-" ) ),
                "  S = S1^d1 mod n1 = " + ( s ? s->ToHex() : std::string( "-" ) ),
                "  перевірка S^e mod n = k  " + verdict( received.has_value() ),
            } );

    if ( !received ) return std::unexpected( received.error() );

    if ( !transport.send( Frame{ FrameType::Confirm, ConfirmationTag( *received ) } ) ) {
        return std::unexpected( Error::NetworkError );
    }

    report( "Крок 4. Підтвердження", { "  Відправнику надіслано підтвердження, що ключ k отримано." } );

    return HandshakeResult{ *received, *peer, false };
}
