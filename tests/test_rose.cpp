#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <gtest/gtest.h>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "BigInt.hpp"
#include "Channel.hpp"
#include "Errors.hpp"
#include "KeyFiles.hpp"
#include "NumberUtils.hpp"
#include "Primality.hpp"
#include "Random.hpp"
#include "Rsa.hpp"
#include "ServerSession.hpp"
#include "Sha256.hpp"

namespace fs = std::filesystem;

static BigInt H( const std::string& hex ) {

    return BigInt::FromHex( hex ).value();
}

static std::string DigestHex( const std::string& text ) {

    const Digest d = Sha256( std::vector<uint8_t>( text.begin(), text.end() ) );
    std::string out;
    static const char digits[] = "0123456789abcdef";

    for ( uint8_t b : d ) {
        out.push_back( digits[b >> 4] );
        out.push_back( digits[b & 0xF] );
    }

    return out;
}

TEST( BigIntTest, ParseAndPrint ) {

    EXPECT_EQ( H( "0" ).ToHex(), "0" );
    EXPECT_EQ( H( "00ff" ).ToHex(), "FF" );
    EXPECT_EQ( H( "0xdeadBEEF" ).ToHex(), "DEADBEEF" );
    EXPECT_EQ( BigInt::Parse( "123456789012345678901234567890" ).value().ToDec(), "123456789012345678901234567890" );
    EXPECT_EQ( BigInt::Parse( "0xFF" ).value(), BigInt( 255 ) );
    EXPECT_EQ( BigInt::Parse( "0b101" ).value(), BigInt( 5 ) );
    EXPECT_EQ( BigInt( 0 ).ToDec(), "0" );
    EXPECT_EQ( BigInt( 1000000000 ).ToDec(), "1000000000" );
}

TEST( BigIntTest, ParseErrors ) {

    EXPECT_EQ( BigInt::FromHex( "" ).error(), Error::InvalidInput );
    EXPECT_EQ( BigInt::FromHex( "12G4" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "12a" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b102" ).error(), Error::NotANumber );
    EXPECT_EQ( BigInt::Parse( "0b" ).error(), Error::ParseError );
}

TEST( BigIntTest, AddSubMul ) {

    const BigInt a = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF" );
    const BigInt one( 1 );

    EXPECT_EQ( ( a + one ).ToHex(), "100000000000000000000000000000000" );
    EXPECT_EQ( ( ( a + one ) - one ), a );
    EXPECT_EQ( ( a * a ).ToHex(), "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE00000000000000000000000000000001" );
    EXPECT_TRUE( ( a * BigInt( 0 ) ).IsZero() );
}

TEST( BigIntTest, DivMod ) {

    const BigInt a = H( "123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" );
    const BigInt b = H( "FEDCBA9876543210FEDCBA98" );

    BigInt q, r;
    BigInt::DivMod( a, b, q, r );

    EXPECT_EQ( q * b + r, a );
    EXPECT_TRUE( r < b );

    const BigInt x = H( "800000000000000000000000FFFFFFFF" );
    const BigInt y = H( "80000000000000000001" );
    BigInt q2, r2;
    BigInt::DivMod( x, y, q2, r2 );
    EXPECT_EQ( q2 * y + r2, x );
    EXPECT_TRUE( r2 < y );
}

TEST( BigIntTest, Shifts ) {

    const BigInt a = H( "123456789ABCDEF" );

    EXPECT_EQ( ( a << 4 ).ToHex(), "123456789ABCDEF0" );
    EXPECT_EQ( ( a << 36 ).ToHex(), "123456789ABCDEF000000000" );
    EXPECT_EQ( ( a >> 4 ).ToHex(), "123456789ABCDE" );
    EXPECT_EQ( ( a >> 64 ), BigInt( 0 ) );
    EXPECT_EQ( ( ( a << 100 ) >> 100 ), a );
}

TEST( BigIntTest, BitsAndCompare ) {

    EXPECT_EQ( BigInt( 0 ).BitLength(), 0u );
    EXPECT_EQ( BigInt( 1 ).BitLength(), 1u );
    EXPECT_EQ( H( "100000000" ).BitLength(), 33u );
    EXPECT_TRUE( H( "100" ).Bit( 8 ) );
    EXPECT_FALSE( H( "100" ).Bit( 7 ) );
    EXPECT_TRUE( BigInt( 5 ) < BigInt( 7 ) );
    EXPECT_TRUE( H( "100000000" ) > H( "FFFFFFFF" ) );
}

TEST( NumberUtilsTest, ModPow ) {

    EXPECT_EQ( modpow( BigInt( 2 ), BigInt( 10 ), BigInt( 1000 ) ), BigInt( 24 ) );
    EXPECT_EQ( modpow( BigInt( 5 ), BigInt( 0 ), BigInt( 13 ) ), BigInt( 1 ) );
    EXPECT_EQ( modpow( BigInt( 7 ), BigInt( 5 ), BigInt( 1 ) ), BigInt( 0 ) );

    const BigInt p = ( BigInt( 1 ) << 127 ) - BigInt( 1 );
    EXPECT_EQ( modpow( BigInt( 3 ), p - BigInt( 1 ), p ), BigInt( 1 ) );
}

TEST( NumberUtilsTest, GcdAndInverse ) {

    EXPECT_EQ( gcd( BigInt( 48 ), BigInt( 18 ) ), BigInt( 6 ) );
    EXPECT_EQ( gcd( BigInt( 0 ), BigInt( 5 ) ), BigInt( 5 ) );

    EXPECT_EQ( mod_inverse( BigInt( 3 ), BigInt( 11 ) ).value(), BigInt( 4 ) );
    EXPECT_EQ( mod_inverse( BigInt( 65537 ), BigInt( 65537 ) * BigInt( 12345 ) ).error(), Error::NoInverse );

    const BigInt m = H( "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF61" );
    const BigInt a = H( "123456789ABCDEF123456789" );
    const auto inv = mod_inverse( a, m );

    ASSERT_TRUE( inv.has_value() );
    EXPECT_EQ( modmul( a, *inv, m ), BigInt( 1 ) );
    EXPECT_EQ( mod_inverse( BigInt( 6 ), BigInt( 9 ) ).error(), Error::NoInverse );
}

TEST( NumberUtilsTest, Jacobi ) {

    EXPECT_EQ( jacobi_symbol( BigInt( 2 ), BigInt( 7 ) ), 1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 3 ), BigInt( 7 ) ), -1 );
    EXPECT_EQ( jacobi_symbol( BigInt( 7 ), BigInt( 7 ) ), 0 );
    EXPECT_EQ( jacobi_symbol( BigInt( 1001 ), BigInt( 9907 ) ), -1 );
}

TEST( Sha256Test, KnownVectors ) {

    EXPECT_EQ( DigestHex( "" ), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" );
    EXPECT_EQ( DigestHex( "abc" ), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" );
    EXPECT_EQ( DigestHex( "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" ),
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" );
    EXPECT_EQ( DigestHex( std::string( 1'000'000, 'a' ) ),
               "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0" );
}

TEST( RandomTest, LabOneBytes ) {

    const std::vector<uint8_t> expected = { 0xb0, 0x19, 0xea, 0xc1, 0x3a, 0x63, 0x9d, 0xe3,
                                            0xad, 0x68, 0x73, 0xe2, 0x4e, 0x15, 0xa2, 0x83 };

    BbsGenerator rng( 7455107161863376737ULL );

    for ( uint8_t byte : expected )
        EXPECT_EQ( rng.NextByte(), byte );
}

TEST( RandomTest, SeedReproducible ) {

    BbsGenerator g1( 123 ), g2( 123 ), g3( 124 );

    std::vector<uint8_t> a, b, c;
    for ( int i = 0; i < 64; ++i ) {
        a.push_back( g1.NextByte() );
        b.push_back( g2.NextByte() );
        c.push_back( g3.NextByte() );
    }

    EXPECT_EQ( a, b );
    EXPECT_NE( a, c );
}

TEST( RandomTest, BitsAndRange ) {

    BbsGenerator rng( 5 );

    for ( int i = 0; i < 200; ++i ) {
        EXPECT_LE( rng.NextBits( 100 ).BitLength(), 100u );
    }

    const BigInt low( 1000 ), high( 1010 );

    for ( int i = 0; i < 200; ++i ) {
        const BigInt x = rng.NextInRange( low, high );
        EXPECT_TRUE( x >= low && x <= high );
    }
}

TEST( RandomTest, ByteStats ) {

    BbsGenerator rng( 1 );
    std::vector<size_t> freq( 256, 0 );
    size_t ones = 0;
    constexpr size_t count = 50'000;

    for ( size_t i = 0; i < count; ++i ) {
        const uint8_t byte = rng.NextByte();
        ++freq[byte];
        for ( int bit = 0; bit < 8; ++bit )
            ones += ( byte >> bit ) & 1u;
    }

    const double bits = 8.0 * count;
    const double z = ( ones - bits / 2.0 ) / ( std::sqrt( bits ) / 2.0 );
    EXPECT_LT( std::fabs( z ), 3.5 );

    const double expected = static_cast<double>( count ) / 256.0;
    double chi = 0.0;
    for ( size_t f : freq )
        chi += ( f - expected ) * ( f - expected ) / expected;
    EXPECT_GT( chi, 255.0 - 4 * 22.6 );
    EXPECT_LT( chi, 255.0 + 4 * 22.6 );
}

TEST( PrimalityTest, PascalTrial ) {

    BbsGenerator rng( 77 );

    for ( int i = 0; i < 300; ++i ) {

        const BigInt n = rng.NextBits( 40 + ( i * 13 ) % 1500 ) + BigInt( 2 );
        const uint32_t found = TrialDivisionPascal( n );

        uint32_t expected = 0;
        for ( uint32_t m = 2; m <= 1000 && expected == 0; ++m ) {
            if ( n.ModSmall( m ) == 0 && n != BigInt( m ) ) {
                bool prime = true;
                for ( uint32_t d = 2; d * d <= m; ++d )
                    if ( m % d == 0 ) prime = false;
                if ( prime ) expected = m;
            }
        }

        EXPECT_EQ( found, expected );
    }

    EXPECT_EQ( TrialDivisionPascal( BigInt( 997 ) ), 0u );
    EXPECT_EQ( TrialDivisionPascal( BigInt( 999 ) ), 3u );
}

TEST( PrimalityTest, KnownPrimes ) {

    BbsGenerator rng( 1 );

    for ( const char* text :
          { "2", "3", "5", "7", "97", "7919", "1000000007", "170141183460469231731687303715884105727" } ) {
        const BigInt p = BigInt::Parse( text ).value();
        EXPECT_TRUE( MillerRabinTest( p, 20, rng ) ) << text;
        EXPECT_TRUE( IsProbablePrime( p, 20, rng ) ) << text;
        EXPECT_TRUE( SolovayStrassenTest( p, 20, rng ) ) << text;
        EXPECT_TRUE( FermatTest( p, 20, rng ) ) << text;
    }

    const BigInt m521 = ( BigInt( 1 ) << 521 ) - BigInt( 1 );
    EXPECT_TRUE( MillerRabinTest( m521, 10, rng ) );
}

TEST( PrimalityTest, KnownComposites ) {

    BbsGenerator rng( 2 );

    for ( const char* text : { "0", "1", "4", "9", "91", "561", "1105", "41041", "341550071728321",
                               "340282366920938463463374607431768211457" } ) {
        const BigInt n = BigInt::Parse( text ).value();
        EXPECT_FALSE( MillerRabinTest( n, 20, rng ) ) << text;
        EXPECT_FALSE( IsProbablePrime( n, 20, rng ) ) << text;
    }
}

TEST( PrimalityTest, CarmichaelFermat ) {

    BbsGenerator rng( 3 );
    const BigInt n =
        BigInt::Parse( "390198262928728491356441577119472108874521383062973695918811599224557399641" ).value();

    EXPECT_TRUE( FermatTest( n, 30, rng ) );
    EXPECT_FALSE( SolovayStrassenTest( n, 30, rng ) );
    EXPECT_FALSE( MillerRabinTest( n, 30, rng ) );
}

TEST( PrimalityTest, PrimeBitLength ) {

    BbsGenerator rng( 10 );

    for ( size_t bits : { 16u, 64u, 128u, 256u } ) {
        SearchLog log;
        const auto p = GeneratePrime( bits, rng, 20, &log );

        ASSERT_TRUE( p.has_value() );
        EXPECT_EQ( p->BitLength(), bits );
        EXPECT_TRUE( IsProbablePrime( *p, 30, rng ) );
        EXPECT_EQ( log.tested, log.byTrialDivision + log.byMillerRabin + 1 );
    }
}

TEST( PrimalityTest, IntervalAndErrors ) {

    BbsGenerator rng( 11 );

    const auto p = GeneratePrimeInInterval( BigInt( 100 ), BigInt( 200 ), rng, 20 );
    ASSERT_TRUE( p.has_value() );
    EXPECT_TRUE( *p >= BigInt( 100 ) && *p <= BigInt( 200 ) );
    EXPECT_TRUE( IsProbablePrime( *p, 20, rng ) );

    EXPECT_EQ( GeneratePrimeInInterval( BigInt( 200 ), BigInt( 100 ), rng, 20 ).error(), Error::InvalidInterval );
    EXPECT_EQ( GeneratePrime( 1, rng, 20 ).error(), Error::InvalidBitLength );
    EXPECT_EQ( GenerateStrongPrime( 16, rng, 20 ).error(), Error::InvalidBitLength );
}

TEST( PrimalityTest, StrongPrime ) {

    BbsGenerator rng( 12 );
    const auto p = GenerateStrongPrime( 128, rng, 20 );

    ASSERT_TRUE( p.has_value() );
    EXPECT_EQ( p->BitLength(), 128u );
    EXPECT_TRUE( IsProbablePrime( *p, 30, rng ) );

    BigInt rest = ( *p - BigInt( 1 ) ) >> 1;
    for ( uint32_t f = 2; f < ( 1u << 17 ); ++f ) {
        while ( rest.ModSmall( f ) == 0 && rest.BitLength() > 112 )
            rest = rest / BigInt( f );
    }

    EXPECT_EQ( rest.BitLength(), 112u );
    EXPECT_TRUE( IsProbablePrime( rest, 30, rng ) );
}

class RsaTest : public ::testing::Test {

  protected:
    BbsGenerator rng{ 2024 };
    PrimePairs pairs;
    KeyPair a, b;

    void SetUp() override {

        auto generated = GeneratePrimePairs( 64, rng, 20, true );
        ASSERT_TRUE( generated.has_value() );
        pairs = *generated;

        auto ka = GenerateKeyPair( pairs.p, pairs.q, rng );
        auto kb = GenerateKeyPair( pairs.p1, pairs.q1, rng, ExponentMode::Random );
        ASSERT_TRUE( ka.has_value() );
        ASSERT_TRUE( kb.has_value() );
        a = *ka;
        b = *kb;
    }
};

TEST_F( RsaTest, PrimePairsOrder ) {

    EXPECT_TRUE( pairs.p * pairs.q <= pairs.p1 * pairs.q1 );
    EXPECT_NE( pairs.p, pairs.q );
    EXPECT_NE( pairs.p1, pairs.q1 );
    EXPECT_TRUE( a.publicKey.n <= b.publicKey.n );
}

TEST_F( RsaTest, KeyRelations ) {

    const BigInt phi = EulerPhi( a.privateKey );

    EXPECT_EQ( a.publicKey.n, Modulus( a.privateKey ) );
    EXPECT_EQ( modmul( a.publicKey.e, a.privateKey.d, phi ), BigInt( 1 ) );
    EXPECT_EQ( gcd( b.publicKey.e, EulerPhi( b.privateKey ) ), BigInt( 1 ) );
    EXPECT_EQ( a.publicKey.e, BigInt( 65537 ) );
}

TEST_F( RsaTest, InvalidPrimes ) {

    EXPECT_EQ( GenerateKeyPair( pairs.p, pairs.p, rng ).error(), Error::InvalidPrimes );
    EXPECT_EQ( GenerateKeyPair( BigInt( 2 ), pairs.q, rng ).error(), Error::InvalidPrimes );
    EXPECT_EQ( GenerateKeyPair( BigInt( 15 ), BigInt( 15 ), rng ).error(), Error::InvalidPrimes );
}

TEST_F( RsaTest, EncryptDecrypt ) {

    for ( const KeyPair* keys : { &a, &b } ) {
        for ( int i = 0; i < 20; ++i ) {

            const BigInt M = rng.NextInRange( BigInt( 0 ), keys->publicKey.n - BigInt( 1 ) );
            const auto C = Encrypt( M, keys->publicKey );

            ASSERT_TRUE( C.has_value() );
            EXPECT_EQ( Decrypt( *C, keys->privateKey ).value(), M );
            EXPECT_EQ( DecryptPlain( *C, keys->privateKey ).value(), M );
        }
    }
}

TEST_F( RsaTest, EdgeMessages ) {

    for ( const BigInt& M : { BigInt( 0 ), BigInt( 1 ), a.publicKey.n - BigInt( 1 ) } ) {
        const auto C = Encrypt( M, a.publicKey );
        ASSERT_TRUE( C.has_value() );
        EXPECT_EQ( Decrypt( *C, a.privateKey ).value(), M );
    }
}

TEST_F( RsaTest, OutOfRange ) {

    EXPECT_EQ( Encrypt( a.publicKey.n, a.publicKey ).error(), Error::OutOfRange );
    EXPECT_EQ( Decrypt( a.publicKey.n + BigInt( 5 ), a.privateKey ).error(), Error::OutOfRange );
    EXPECT_EQ( Sign( a.publicKey.n, a.privateKey ).error(), Error::OutOfRange );
}

TEST_F( RsaTest, SignVerify ) {

    const BigInt M = rng.NextInRange( BigInt( 1 ), a.publicKey.n - BigInt( 1 ) );
    const auto S = Sign( M, a.privateKey );

    ASSERT_TRUE( S.has_value() );
    EXPECT_TRUE( Verify( M, *S, a.publicKey ) );
    EXPECT_FALSE( Verify( M + BigInt( 1 ), *S, a.publicKey ) );
    EXPECT_FALSE( Verify( M, ( *S + BigInt( 1 ) ) % a.publicKey.n, a.publicKey ) );
    EXPECT_FALSE( Verify( M, *S, b.publicKey ) );
    EXPECT_FALSE( Verify( M, a.publicKey.n, a.publicKey ) );
}

TEST_F( RsaTest, SignHash ) {

    const std::string text = "Hello, RSA";
    const std::vector<uint8_t> data( text.begin(), text.end() );
    const auto S = SignData( data, a.privateKey );

    ASSERT_TRUE( S.has_value() );
    EXPECT_TRUE( VerifyData( data, *S, a.publicKey ) );

    const std::string other = "Hello, RSB";
    EXPECT_FALSE( VerifyData( std::vector<uint8_t>( other.begin(), other.end() ), *S, a.publicKey ) );
}

TEST_F( RsaTest, KeyExchange ) {

    for ( int i = 0; i < 20; ++i ) {

        const BigInt k = rng.NextInRange( BigInt( 1 ), a.publicKey.n - BigInt( 1 ) );
        const auto package = SendKey( k, a.privateKey, b.publicKey );

        ASSERT_TRUE( package.has_value() );
        EXPECT_NE( package->k1, k );

        const auto received = ReceiveKey( *package, b.privateKey, a.publicKey );
        ASSERT_TRUE( received.has_value() );
        EXPECT_EQ( *received, k );
    }
}

TEST_F( RsaTest, KeyExchangeTamper ) {

    const BigInt k = rng.NextInRange( BigInt( 1 ), a.publicKey.n - BigInt( 1 ) );
    auto package = SendKey( k, a.privateKey, b.publicKey ).value();

    KeyPackage badSignature = package;
    badSignature.s1 = ( badSignature.s1 + BigInt( 1 ) ) % b.publicKey.n;
    EXPECT_EQ( ReceiveKey( badSignature, b.privateKey, a.publicKey ).error(), Error::SignatureInvalid );

    KeyPackage badKey = package;
    badKey.k1 = ( badKey.k1 + BigInt( 1 ) ) % b.publicKey.n;
    EXPECT_EQ( ReceiveKey( badKey, b.privateKey, a.publicKey ).error(), Error::SignatureInvalid );

    auto fromB = SendKey( k, a.privateKey, b.publicKey ).value();
    EXPECT_EQ( ReceiveKey( fromB, b.privateKey, b.publicKey ).error(), Error::SignatureInvalid );
}

TEST_F( RsaTest, KeyExchangeModulus ) {

    const BigInt k = rng.NextInRange( BigInt( 1 ), a.publicKey.n - BigInt( 1 ) );

    EXPECT_EQ( SendKey( k, b.privateKey, a.publicKey ).error(), Error::ModulusTooSmall );
    EXPECT_EQ( SendKey( BigInt( 0 ), a.privateKey, b.publicKey ).error(), Error::OutOfRange );
    EXPECT_EQ( SendKey( a.publicKey.n, a.privateKey, b.publicKey ).error(), Error::OutOfRange );
}

TEST_F( RsaTest, KeyFilesIO ) {

    const fs::path dir = fs::temp_directory_path() / "rose_test_keys";
    fs::create_directories( dir );

    const std::string pub = ( dir / "A.pub" ).string();
    const std::string priv = ( dir / "A.key" ).string();

    ASSERT_TRUE( SavePublicKey( pub, a.publicKey ).has_value() );
    ASSERT_TRUE( SavePrivateKey( priv, a.privateKey ).has_value() );

    const auto loadedPub = LoadPublicKey( pub );
    const auto loadedPriv = LoadPrivateKey( priv );

    ASSERT_TRUE( loadedPub.has_value() );
    ASSERT_TRUE( loadedPriv.has_value() );
    EXPECT_EQ( loadedPub->n, a.publicKey.n );
    EXPECT_EQ( loadedPub->e, a.publicKey.e );
    EXPECT_EQ( loadedPriv->d, a.privateKey.d );
    EXPECT_EQ( loadedPriv->p, a.privateKey.p );
    EXPECT_EQ( loadedPriv->q, a.privateKey.q );

    EXPECT_EQ( LoadPublicKey( priv ).error(), Error::InvalidKey );
    EXPECT_EQ( LoadPublicKey( ( dir / "missing.pub" ).string() ).error(), Error::FileReadError );

    fs::remove_all( dir );
}

TEST( RsaFullSizeTest, Primes256 ) {

    BbsGenerator rng( 42 );
    const auto pairs = GeneratePrimePairs( 256, rng, 30, true );

    ASSERT_TRUE( pairs.has_value() );
    EXPECT_EQ( pairs->p.BitLength(), 256u );
    EXPECT_EQ( pairs->q.BitLength(), 256u );
    EXPECT_EQ( pairs->p1.BitLength(), 256u );
    EXPECT_EQ( pairs->q1.BitLength(), 256u );

    const auto a = GenerateKeyPair( pairs->p, pairs->q, rng ).value();
    const auto b = GenerateKeyPair( pairs->p1, pairs->q1, rng ).value();

    const BigInt k = rng.NextInRange( BigInt( 1 ), a.publicKey.n - BigInt( 1 ) );
    const auto package = SendKey( k, a.privateKey, b.publicKey );

    ASSERT_TRUE( package.has_value() );
    EXPECT_EQ( ReceiveKey( *package, b.privateKey, a.publicKey ).value(), k );
}

TEST( ServerSessionTest, NormalizeHex ) {

    EXPECT_EQ( NormalizeHex( " 0x00ab\n" ), "AB" );
    EXPECT_EQ( NormalizeHex( "\"deadBEEF\"" ), "DEADBEEF" );
    EXPECT_EQ( NormalizeHex( "000" ), "0" );
    EXPECT_EQ( NormalizeHex( "" ), "" );
    EXPECT_EQ( NormalizeHex( "12 34\r\n" ), "1234" );
}

TEST( ServerSessionTest, SameNumber ) {

    EXPECT_TRUE( SameNumber( "0AB", "ab" ) );
    EXPECT_TRUE( SameNumber( "0x00FF", "FF" ) );
    EXPECT_FALSE( SameNumber( "AB", "AC" ) );
    EXPECT_FALSE( SameNumber( "", "" ) );
}

TEST( ServerSessionTest, ServerVerdict ) {

    EXPECT_TRUE( IsTrue( "true" ) );
    EXPECT_TRUE( IsTrue( "{\"verify\": TRUE}" ) );
    EXPECT_FALSE( IsTrue( "false" ) );
    EXPECT_FALSE( IsTrue( "" ) );
}

TEST( FrameTest, Fragmentation ) {

    const Frame first{ FrameType::Message, "перше" };
    const Frame second{ FrameType::Bye, "" };
    const std::string wire = EncodeFrame( first ) + EncodeFrame( second );

    FrameReader reader;
    std::vector<Frame> got;

    for ( char c : wire ) {
        reader.Feed( &c, 1 );
        while ( auto frame = reader.Next() )
            got.push_back( *frame );
    }

    ASSERT_EQ( got.size(), 2u );
    EXPECT_EQ( got[0].type, FrameType::Message );
    EXPECT_EQ( got[0].payload, "перше" );
    EXPECT_EQ( got[1].type, FrameType::Bye );
    EXPECT_FALSE( reader.Broken() );
}

TEST( FrameTest, BadHeader ) {

    FrameReader unknownType;
    const std::string bad( "\x00\x00\x00\x01\x63Z", 6 );
    unknownType.Feed( bad.data(), bad.size() );
    EXPECT_FALSE( unknownType.Next().has_value() );
    EXPECT_TRUE( unknownType.Broken() );

    FrameReader tooLong;
    const std::string huge( "\x7F\xFF\xFF\xFF\x04", 5 );
    tooLong.Feed( huge.data(), huge.size() );
    EXPECT_FALSE( tooLong.Next().has_value() );
    EXPECT_TRUE( tooLong.Broken() );
}

TEST( ChannelKeyTest, CodecAndFp ) {

    const PublicKey key{ H( "C0FFEE1234567890ABCDEF" ), BigInt( 65537 ) };
    const auto decoded = DecodePublicKey( EncodePublicKey( key ) );

    ASSERT_TRUE( decoded.has_value() );
    EXPECT_EQ( decoded->n, key.n );
    EXPECT_EQ( decoded->e, key.e );

    EXPECT_EQ( Fingerprint( key ), Fingerprint( *decoded ) );
    EXPECT_NE( Fingerprint( key ), Fingerprint( PublicKey{ key.n + BigInt( 2 ), key.e } ) );
    EXPECT_EQ( Fingerprint( key ).size(), 39u );

    EXPECT_EQ( DecodePublicKey( "n=12" ).error(), Error::MalformedMessage );
    EXPECT_EQ( DecodePublicKey( "n=XYZ\ne=3" ).error(), Error::MalformedMessage );
    EXPECT_EQ( DecodePublicKey( "мотлох" ).error(), Error::MalformedMessage );
}

TEST( ChannelKeyTest, SmallModSends ) {

    const PublicKey small{ BigInt( 143 ), BigInt( 7 ) };
    const PublicKey large{ BigInt( 323 ), BigInt( 5 ) };

    EXPECT_TRUE( IsKeySender( small, large, true ) );
    EXPECT_TRUE( IsKeySender( small, large, false ) );
    EXPECT_FALSE( IsKeySender( large, small, true ) );
    EXPECT_FALSE( IsKeySender( large, small, false ) );

    EXPECT_TRUE( IsKeySender( small, small, true ) );
    EXPECT_FALSE( IsKeySender( small, small, false ) );
}

class SecureChannelTest : public ::testing::Test {

  protected:
    BbsGenerator rng{ 77 };
    KeyPair client, server;
    BigInt secret = H( "ABCDEF0123456789ABCDEF" );

    void SetUp() override {

        auto pairs = GeneratePrimePairs( 64, rng, 20, true );
        ASSERT_TRUE( pairs.has_value() );
        client = *GenerateKeyPair( pairs->p, pairs->q, rng );
        server = *GenerateKeyPair( pairs->p1, pairs->q1, rng );
    }

    SecureChannel ClientSide() { return SecureChannel( secret, true, client.privateKey, server.publicKey ); }
    SecureChannel ServerSide() { return SecureChannel( secret, false, server.privateKey, client.publicKey ); }
};

TEST_F( SecureChannelTest, Bidirectional ) {

    auto a = ClientSide();
    auto b = ServerSide();

    for ( const char* text :
          { "привіт", "a",
            "дуже довге повідомлення, довше за один блок потоку ключа: 0123456789012345678901234567890123456789" } ) {

        const auto toServer = a.Seal( text );
        ASSERT_TRUE( toServer.has_value() );
        EXPECT_EQ( b.Open( *toServer ).value(), text );

        const auto toClient = b.Seal( text );
        ASSERT_TRUE( toClient.has_value() );
        EXPECT_EQ( a.Open( *toClient ).value(), text );
    }

    EXPECT_EQ( a.SentCount(), 3u );
    EXPECT_EQ( a.ReceivedCount(), 3u );
}

TEST_F( SecureChannelTest, CipherDirection ) {

    auto a = ClientSide();
    auto b = ServerSide();

    const std::string text = "однаковий текст";
    const auto fromClient = a.Seal( text ).value();
    const auto fromServer = b.Seal( text ).value();

    EXPECT_EQ( fromClient.find( text ), std::string::npos );

    EXPECT_NE( fromClient, fromServer );
}

TEST_F( SecureChannelTest, TamperedCipher ) {

    auto a = ClientSide();
    auto b = ServerSide();

    std::string payload = a.Seal( "переказ 100 грн" ).value();

    const size_t line2 = payload.find( '\n' ) + 1;
    payload[line2] = payload[line2] == '0' ? '1' : '0';

    EXPECT_EQ( b.Open( payload ).error(), Error::SignatureInvalid );
}

TEST_F( SecureChannelTest, ReplayCheck ) {

    auto a = ClientSide();
    auto b = ServerSide();

    const auto first = a.Seal( "один" ).value();
    const auto second = a.Seal( "два" ).value();

    EXPECT_TRUE( b.Open( first ).has_value() );
    EXPECT_TRUE( b.Open( second ).has_value() );
    EXPECT_EQ( b.Open( first ).error(), Error::ReplayDetected );
}

TEST_F( SecureChannelTest, ForgedThenValid ) {

    auto a = ClientSide();
    auto b = ServerSide();

    const auto forged = a.SealWithBadSignature( "підробка" ).value();
    EXPECT_EQ( b.Open( forged ).error(), Error::SignatureInvalid );

    const auto genuine = a.Seal( "справжнє" ).value();
    EXPECT_EQ( b.Open( genuine ).value(), "справжнє" );
}

TEST_F( SecureChannelTest, WrongSessionKey ) {

    auto a = ClientSide();

    SecureChannel otherKey( H( "1234" ), false, server.privateKey, client.publicKey );
    const auto opened = otherKey.Open( a.Seal( "секретний текст" ).value() );

    ASSERT_TRUE( opened.has_value() );
    EXPECT_NE( *opened, "секретний текст" );
}

TEST_F( SecureChannelTest, WrongSender ) {

    auto b = ServerSide();

    SecureChannel stranger( secret, true, server.privateKey, server.publicKey );
    EXPECT_EQ( b.Open( stranger.Seal( "я - клієнт" ).value() ).error(), Error::SignatureInvalid );
}

TEST_F( SecureChannelTest, BadPayload ) {

    auto b = ServerSide();

    EXPECT_EQ( b.Open( "тільки рядок" ).error(), Error::MalformedMessage );
    EXPECT_EQ( b.Open( "x\nAB\nCD" ).error(), Error::MalformedMessage );
    EXPECT_EQ( b.Open( "0\nABC\nCD" ).error(), Error::MalformedMessage );
    EXPECT_EQ( b.Open( "0\nAB\nZZ" ).error(), Error::MalformedMessage );
}

namespace {

struct Pipe {

    std::mutex m;
    std::condition_variable cv;
    std::deque<Frame> queue;
    bool closed = false;

    void Push( const Frame& f ) {
        std::lock_guard lock( m );
        queue.push_back( f );
        cv.notify_one();
    }

    std::optional<Frame> Pop() {
        std::unique_lock lock( m );
        cv.wait( lock, [&] { return !queue.empty() || closed; } );
        if ( queue.empty() ) return std::nullopt;
        Frame f = queue.front();
        queue.pop_front();
        return f;
    }

    void Close() {
        std::lock_guard lock( m );
        closed = true;
        cv.notify_all();
    }
};

using Outcome = std::expected<HandshakeResult, Error>;

std::pair<Outcome, Outcome> RunPair( const KeyPair& client, const KeyPair& server, bool tamperKeyPackage ) {

    Pipe toServer, toClient;
    BbsGenerator clientRng( 1 ), serverRng( 2 );
    StepReporter quiet = []( const std::string&, const std::vector<std::string>& ) {};

    auto makeSend = [&]( Pipe& pipe ) {
        return [&pipe, tamperKeyPackage]( const Frame& f ) {
            Frame g = f;
            if ( tamperKeyPackage && g.type == FrameType::KeyPackage )
                g.payload.back() = g.payload.back() == '0' ? '1' : '0';
            pipe.Push( g );
            return true;
        };
    };

    Transport clientTransport{ makeSend( toServer ), [&] { return toClient.Pop(); } };
    Transport serverTransport{ makeSend( toClient ), [&] { return toServer.Pop(); } };

    Outcome serverResult = std::unexpected( Error::NetworkError );

    std::thread serverThread( [&] {
        serverResult = RunHandshake( serverTransport, false, server, serverRng, quiet );
        toClient.Close();
    } );

    Outcome clientResult = RunHandshake( clientTransport, true, client, clientRng, quiet );
    toServer.Close();
    serverThread.join();

    return { clientResult, serverResult };
}
}

TEST( HandshakeTest, BothDirections ) {

    BbsGenerator rng( 404 );
    auto pairs = GeneratePrimePairs( 64, rng, 20, true );
    ASSERT_TRUE( pairs.has_value() );

    const KeyPair small = *GenerateKeyPair( pairs->p, pairs->q, rng );
    const KeyPair large = *GenerateKeyPair( pairs->p1, pairs->q1, rng );
    ASSERT_TRUE( small.publicKey.n <= large.publicKey.n );

    {
        const auto [c, s] = RunPair( small, large, false );
        ASSERT_TRUE( c.has_value() );
        ASSERT_TRUE( s.has_value() );
        EXPECT_EQ( c->secret, s->secret );
        EXPECT_TRUE( c->weSentKey );
        EXPECT_FALSE( s->weSentKey );
        EXPECT_EQ( c->peer.n, large.publicKey.n );
        EXPECT_EQ( s->peer.n, small.publicKey.n );
    }

    {
        const auto [c, s] = RunPair( large, small, false );
        ASSERT_TRUE( c.has_value() );
        ASSERT_TRUE( s.has_value() );
        EXPECT_EQ( c->secret, s->secret );
        EXPECT_FALSE( c->weSentKey );
        EXPECT_TRUE( s->weSentKey );
    }
}

TEST( HandshakeTest, TamperedPackage ) {

    BbsGenerator rng( 405 );
    auto pairs = GeneratePrimePairs( 64, rng, 20, true );
    ASSERT_TRUE( pairs.has_value() );

    const KeyPair small = *GenerateKeyPair( pairs->p, pairs->q, rng );
    const KeyPair large = *GenerateKeyPair( pairs->p1, pairs->q1, rng );

    const auto [c, s] = RunPair( small, large, true );

    ASSERT_FALSE( s.has_value() );
    EXPECT_EQ( s.error(), Error::SignatureInvalid );
    ASSERT_FALSE( c.has_value() );
    EXPECT_EQ( c.error(), Error::NetworkError );
}

TEST( HandshakeTest, SessionKeysWorkForChat ) {

    BbsGenerator rng( 406 );
    auto pairs = GeneratePrimePairs( 64, rng, 20, true );
    ASSERT_TRUE( pairs.has_value() );

    const KeyPair a = *GenerateKeyPair( pairs->p, pairs->q, rng );
    const KeyPair b = *GenerateKeyPair( pairs->p1, pairs->q1, rng );

    const auto [c, s] = RunPair( a, b, false );
    ASSERT_TRUE( c.has_value() && s.has_value() );

    SecureChannel client( c->secret, true, a.privateKey, c->peer );
    SecureChannel server( s->secret, false, b.privateKey, s->peer );

    EXPECT_EQ( server.Open( client.Seal( "після рукостискання" ).value() ).value(), "після рукостискання" );
    EXPECT_EQ( client.Open( server.Seal( "відповідь" ).value() ).value(), "відповідь" );
}
