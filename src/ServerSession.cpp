#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <optional>
#include <print>
#include <vector>

#include "Console.hpp"
#include "KeyFiles.hpp"
#include "Primality.hpp"
#include "Rsa.hpp"
#include "ServerSession.hpp"

std::string NormalizeHex( std::string_view text ) {

    std::string out;

    for ( char c : text ) {

        if ( c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '"' || c == '\'' ) continue;
        out.push_back( static_cast<char>( std::toupper( static_cast<unsigned char>( c ) ) ) );
    }

    if ( out.starts_with( "0X" ) ) out.erase( 0, 2 );

    size_t first = out.find_first_not_of( '0' );

    if ( first == std::string::npos ) return out.empty() ? "" : "0";
    return out.substr( first );
}

bool SameNumber( std::string_view a, std::string_view b ) {

    const std::string left = NormalizeHex( a );
    return !left.empty() && left == NormalizeHex( b );
}

bool IsTrue( std::string_view answer ) {

    std::string lower;
    for ( char c : answer )
        lower.push_back( static_cast<char>( std::tolower( static_cast<unsigned char>( c ) ) ) );

    return lower.find( "true" ) != std::string::npos;
}

namespace {

struct State {

    ServerOptions options;
    BbsGenerator* rng = nullptr;

    PublicKey ourPublic;
    PrivateKey ourPrivate;

    std::optional<PublicKey> serverSmall;
    std::optional<PublicKey> serverLarge;

    size_t passed = 0;
    size_t failed = 0;
    size_t skipped = 0;
    bool summaryShown = false;
    bool endOfInput = false;
};

std::string Trimmed( std::string text ) {

    size_t a = text.find_first_not_of( " \t\r\n" );
    if ( a == std::string::npos ) return "";

    return text.substr( a, text.find_last_not_of( " \t\r\n" ) - a + 1 );
}

std::optional<std::string> Ask( State& st, const std::string& prompt ) {

    std::print( ">> {}: ", prompt );
    std::fflush( stdout );

    std::string line;

    if ( !std::getline( std::cin, line ) ) {
        st.endOfInput = true;
        return std::nullopt;
    }

    return Trimmed( line );
}

std::string Srv( const std::string& name, const std::string& value ) {

    return field( name, value, 16u );
}

void Report( State& st, bool ok, const std::string& text ) {

    std::println( "  {}  {}", verdict( ok ), text );
    ( ok ? st.passed : st.failed )++;
}

void Skip( State& st, const std::string& text ) {

    std::println( "  (пропущено)  {}", text );
    ++st.skipped;
}

BigInt RandomMessage( State& st, const BigInt& modulus ) {

    size_t length = modulus.BitLength();
    size_t bits = std::min<size_t>( 128, length > 16 ? length - 8 : 8 );

    return st.rng->NextInRange( BigInt( 1 ), ( BigInt( 1 ) << bits ) - BigInt( 1 ) );
}

std::vector<std::string> OurKeyLines( const State& st ) {

    return { Srv( "Modulus", hex_bytes( st.ourPublic.n ) ), Srv( "Public exponent", hex_bytes( st.ourPublic.e ) ) };
}

std::optional<PublicKey> ServerKey( State& st, bool large ) {

    auto& slot = large ? st.serverLarge : st.serverSmall;

    if ( slot ) {

        std::println( "  Ключ сервера вже збережено (n: {} біт).", slot->n.BitLength() );

        const auto answer = Ask( st, "Enter - використати його, будь-який текст - ввести новий" );
        if ( !answer ) return std::nullopt;
        if ( answer->empty() ) return slot;
    }

    if ( large ) {
        print_block( "Ключ сервера (великий)",
                     {
                         "  Вкладка \"Server Key\", кнопка \"Get key\".",
                         "  Key size = 1024. Для SendKey модуль сервера не має бути меншим за наш n.",
                     } );
    } else {
        print_block( "Ключ сервера (малий)",
                     {
                         "  Вкладка \"Server Key\", кнопка \"Get key\".",
                         "  Key size = 256. Для ReceiveKey модуль сервера має бути меншим за наш n.",
                     } );
    }

    const auto modulus = Ask( st, "Modulus із сервера" );
    if ( !modulus || modulus->empty() ) return std::nullopt;

    const auto exponent = Ask( st, "Public exponent із сервера" );
    if ( !exponent || exponent->empty() ) return std::nullopt;

    const auto n = BigInt::FromHex( *modulus );
    const auto e = BigInt::FromHex( *exponent );

    if ( !n || !e ) {
        std::println( "  Помилка: модуль і показник мають бути в hex." );
        return std::nullopt;
    }

    if ( large && *n < st.ourPublic.n ) {
        std::println( "  Модуль сервера ({} біт) менший за наш n. Для цього тесту візьміть більший ключ сервера.",
                      n->BitLength() );
        return std::nullopt;
    }

    if ( !large && *n >= st.ourPublic.n ) {
        std::println( "  Модуль сервера ({} біт) не менший за наш n. Для цього тесту візьміть менший ключ сервера.",
                      n->BitLength() );
        return std::nullopt;
    }

    slot = PublicKey{ *n, *e };

    const std::filesystem::path file =
        std::filesystem::path( st.options.keysDir ) / ( "server_" + std::to_string( n->BitLength() ) + ".pub" );
    if ( SavePublicKey( file.string(), *slot ) ) std::println( "  Ключ сервера збережено: {}", file.string() );

    return slot;
}

void TestEncryptToServer( State& st ) {

    const auto key = ServerKey( st, false );
    if ( !key ) return Skip( st, "Тест 1: немає ключа сервера" );

    const BigInt M = RandomMessage( st, key->n );
    const auto C = Encrypt( M, *key );

    if ( !C ) return Report( st, false, "Тест 1: " + std::string( error_to_string( C.error() ) ) );

    print_block( "Тест 1. Наш Encrypt() -> розшифровує сервер",
                 {
                     "  Вкладка \"Decryption\", тип \"Bytes\", кнопка \"Decrypt\".",
                     Srv( "Ciphertext", hex_bytes( *C ) ),
                     "  Очікується, що сервер поверне Message = " + hex_bytes( M ),
                 } );

    const auto answer = Ask( st, "Message, яке повернув сервер" );
    if ( !answer || answer->empty() ) return Skip( st, "Тест 1" );

    Report( st, SameNumber( *answer, M.ToHex() ), "сервер розшифрував наш шифротекст" );
}

void TestDecryptFromServer( State& st ) {

    const BigInt M = RandomMessage( st, st.ourPublic.n );

    std::vector<std::string> lines = { "  Вкладка \"Encryption\", тип \"Bytes\", кнопка \"Encrypt\"." };
    for ( const auto& l : OurKeyLines( st ) )
        lines.push_back( l );
    lines.push_back( Srv( "Message", hex_bytes( M ) ) );

    print_block( "Тест 2. Шифрує сервер -> наш Decrypt()", lines );

    const auto answer = Ask( st, "Ciphertext із сервера" );
    if ( !answer || answer->empty() ) return Skip( st, "Тест 2" );

    const auto C = BigInt::FromHex( *answer );
    if ( !C ) return Report( st, false, "шифротекст не є числом в hex" );

    const auto back = Decrypt( *C, st.ourPrivate );
    if ( !back ) return Report( st, false, std::string( error_to_string( back.error() ) ) );

    std::println( "  наш Decrypt() дав M = {}", hex_bytes( *back ) );
    Report( st, *back == M, "ми розшифрували шифротекст сервера" );
}

void TestSignToServer( State& st ) {

    const BigInt M = RandomMessage( st, st.ourPublic.n );
    const auto S = Sign( M, st.ourPrivate );

    if ( !S ) return Report( st, false, "Тест 3: " + std::string( error_to_string( S.error() ) ) );

    std::vector<std::string> lines = { "  Вкладка \"Verify\", тип \"Bytes\", кнопка \"Verify\".",
                                       Srv( "Message", hex_bytes( M ) ), Srv( "Signature", hex_bytes( *S ) ) };
    for ( const auto& l : OurKeyLines( st ) )
        lines.push_back( l );

    print_block( "Тест 3. Наш Sign() -> перевіряє сервер", lines );

    const auto answer = Ask( st, "Verification (відповідь сервера: true / false)" );
    if ( !answer || answer->empty() ) return Skip( st, "Тест 3" );

    Report( st, IsTrue( *answer ), "сервер визнав наш підпис вірним" );
}

void TestVerifyServerSignature( State& st ) {

    const auto key = ServerKey( st, false );
    if ( !key ) return Skip( st, "Тест 4: немає ключа сервера" );

    const BigInt M = RandomMessage( st, key->n );

    print_block( "Тест 4. Підписує сервер -> наш Verify()", {
                                                                "  Вкладка \"Sign\", тип \"Bytes\", кнопка \"Sign\".",
                                                                Srv( "Message", hex_bytes( M ) ),
                                                            } );

    const auto answer = Ask( st, "Signature із сервера" );
    if ( !answer || answer->empty() ) return Skip( st, "Тест 4" );

    const auto S = BigInt::FromHex( *answer );
    if ( !S ) return Report( st, false, "підпис не є числом в hex" );

    Report( st, Verify( M, *S, *key ), "ми визнали підпис сервера вірним" );
}

void TestReceiveKey( State& st ) {

    const auto key = ServerKey( st, false );
    if ( !key ) return Skip( st, "Тест 5: немає ключа сервера" );

    std::vector<std::string> lines = {
        "  Вкладка \"Send Key\", кнопка \"Send\". Тут сервер - відправник, ми - отримувач." };
    for ( const auto& l : OurKeyLines( st ) )
        lines.push_back( l );

    print_block( "Тест 5. Сервер надсилає ключ -> наш ReceiveKey()", lines );

    const auto k1 = Ask( st, "Key із сервера" );
    if ( !k1 || k1->empty() ) return Skip( st, "Тест 5" );

    const auto s1 = Ask( st, "Signature із сервера" );
    if ( !s1 || s1->empty() ) return Skip( st, "Тест 5" );

    const auto first = BigInt::FromHex( *k1 );
    const auto second = BigInt::FromHex( *s1 );

    if ( !first || !second ) return Report( st, false, "Key і Signature мають бути в hex" );

    const auto k = ReceiveKey( KeyPackage{ *first, *second }, st.ourPrivate, *key );

    if ( !k ) return Report( st, false, std::string( error_to_string( k.error() ) ) );

    std::println( "  наш ReceiveKey() повернув k = {}", hex_bytes( *k ) );
    Report( st, true, "ключ отримано, підпис сервера вірний" );
}

void TestSendKey( State& st ) {

    const auto key = ServerKey( st, true );
    if ( !key ) return Skip( st, "Тест 6: немає ключа сервера" );

    const BigInt k = RandomMessage( st, st.ourPublic.n );
    const auto package = SendKey( k, st.ourPrivate, *key );

    if ( !package ) return Report( st, false, "Тест 6: " + std::string( error_to_string( package.error() ) ) );

    std::vector<std::string> lines = { "  Вкладка \"Receive Key\", кнопка \"Receive\".",
                                       Srv( "Key", hex_bytes( package->k1 ) ),
                                       Srv( "Signature", hex_bytes( package->s1 ) ) };
    for ( const auto& l : OurKeyLines( st ) )
        lines.push_back( l );
    lines.push_back( "  Очікується, що сервер поверне Key = " + hex_bytes( k ) + " та Verification = true" );

    print_block( "Тест 6. Наш SendKey() -> приймає сервер", lines );

    const auto gotKey = Ask( st, "Key, яке повернув сервер" );
    if ( !gotKey || gotKey->empty() ) return Skip( st, "Тест 6" );

    const auto gotVerdict = Ask( st, "Verification (true / false)" );
    if ( !gotVerdict || gotVerdict->empty() ) return Skip( st, "Тест 6" );

    Report( st, SameNumber( *gotKey, k.ToHex() ), "сервер отримав той самий ключ k" );
    Report( st, IsTrue( *gotVerdict ), "сервер підтвердив наш підпис на ключі" );
}

void ShowOurKey( const State& st ) {

    print_block( "Наш відкритий ключ (абонент A)", {
                                                       Srv( "Modulus", hex_bytes( st.ourPublic.n ) ),
                                                       Srv( "Public exponent", hex_bytes( st.ourPublic.e ) ),
                                                       Srv( "біт n", std::to_string( st.ourPublic.n.BitLength() ) ),
                                                   } );
}

void ShowSummary( State& st ) {

    st.summaryShown = true;

    print_block( "Підсумок", {
                                 "  пройдено     : " + std::to_string( st.passed ),
                                 "  не пройдено  : " + std::to_string( st.failed ),
                                 "  пропущено    : " + std::to_string( st.skipped ),
                             } );
}

void ShowMenu() {

    print_block( "Ручна перевірка з тестовим сервером",
                 {
                     "  Сервер: http://asymcryptwebservice.appspot.com/?section=rsa",
                     "",
                     "  1  Наш Encrypt()      -> розшифровує сервер",
                     "  2  Шифрує сервер      -> наш Decrypt()",
                     "  3  Наш Sign()         -> перевіряє сервер",
                     "  4  Підписує сервер    -> наш Verify()",
                     "  5  Сервер надсилає ключ -> наш ReceiveKey()",
                     "  6  Наш SendKey()      -> приймає сервер",
                     "  7  Усі тести підряд",
                     "  8  Показати наш відкритий ключ",
                     "  9  Забути збережені ключі сервера",
                     "  0  Вихід",
                 } );
}

bool LoadOrCreateKeys( State& st ) {

    const std::filesystem::path dir = st.options.keysDir;
    const std::string pubPath = ( dir / "A.pub" ).string();
    const std::string privPath = ( dir / "A.key" ).string();

    const auto pub = LoadPublicKey( pubPath );
    const auto priv = LoadPrivateKey( privPath );

    if ( pub && priv ) {
        st.ourPublic = *pub;
        st.ourPrivate = *priv;
        std::println( "Ключі абонента A прочитано з теки '{}'.", st.options.keysDir );
        return true;
    }

    std::println( "Ключів у теці '{}' немає, створюю нові.", st.options.keysDir );

    auto pairs = GeneratePrimePairs( st.options.bits, *st.rng, st.options.rounds, st.options.strongPrimes );
    if ( !pairs ) {
        std::println( stderr, "Помилка генерації простих: {}", error_to_string( pairs.error() ) );
        return false;
    }

    auto a = GenerateKeyPair( pairs->p, pairs->q, *st.rng );
    auto b = GenerateKeyPair( pairs->p1, pairs->q1, *st.rng );

    if ( !a || !b ) {
        std::println( stderr, "Помилка генерації ключів." );
        return false;
    }

    std::filesystem::create_directories( dir );
    SavePublicKey( pubPath, a->publicKey );
    SavePrivateKey( privPath, a->privateKey );
    SavePublicKey( ( dir / "B.pub" ).string(), b->publicKey );
    SavePrivateKey( ( dir / "B.key" ).string(), b->privateKey );

    st.ourPublic = a->publicKey;
    st.ourPrivate = a->privateKey;
    return true;
}

}

int RunServerSession( const ServerOptions& options, BbsGenerator& rng ) {

    State st;
    st.options = options;
    st.rng = &rng;

    if ( !LoadOrCreateKeys( st ) ) return 1;

    ShowOurKey( st );

    while ( !st.endOfInput ) {

        ShowMenu();

        const auto choice = Ask( st, "Оберіть пункт" );
        if ( !choice ) break;

        if ( *choice == "0" || *choice == "q" ) break;
        if ( *choice >= "1" && *choice <= "7" && choice->size() == 1 ) st.summaryShown = false;

        if ( *choice == "1" )
            TestEncryptToServer( st );
        else if ( *choice == "2" )
            TestDecryptFromServer( st );
        else if ( *choice == "3" )
            TestSignToServer( st );
        else if ( *choice == "4" )
            TestVerifyServerSignature( st );
        else if ( *choice == "5" )
            TestReceiveKey( st );
        else if ( *choice == "6" )
            TestSendKey( st );
        else if ( *choice == "7" ) {
            TestEncryptToServer( st );
            if ( !st.endOfInput ) TestDecryptFromServer( st );
            if ( !st.endOfInput ) TestSignToServer( st );
            if ( !st.endOfInput ) TestVerifyServerSignature( st );
            if ( !st.endOfInput ) TestReceiveKey( st );
            if ( !st.endOfInput ) TestSendKey( st );
            ShowSummary( st );
        } else if ( *choice == "8" )
            ShowOurKey( st );
        else if ( *choice == "9" ) {
            st.serverSmall.reset();
            st.serverLarge.reset();
            std::println( "  Збережені ключі сервера забуто." );
        } else if ( !choice->empty() )
            std::println( "  Невідомий пункт: {}", *choice );
    }

    if ( !st.summaryShown && st.passed + st.failed + st.skipped > 0 ) ShowSummary( st );
    return st.failed == 0 ? 0 : 1;
}
