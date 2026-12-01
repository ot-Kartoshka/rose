#include <algorithm>
#include <bit>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <format>
#include <optional>
#include <print>
#include <string>
#include <vector>

#include "BigInt.hpp"
#include "Console.hpp"
#include "Errors.hpp"
#include "KeyFiles.hpp"
#include "NumberUtils.hpp"
#include "Primality.hpp"
#include "Random.hpp"
#include "Rsa.hpp"
#include "ServerSession.hpp"
#include "Sha256.hpp"

using Clock = std::chrono::steady_clock;

static double ms( Clock::time_point t0 ) noexcept {

    return std::chrono::duration<double, std::milli>( Clock::now() - t0 ).count();
}

static std::string bits_of( const BigInt& x ) {

    return std::to_string( x.BitLength() ) + " біт";
}

struct Args {

    enum class Mode : uint8_t {

        Help,
        Demo,
        GenPrime,
        Primality,
        KeyGen,
        Encrypt,
        Decrypt,
        Sign,
        Verify,
        SendKey,
        ReceiveKey,
        SignText,
        VerifyText,
        MakePub,
        Server,
        Benchmark,

    };

    Mode mode = Mode::Help;
    std::vector<std::string> positional;

    std::size_t bits = 256u;
    std::size_t rounds = 30u;
    std::optional<uint64_t> seed;
    bool random_e = false;
    bool plain_primes = false;
    bool show_rejected = false;

    bool error = false;
    std::string error_msg;
};

static std::optional<uint64_t> parse_uint( const std::string& s ) {

    uint64_t value = 0u;
    const auto [ptr, ec] = std::from_chars( s.data(), s.data() + s.size(), value );

    if ( ec != std::errc() || ptr != s.data() + s.size() ) return std::nullopt;
    return value;
}

static std::optional<BigInt> read_hex( const std::string& text, const char* name ) {

    const auto value = BigInt::FromHex( text );

    if ( !value ) {
        std::println( stderr, "Помилка ({}): {}", name, error_to_string( value.error() ) );
        return std::nullopt;
    }

    return *value;
}

static BbsGenerator make_generator( const Args& args ) {

    return args.seed ? BbsGenerator( *args.seed ) : BbsGenerator();
}

static std::vector<std::string> search_lines( const SearchLog& log ) {

    return {
        "  перевірено кандидатів      : " + std::to_string( log.tested ),
        "  відсіяно пробними діленнями : " + std::to_string( log.byTrialDivision ),
        "  відсіяно Міллером-Рабіном   : " + std::to_string( log.byMillerRabin ),
    };
}

static void print_rejected( const std::string& name, const SearchLog& log ) {

    std::vector<std::string> lines;

    for ( const auto& r : log.rejected ) {
        lines.push_back( "  " + r.value.ToHex() + "  -  " + r.reason );
    }

    if ( lines.empty() ) lines.push_back( "  (жодного)" );

    print_block( "Кандидати, не пройшли тест: " + name, lines );
}

static BigInt random_message( const BigInt& n, BbsGenerator& rng ) {

    return rng.NextInRange( BigInt( 1 ), n - BigInt( 1 ) );
}

static int run_genprime( const Args& args ) {

    std::size_t bits = args.bits;

    if ( !args.positional.empty() ) {

        const auto parsed = parse_uint( args.positional[0] );

        if ( !parsed ) {
            std::println( stderr, "Помилка: довжина має бути натуральним числом." );
            return 1;
        }

        bits = *parsed;
    }

    BbsGenerator rng = make_generator( args );
    SearchLog log;

    const auto t0 = Clock::now();
    const auto prime = args.plain_primes ? GeneratePrime( bits, rng, args.rounds, &log )
                                         : GenerateStrongPrime( bits, rng, args.rounds, &log );
    double elapsed = ms( t0 );

    if ( !prime ) {
        std::println( stderr, "Помилка: {}", error_to_string( prime.error() ) );
        return 1;
    }

    std::vector<std::string> lines = {
        field( "p", prime->ToHex() ),
        field( "dec", prime->ToDec() ),
        field( "біт", std::to_string( prime->BitLength() ) ),
        field( "тип", args.plain_primes ? "просте" : "\"гарне\": p = 2*i*p' + 1" ),
        field( "час", std::format( "{:.3f} мс", elapsed ) ),
    };

    for ( const auto& l : search_lines( log ) )
        lines.push_back( l );

    print_block( "Просте число", lines );

    if ( args.show_rejected ) print_rejected( "p", log );
    return 0;
}

static int run_primality( const std::string& text, const Args& args ) {

    const auto parsed = BigInt::Parse( text );

    if ( !parsed ) {
        std::println( stderr, "Помилка парсингу: {}", error_to_string( parsed.error() ) );
        return 1;
    }

    const BigInt& n = *parsed;
    BbsGenerator rng = make_generator( args );

    print_block( "Вхідне число", {
                                     field( "dec", n.ToDec() ),
                                     field( "hex", n.ToHex() ),
                                     field( "біт", std::to_string( n.BitLength() ) ),
                                 } );

    std::vector<std::string> lines;

    auto t0 = Clock::now();
    uint32_t divisor = TrialDivisionPascal( n );
    double t_trial = ms( t0 );

    lines.push_back( std::format(
        "  Пробні ділення (Паскаль) : {}  ({:.3f} мс)",
        divisor ? "ділиться на " + std::to_string( divisor ) : std::string( "дільників < 1000 немає" ), t_trial ) );

    t0 = Clock::now();
    bool fermat = FermatTest( n, args.rounds, rng );
    lines.push_back( std::format( "  Ферма                    : {}  ({:.3f} мс, k={})", fermat ? "ПРОСТЕ" : "СКЛАДЕНЕ",
                                  ms( t0 ), args.rounds ) );

    t0 = Clock::now();
    bool ss = SolovayStrassenTest( n, args.rounds, rng );
    lines.push_back( std::format( "  Соловей-Штрассен         : {}  ({:.3f} мс, k={})", ss ? "ПРОСТЕ" : "СКЛАДЕНЕ",
                                  ms( t0 ), args.rounds ) );

    t0 = Clock::now();
    bool mr = MillerRabinTest( n, args.rounds, rng );
    lines.push_back( std::format( "  Міллер-Рабін             : {}  ({:.3f} мс, k={})", mr ? "ПРОСТЕ" : "СКЛАДЕНЕ",
                                  ms( t0 ), args.rounds ) );

    print_block( "Тести простоти", lines );
    return 0;
}

struct Setup {

    PrimePairs pairs;
    KeyPair a;
    KeyPair b;
};

static std::optional<Setup> make_setup( const Args& args, BbsGenerator& rng ) {

    auto pairs = GeneratePrimePairs( args.bits, rng, args.rounds, !args.plain_primes );

    if ( !pairs ) {
        std::println( stderr, "Помилка генерації простих: {}", error_to_string( pairs.error() ) );
        return std::nullopt;
    }

    const ExponentMode mode = args.random_e ? ExponentMode::Random : ExponentMode::Fixed;

    auto a = GenerateKeyPair( pairs->p, pairs->q, rng, mode );
    auto b = GenerateKeyPair( pairs->p1, pairs->q1, rng, mode );

    if ( !a || !b ) {
        std::println( stderr, "Помилка генерації ключів: {}", error_to_string( !a ? a.error() : b.error() ) );
        return std::nullopt;
    }

    return Setup{ std::move( *pairs ), std::move( *a ), std::move( *b ) };
}

static int run_keygen( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    const auto setup = make_setup( args, rng );
    if ( !setup ) return 1;

    const std::filesystem::path dir = args.positional[0];
    std::filesystem::create_directories( dir );

    const std::vector<std::pair<std::string, const KeyPair*>> users = { { "A", &setup->a }, { "B", &setup->b } };
    std::vector<std::string> lines;

    for ( const auto& [name, keys] : users ) {

        const std::string pub = ( dir / ( name + ".pub" ) ).string();
        const std::string priv = ( dir / ( name + ".key" ) ).string();

        const auto r1 = SavePublicKey( pub, keys->publicKey );
        const auto r2 = SavePrivateKey( priv, keys->privateKey );

        if ( !r1 || !r2 ) {
            std::println( stderr, "Помилка: {}", error_to_string( !r1 ? r1.error() : r2.error() ) );
            return 1;
        }

        lines.push_back( "  " + name + ": " + pub + ", " + priv + "  (n: " + bits_of( keys->publicKey.n ) + ")" );
    }

    print_block( "Ключі збережено", lines );
    return 0;
}

static int run_demo( const Args& args ) {

    BbsGenerator rng = make_generator( args );
    bool all_ok = true;

    print_block( "Параметри",
                 {
                     field( "біт", std::to_string( args.bits ) + " (довжина кожного з p, q, p1, q1)" ),
                     field( "тест", "пробні ділення (Паскаль) + Міллер-Рабін, k = " + std::to_string( args.rounds ) ),
                     field( "датчик", "BBS_bytes з практикуму №1, зерно: " +
                                          ( args.seed ? std::to_string( *args.seed ) : std::string( "випадкове" ) ) ),
                     field( "прості", args.plain_primes ? "звичайні" : "\"гарні\": p = 2*i*p' + 1" ),
                     field( "e", args.random_e ? "випадкове, gcd(e, phi(n)) = 1" : "2^16 + 1" ),
                 } );

    const auto t_setup = Clock::now();
    const auto setup = make_setup( args, rng );
    if ( !setup ) return 1;
    double setup_ms = ms( t_setup );

    const PrimePairs& pp = setup->pairs;
    const KeyPair& A = setup->a;
    const KeyPair& B = setup->b;

    const std::vector<std::pair<std::string, const BigInt*>> primes = {
        { "p", &pp.p }, { "q", &pp.q }, { "p1", &pp.p1 }, { "q1", &pp.q1 } };

    for ( std::size_t i = 0u; i < primes.size(); ++i ) {

        std::vector<std::string> lines = { field( primes[i].first, primes[i].second->ToHex() ),
                                           field( "біт", std::to_string( primes[i].second->BitLength() ) ) };
        for ( const auto& l : search_lines( pp.logs[i] ) )
            lines.push_back( l );

        print_block( "Просте число " + primes[i].first, lines );
        if ( args.show_rejected ) print_rejected( primes[i].first, pp.logs[i] );
    }

    bool order_ok = A.publicKey.n <= B.publicKey.n;
    all_ok = all_ok && order_ok;

    print_block( "Умова pq <= p1q1", {
                                         field( "pq", A.publicKey.n.ToHex() ),
                                         field( "p1q1", B.publicKey.n.ToHex() ),
                                         "  pq <= p1q1  " + verdict( order_ok ),
                                     } );

    const std::vector<std::pair<std::string, const KeyPair*>> users = { { "A", &A }, { "B", &B } };

    for ( const auto& [name, keys] : users ) {

        print_block( "Ключі абонента " + name, {
                                                   field( "p", keys->privateKey.p.ToHex() ),
                                                   field( "q", keys->privateKey.q.ToHex() ),
                                                   field( "n", keys->publicKey.n.ToHex() ),
                                                   field( "phi(n)", EulerPhi( keys->privateKey ).ToHex() ),
                                                   field( "e", keys->publicKey.e.ToHex() ),
                                                   field( "d", keys->privateKey.d.ToHex() ),
                                                   field( "біт n", std::to_string( keys->publicKey.n.BitLength() ) ),
                                               } );
    }

    std::println( "  час генерації простих і ключів: {:.1f} мс\n", setup_ms );

    for ( const auto& [name, keys] : users ) {

        const BigInt M = random_message( keys->publicKey.n, rng );
        const auto C = Encrypt( M, keys->publicKey );

        std::expected<BigInt, Error> back = std::unexpected( Error::InvalidInput );
        std::expected<BigInt, Error> plain = std::unexpected( Error::InvalidInput );

        if ( C ) {
            back = Decrypt( *C, keys->privateKey );
            plain = DecryptPlain( *C, keys->privateKey );
        }

        bool ok = C && back && plain && *back == M && *plain == M;
        all_ok = all_ok && ok;

        print_block( "Шифрування для абонента " + name, {
                                                            field( "M", M.ToHex() ),
                                                            field( "C", C ? C->ToHex() : "-" ),
                                                            field( "M'", back ? back->ToHex() : "-" ),
                                                            "  M' = M  " + verdict( ok ),
                                                        } );
    }

    for ( const auto& [name, keys] : users ) {

        const BigInt M = random_message( keys->publicKey.n, rng );
        const auto S = Sign( M, keys->privateKey );

        bool good = S && Verify( M, *S, keys->publicKey );
        bool tampered = S && !Verify( M + BigInt( 1 ), *S, keys->publicKey );
        all_ok = all_ok && good && tampered;

        print_block(
            "Цифровий підпис абонента " + name,
            {
                field( "M", M.ToHex() ),
                field( "S", S ? S->ToHex() : "-" ),
                "  перевірка (M, S)       : " + std::string( good ? "підпис вірний" : "підпис НЕВІРНИЙ" ) + "  " +
                    verdict( good ),
                "  перевірка (M + 1, S)   : " + std::string( tampered ? "підпис відхилено" : "підпис ПРИЙНЯТО" ) +
                    "  " + verdict( tampered ),
            } );
    }

    {
        const std::string text = "Комп'ютерний практикум №2, RSA";
        const std::vector<uint8_t> bytes( text.begin(), text.end() );
        const BigInt h = BigInt::FromBytes( Sha256( bytes ) );

        const auto S = SignData( bytes, A.privateKey );
        bool good = S && VerifyData( bytes, *S, A.publicKey );

        std::string changed = text;
        changed.back() = 'B';
        bool tampered = S && !VerifyData( std::vector<uint8_t>( changed.begin(), changed.end() ), *S, A.publicKey );

        all_ok = all_ok && good && tampered;

        print_block( "Підпис геш-значення (SHA-256), абонент A",
                     {
                         field( "текст", text ),
                         field( "H(M)", h.ToHex() ),
                         field( "S", S ? S->ToHex() : "-" ),
                         "  перевірка оригіналу         : " + verdict( good ),
                         "  перевірка зміненого тексту  : " + std::string( tampered ? "відхилено" : "ПРИЙНЯТО" ) +
                             "  " + verdict( tampered ),
                     } );
    }

    const BigInt k = random_message( A.publicKey.n, rng );
    const auto S = Sign( k, A.privateKey );
    const auto package = SendKey( k, A.privateKey, B.publicKey );

    if ( !S || !package ) {
        std::println( stderr, "Помилка протоколу: {}", error_to_string( !S ? S.error() : package.error() ) );
        return 1;
    }

    print_block( "Розсилання ключів: крок 1 (абонент A)", {
                                                              field( "k", k.ToHex() ),
                                                              field( "S", S->ToHex() ),
                                                              "        S  = k^d mod n",
                                                              field( "k1", package->k1.ToHex() ),
                                                              "        k1 = k^e1 mod n1",
                                                              field( "S1", package->s1.ToHex() ),
                                                              "        S1 = S^e1 mod n1",
                                                              "  A відправляє B повідомлення (k1, S1)",
                                                          } );

    const auto kB = Decrypt( package->k1, B.privateKey );
    const auto SB = Decrypt( package->s1, B.privateKey );
    const auto received = ReceiveKey( *package, B.privateKey, A.publicKey );

    bool confidentiality = kB && SB && *kB == k && *SB == *S;
    bool authentic = kB && SB && Verify( *kB, *SB, A.publicKey );
    bool final_ok = received && *received == k;
    all_ok = all_ok && confidentiality && authentic && final_ok;

    print_block( "Розсилання ключів: крок 2 (абонент B)",
                 {
                     field( "k", kB ? kB->ToHex() : "-" ),
                     "        k = k1^d1 mod n1   (конфіденційність)  " + verdict( confidentiality ),
                     field( "S", SB ? SB->ToHex() : "-" ),
                     "        S = S1^d1 mod n1",
                     "        k = S^e mod n      (автентифікація)    " + verdict( authentic ),
                     "  ReceiveKey повернула k                       " + verdict( final_ok ),
                 } );

    KeyPackage damaged = *package;
    damaged.s1 = ( damaged.s1 + BigInt( 1 ) ) % B.publicKey.n;
    const auto rejected = ReceiveKey( damaged, B.privateKey, A.publicKey );

    const auto reverse = SendKey( k, B.privateKey, A.publicKey );
    bool reverse_blocked = !reverse && reverse.error() == Error::ModulusTooSmall;

    all_ok = all_ok && !rejected && reverse_blocked;

    print_block( "Протокол: негативні перевірки",
                 {
                     "  підроблений S1   : " +
                         ( rejected ? std::string( "ПРИЙНЯТО" ) : std::string( error_to_string( rejected.error() ) ) ) +
                         "  " + verdict( !rejected ),
                     "  B -> A (n1 < n)  : " +
                         ( reverse ? std::string( "ДОЗВОЛЕНО" ) : std::string( error_to_string( reverse.error() ) ) ) +
                         "  " + verdict( reverse_blocked ),
                 } );

    std::println( "{}", all_ok ? "Усі перевірки пройдені." : "Є помилки в перевірках!" );
    return all_ok ? 0 : 1;
}

static std::optional<PublicKey> read_public( const std::string& path ) {

    const auto key = LoadPublicKey( path );

    if ( !key ) {
        std::println( stderr, "Помилка ({}): {}", path, error_to_string( key.error() ) );
        return std::nullopt;
    }

    return *key;
}

static std::optional<PrivateKey> read_private( const std::string& path ) {

    const auto key = LoadPrivateKey( path );

    if ( !key ) {
        std::println( stderr, "Помилка ({}): {}", path, error_to_string( key.error() ) );
        return std::nullopt;
    }

    return *key;
}

static int run_make_pub( const Args& args ) {

    const auto n = read_hex( args.positional[1], "n" );
    const auto e = read_hex( args.positional[2], "e" );
    if ( !n || !e ) return 1;

    const auto saved = SavePublicKey( args.positional[0], PublicKey{ *n, *e } );

    if ( !saved ) {
        std::println( stderr, "Помилка: {}", error_to_string( saved.error() ) );
        return 1;
    }

    print_block( "Відкритий ключ збережено",
                 { field( "файл", args.positional[0] ), field( "n", n->ToHex() ), field( "e", e->ToHex() ),
                   field( "біт n", std::to_string( n->BitLength() ) ) } );
    return 0;
}

static int run_encrypt( const Args& args ) {

    const auto key = read_public( args.positional[0] );
    const auto M = read_hex( args.positional[1], "M" );
    if ( !key || !M ) return 1;

    const auto C = Encrypt( *M, *key );

    if ( !C ) {
        std::println( stderr, "Помилка: {}", error_to_string( C.error() ) );
        return 1;
    }

    print_block( "Шифрування", { field( "M", hex_bytes( *M ) ), field( "C", hex_bytes( *C ) ) } );
    return 0;
}

static int run_decrypt( const Args& args ) {

    const auto key = read_private( args.positional[0] );
    const auto C = read_hex( args.positional[1], "C" );
    if ( !key || !C ) return 1;

    const auto M = Decrypt( *C, *key );

    if ( !M ) {
        std::println( stderr, "Помилка: {}", error_to_string( M.error() ) );
        return 1;
    }

    print_block( "Розшифрування", { field( "C", hex_bytes( *C ) ), field( "M", hex_bytes( *M ) ) } );
    return 0;
}

static int run_sign( const Args& args ) {

    const auto key = read_private( args.positional[0] );
    const auto M = read_hex( args.positional[1], "M" );
    if ( !key || !M ) return 1;

    const auto S = Sign( *M, *key );

    if ( !S ) {
        std::println( stderr, "Помилка: {}", error_to_string( S.error() ) );
        return 1;
    }

    print_block( "Підпис", { field( "M", hex_bytes( *M ) ), field( "S", hex_bytes( *S ) ) } );
    return 0;
}

static int run_verify( const Args& args ) {

    const auto key = read_public( args.positional[0] );
    const auto M = read_hex( args.positional[1], "M" );
    const auto S = read_hex( args.positional[2], "S" );
    if ( !key || !M || !S ) return 1;

    bool ok = Verify( *M, *S, *key );

    print_block( "Перевірка підпису", { field( "M", hex_bytes( *M ) ), field( "S", hex_bytes( *S ) ),
                                        ok ? "  підпис вірний" : "  підпис хибний" } );
    return ok ? 0 : 1;
}

static int run_send_key( const Args& args ) {

    const auto sender = read_private( args.positional[0] );
    const auto receiver = read_public( args.positional[1] );
    const auto k = read_hex( args.positional[2], "k" );
    if ( !sender || !receiver || !k ) return 1;

    const auto package = SendKey( *k, *sender, *receiver );

    if ( !package ) {
        std::println( stderr, "Помилка: {}", error_to_string( package.error() ) );
        return 1;
    }

    print_block( "Відправлення ключа", { field( "k", hex_bytes( *k ) ), field( "k1", hex_bytes( package->k1 ) ),
                                         field( "S1", hex_bytes( package->s1 ) ) } );
    return 0;
}

static int run_receive_key( const Args& args ) {

    const auto receiver = read_private( args.positional[0] );
    const auto sender = read_public( args.positional[1] );
    const auto k1 = read_hex( args.positional[2], "k1" );
    const auto s1 = read_hex( args.positional[3], "S1" );
    if ( !receiver || !sender || !k1 || !s1 ) return 1;

    const auto k = ReceiveKey( KeyPackage{ *k1, *s1 }, *receiver, *sender );

    if ( !k ) {
        std::println( stderr, "Помилка: {}", error_to_string( k.error() ) );
        return 1;
    }

    print_block( "Отримання ключа", { field( "k1", hex_bytes( *k1 ) ), field( "S1", hex_bytes( *s1 ) ),
                                      field( "k", hex_bytes( *k ) ), "  підпис відправника вірний" } );
    return 0;
}

static int run_sign_text( const Args& args ) {

    const auto key = read_private( args.positional[0] );
    if ( !key ) return 1;

    const std::string& text = args.positional[1];
    const std::vector<uint8_t> bytes( text.begin(), text.end() );

    const auto S = SignData( bytes, *key );

    if ( !S ) {
        std::println( stderr, "Помилка: {}", error_to_string( S.error() ) );
        return 1;
    }

    print_block( "Підпис тексту (SHA-256 + RSA)", { field( "H(M)", hex_bytes( BigInt::FromBytes( Sha256( bytes ) ) ) ),
                                                    field( "S", hex_bytes( *S ) ) } );
    return 0;
}

static int run_verify_text( const Args& args ) {

    const auto key = read_public( args.positional[0] );
    const auto S = read_hex( args.positional[2], "S" );
    if ( !key || !S ) return 1;

    const std::string& text = args.positional[1];
    bool ok = VerifyData( std::vector<uint8_t>( text.begin(), text.end() ), *S, *key );

    print_block( "Перевірка підпису тексту", { ok ? "  підпис вірний" : "  підпис хибний" } );
    return ok ? 0 : 1;
}

static int run_server( const Args& args ) {

    BbsGenerator rng = make_generator( args );

    ServerOptions options;
    if ( !args.positional.empty() ) options.keysDir = args.positional[0];
    options.bits = args.bits;
    options.rounds = args.rounds;
    options.strongPrimes = !args.plain_primes;

    return RunServerSession( options, rng );
}

static void bench_generation( const Args& args ) {

    std::vector<std::string> lines = { "  " + str_ljust( "біт", 6u ) + str_ljust( "тип", 12u ) +
                                       str_ljust( "час, мс", 12u ) + "кандидатів" };

    for ( const std::size_t bits : { 128u, 256u, 512u } ) {

        for ( const bool strong : { false, true } ) {

            BbsGenerator rng( 2024u );
            SearchLog log;

            const auto t0 = Clock::now();
            const auto prime = strong ? GenerateStrongPrime( bits, rng, args.rounds, &log )
                                      : GeneratePrime( bits, rng, args.rounds, &log );
            double elapsed = ms( t0 );

            lines.push_back(
                "  " + str_ljust( std::to_string( bits ), 6u ) + str_ljust( strong ? "гарне" : "просте", 12u ) +
                str_ljust( prime ? std::format( "{:.2f}", elapsed ) : "-", 12u ) + std::to_string( log.tested ) );
        }
    }

    print_block( "Бенчмарк: генерація простих чисел", lines );
}

static void bench_tests( const Args& args ) {

    const std::vector<std::pair<std::string, std::string>> samples = {
        { "561 (Кармайкл)", "561" },
        { "Кармайкл, 131 біт", "1461076567534861194635864824296931149169" },
        { "Кармайкл, 248 біт", "390198262928728491356441577119472108874521383062973695918811599224557399641" },
        { "2^127 - 1 (просте)", "170141183460469231731687303715884105727" },
    };

    std::vector<std::string> lines = { "  " + str_ljust( "число", 22u ) + str_ljust( "Ферма", 12u ) +
                                       str_ljust( "Соловей-Штрассен", 20u ) + "Міллер-Рабін" };

    for ( const auto& [name, text] : samples ) {

        const BigInt n = BigInt::Parse( text ).value();
        BbsGenerator rng( 7u );

        const std::string f = FermatTest( n, args.rounds, rng ) ? "просте" : "складене";
        const std::string s = SolovayStrassenTest( n, args.rounds, rng ) ? "просте" : "складене";
        const std::string m = MillerRabinTest( n, args.rounds, rng ) ? "просте" : "складене";

        lines.push_back( "  " + str_ljust( name, 22u ) + str_ljust( f, 12u ) + str_ljust( s, 20u ) + m );
    }

    print_block( "Бенчмарк: тести простоти (k = " + std::to_string( args.rounds ) + ")", lines );
}

static void bench_rsa( const Args& args ) {

    std::vector<std::string> lines = { "  " + str_ljust( "біт n", 8u ) + str_ljust( "Encrypt", 11u ) +
                                       str_ljust( "Decrypt (КТЛ)", 16u ) + str_ljust( "Decrypt (без КТЛ)", 20u ) +
                                       "Verify" };

    for ( const std::size_t bits : { 256u, 512u } ) {

        BbsGenerator rng( 99u );
        const auto p = GeneratePrime( bits, rng, args.rounds );
        const auto q = GeneratePrime( bits, rng, args.rounds );
        if ( !p || !q ) continue;

        const auto keys = GenerateKeyPair( *p, *q, rng );
        if ( !keys ) continue;

        constexpr int repeats = 50;
        const BigInt M = random_message( keys->publicKey.n, rng );
        const BigInt C = Encrypt( M, keys->publicKey ).value();
        const BigInt S = Sign( M, keys->privateKey ).value();

        auto measure = [&]( auto&& operation ) {
            const auto t0 = Clock::now();
            for ( int i = 0; i < repeats; ++i )
                operation();
            return ms( t0 ) / repeats;
        };

        double t_enc = measure( [&] { (void)Encrypt( M, keys->publicKey ); } );
        double t_crt = measure( [&] { (void)Decrypt( C, keys->privateKey ); } );
        double t_plain = measure( [&] { (void)DecryptPlain( C, keys->privateKey ); } );
        double t_ver = measure( [&] { (void)Verify( M, S, keys->publicKey ); } );

        lines.push_back( "  " + str_ljust( std::to_string( keys->publicKey.n.BitLength() ), 8u ) +
                         str_ljust( std::format( "{:.3f}", t_enc ), 11u ) +
                         str_ljust( std::format( "{:.3f}", t_crt ), 16u ) +
                         str_ljust( std::format( "{:.3f}", t_plain ), 20u ) + std::format( "{:.3f}", t_ver ) );
    }

    print_block( "Бенчмарк: RSA, середній час операції, мс", lines );
}

static void bench_generator() {

    constexpr std::size_t count = 200'000u;

    BbsGenerator rng( 1u );
    std::vector<std::size_t> freq( 256u, 0u );
    std::size_t ones = 0u;

    for ( std::size_t i = 0u; i < count; ++i ) {

        uint8_t byte = rng.NextByte();
        ++freq[byte];
        ones += static_cast<std::size_t>( std::popcount( byte ) );
    }

    double expected = static_cast<double>( count ) / 256.0;
    double chi = 0.0;

    for ( const std::size_t f : freq )
        chi += ( f - expected ) * ( f - expected ) / expected;

    double bits = 8.0 * count;
    double z = ( ones - bits / 2.0 ) / ( std::sqrt( bits ) / 2.0 );

    bool chi_ok = chi > 255.0 - 3.0 * std::sqrt( 510.0 ) && chi < 255.0 + 3.0 * std::sqrt( 510.0 );
    bool mono_ok = std::fabs( z ) < 3.0;

    print_block(
        "Бенчмарк: статистика BBS (" + std::to_string( count ) + " байтів)",
        {
            std::format( "  chi^2 за байтами      = {:.1f}   (очікується 255 +/- 68)  {}", chi, verdict( chi_ok ) ),
            std::format( "  монобітний тест z  = {:.3f}  (очікується |z| < 3)   {}", z, verdict( mono_ok ) ),
        } );
}

static int run_benchmark( const Args& args ) {

    bench_generation( args );
    bench_tests( args );
    bench_rsa( args );
    bench_generator();

    return 0;
}

static void print_help( const std::string& prog ) {

    const std::vector<std::string> lines = {

        "Використання: " + prog + " --demo [ОПЦІЇ]",
        "              " + prog + " --genprime [БІТ]",
        "              " + prog + " --primality ЧИСЛО",
        "              " + prog + " --keygen ТЕКА",
        "              " + prog + " --benchmark",
        "",
        "ПОВНИЙ ПРОГІН ПРАКТИКУМУ:",
        "  --demo         Прості p, q, p1, q1 -> ключі A і B -> шифрування,",
        "                 підпис, протокол розсилання ключів (з перевірками)",
        "",
        "ПРОСТІ ЧИСЛА:",
        "  --genprime     Згенерувати просте число заданої довжини",
        "  --primality    Тести: пробні ділення, Ферма, Соловей-Штрассен, Міллер-Рабін",
        "",
        "КЛЮЧІ ТА ОПЕРАЦІЇ (значення в hex, ключі - файли з --keygen):",
        "  --keygen ТЕКА                     Створити ТЕКА/A.pub, A.key, B.pub, B.key",
        "  --encrypt PUB M                   Encrypt()",
        "  --decrypt KEY C                   Decrypt()",
        "  --sign KEY M                      Sign()",
        "  --verify PUB M S                  Verify()",
        "  --send-key KEY_A PUB_B k          SendKey()",
        "  --receive-key KEY_B PUB_A k1 S1   ReceiveKey()",
        "  --sign-text KEY \"текст\"           Підпис SHA-256 від тексту",
        "  --verify-text PUB \"текст\" S       Перевірка підпису тексту",
        "  --make-pub FILE N E               Створити файл відкритого ключа (напр. ключ сервера)",
        "  --server [ТЕКА]                   Ручна перевірка з тестовим сервером (меню)",
        "",
        "ОПЦІЇ:",
        "  --bits N         Довжина кожного простого (за замовчуванням 256)",
        "  --rounds K       Кількість основ у тестах простоти (за замовчуванням 30)",
        "  --seed S         Зерно BBS (для відтворюваного звіту)",
        "  --random-e       Випадкове e замість 2^16 + 1",
        "  --plain-primes   Звичайні прості замість p = 2ip' + 1",
        "  --show-rejected  Показати кандидатів, що не пройшли тест простоти",
        "  -b, --benchmark  Порівняння швидкості та перевірка датчика",
        "  -h, --help       Ця довідка",
        "",
        "СТЕНД (ЧАТ):",
        "  rose_server --port 4433 [--step] [--once] Запуск сервера",
        "  rose_client --host АДРЕСА --port 4433     Запуск клієнта",
        "",
        "ПРИКЛАДИ:",
        "  " + prog + " --demo --seed 42",
        "  " + prog + " --demo --bits 512 --random-e --show-rejected",
        "  " + prog + " --genprime 256",
        "  " + prog + " --primality 170141183460469231731687303715884105727",
        "  " + prog + " --keygen keys",
        "  " + prog + " --encrypt keys/B.pub 1F2E3D",
        "",
        "ПРИКЛАД СТЕНДУ (FOR DOCKER):",
        "  docker run --rm -it -p 4433:4433 --entrypoint /usr/local/bin/rose_server otkartoshka/rose",
        "  docker run --rm -it --entrypoint /usr/local/bin/rose_client otkartoshka/rose --host host.docker.internal --port 4433",


    };

    std::size_t cw = 0u;
    for ( const auto& l : lines )
        cw = std::max( cw, utf8_width( l ) );
    auto [title_line, TW] = make_section_title( "Довідка", cw + 4u );
    std::size_t cw_box = TW > 4u ? TW - 4u : cw;
    std::println( "{}", title_line );
    for ( const auto& l : lines )
        std::println( "• {} •", str_ljust( l, cw_box ) );
    std::println( "{}", make_border( TW ) );
}

static std::size_t needed_args( Args::Mode mode ) {

    switch ( mode ) {

    case Args::Mode::KeyGen:
    case Args::Mode::Primality:
        return 1u;
    case Args::Mode::Encrypt:
    case Args::Mode::Decrypt:
    case Args::Mode::Sign:
    case Args::Mode::SignText:
        return 2u;
    case Args::Mode::Verify:
    case Args::Mode::SendKey:
    case Args::Mode::MakePub:
    case Args::Mode::VerifyText:
        return 3u;
    case Args::Mode::ReceiveKey:
        return 4u;
    default:
        return 0u;
    }
}

static Args parse_args( int argc, char** argv ) {

    Args a;

    auto fail = [&]( const std::string& msg ) {
        a.error = true;
        a.error_msg = msg;
    };

    for ( int i = 1; i < argc; ++i ) {
        const std::string arg = argv[i];

        if ( arg == "-h" || arg == "--help" ) {
            a.mode = Args::Mode::Help;
            return a;
        } else if ( arg == "--demo" )
            a.mode = Args::Mode::Demo;
        else if ( arg == "--genprime" )
            a.mode = Args::Mode::GenPrime;
        else if ( arg == "-p" || arg == "--primality" )
            a.mode = Args::Mode::Primality;
        else if ( arg == "--keygen" )
            a.mode = Args::Mode::KeyGen;
        else if ( arg == "--encrypt" )
            a.mode = Args::Mode::Encrypt;
        else if ( arg == "--decrypt" )
            a.mode = Args::Mode::Decrypt;
        else if ( arg == "--sign" )
            a.mode = Args::Mode::Sign;
        else if ( arg == "--verify" )
            a.mode = Args::Mode::Verify;
        else if ( arg == "--send-key" )
            a.mode = Args::Mode::SendKey;
        else if ( arg == "--receive-key" )
            a.mode = Args::Mode::ReceiveKey;
        else if ( arg == "--sign-text" )
            a.mode = Args::Mode::SignText;
        else if ( arg == "--verify-text" )
            a.mode = Args::Mode::VerifyText;
        else if ( arg == "--make-pub" )
            a.mode = Args::Mode::MakePub;
        else if ( arg == "--server" )
            a.mode = Args::Mode::Server;
        else if ( arg == "-b" || arg == "--benchmark" )
            a.mode = Args::Mode::Benchmark;

        else if ( arg == "--random-e" )
            a.random_e = true;
        else if ( arg == "--plain-primes" )
            a.plain_primes = true;
        else if ( arg == "--show-rejected" )
            a.show_rejected = true;

        else if ( arg == "--bits" || arg == "--rounds" || arg == "--seed" ) {

            if ( i + 1 >= argc ) {
                fail( "Після " + arg + " очікується число." );
                return a;
            }

            const auto value = parse_uint( argv[++i] );
            if ( !value ) {
                fail( "Некоректне значення для " + arg + "." );
                return a;
            }

            if ( arg == "--bits" )
                a.bits = static_cast<std::size_t>( *value );
            else if ( arg == "--rounds" )
                a.rounds = static_cast<std::size_t>( *value );
            else
                a.seed = *value;
        }

        else if ( !arg.empty() && ( arg.front() != '-' || arg.size() == 1u ) )
            a.positional.push_back( arg );

        else {
            fail( "Невідомий аргумент: " + arg );
            return a;
        }
    }

    return a;
}

int main( int argc, char** argv ) {

    const std::string prog = ( argc > 0 ) ? argv[0] : "./rose";
    if ( argc < 2 ) {
        print_help( prog );
        return 0;
    }

    const Args args = parse_args( argc, argv );

    if ( args.error ) {

        std::println( stderr, "Помилка: {}", args.error_msg );
        std::println( stderr, "Запустіть {} --help для довідки.", prog );

        return 1;
    }

    if ( args.bits < 32u ) {
        std::println( stderr, "Помилка: довжина простих має бути не менше 32 біт." );
        return 1;
    }

    if ( args.rounds == 0u ) {
        std::println( stderr, "Помилка: кількість раундів має бути додатною." );
        return 1;
    }

    if ( args.positional.size() < needed_args( args.mode ) ) {

        std::println( stderr, "Помилка: для цього режиму потрібно аргументів: {}.", needed_args( args.mode ) );
        std::println( stderr, "Запустіть {} --help для довідки.", prog );

        return 1;
    }

    switch ( args.mode ) {

    case Args::Mode::Help:
        print_help( prog );
        return 0;
    case Args::Mode::Demo:
        return run_demo( args );
    case Args::Mode::GenPrime:
        return run_genprime( args );
    case Args::Mode::Primality:
        return run_primality( args.positional[0], args );
    case Args::Mode::KeyGen:
        return run_keygen( args );
    case Args::Mode::Encrypt:
        return run_encrypt( args );
    case Args::Mode::Decrypt:
        return run_decrypt( args );
    case Args::Mode::Sign:
        return run_sign( args );
    case Args::Mode::Verify:
        return run_verify( args );
    case Args::Mode::SendKey:
        return run_send_key( args );
    case Args::Mode::ReceiveKey:
        return run_receive_key( args );
    case Args::Mode::SignText:
        return run_sign_text( args );
    case Args::Mode::VerifyText:
        return run_verify_text( args );
    case Args::Mode::MakePub:
        return run_make_pub( args );
    case Args::Mode::Server:
        return run_server( args );
    case Args::Mode::Benchmark:
        return run_benchmark( args );
    }

    return 0;
}
