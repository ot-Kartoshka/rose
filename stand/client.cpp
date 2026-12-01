#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <print>
#include <stdexcept>
#include <string>

#include "Chat.hpp"
#include "Console.hpp"
#include "KeyFiles.hpp"
#include "Net.hpp"

namespace {

void PrintUsage( const char* prog ) {

    std::println( stderr,
                  "Використання: {} --host <адреса> --port <N> [--keys <тека>] [--bits <N>] [--seed <N>] [--step]",
                  prog );
    std::println( stderr, "  --host   адреса сервера (за замовчуванням 127.0.0.1)" );
    std::println( stderr, "  --port   порт сервера (за замовчуванням 4433)" );
    std::println( stderr, "  --keys   тека з ключами client.pub / client.key (створюються, якщо їх немає)" );
    std::println( stderr, "  --bits   довжина кожного простого при створенні ключів (за замовчуванням 256)" );
    std::println( stderr, "  --seed   зерно датчика (для відтворюваності)" );
    std::println( stderr, "  --step   зупинятись після кожного кроку рукостискання (Enter - далі)" );
}

}

int main( int argc, char** argv ) {

    std::string host = "127.0.0.1";
    int port = 4433;
    std::string keysDir = "keys";
    size_t bits = 256;
    std::optional<uint64_t> seed;
    bool step = false;

    try {
        for ( int i = 1; i < argc; ++i ) {

            const std::string arg = argv[i];
            auto next = [&]() -> std::string {
                if ( i + 1 >= argc ) throw std::invalid_argument( "missing value" );
                return argv[++i];
            };

            if ( arg == "--host" )
                host = next();
            else if ( arg == "--port" )
                port = std::stoi( next() );
            else if ( arg == "--keys" )
                keysDir = next();
            else if ( arg == "--bits" ) {
                const std::string val = next();
                if ( !val.empty() && val[0] == '-' ) throw std::invalid_argument( "negative" );
                bits = static_cast<size_t>( std::stoul( val ) );
            } else if ( arg == "--seed" ) {
                const std::string val = next();
                if ( !val.empty() && val[0] == '-' ) throw std::invalid_argument( "negative" );
                seed = std::stoull( val );
            } else if ( arg == "--step" )
                step = true;
            else if ( arg == "--help" ) {
                PrintUsage( argv[0] );
                return 0;
            } else {
                PrintUsage( argv[0] );
                return 1;
            }
        }
    } catch ( const std::exception& ) {
        PrintUsage( argv[0] );
        return 1;
    }
    if ( bits < 32 || port <= 0 || port > 65535 ) {
        PrintUsage( argv[0] );
        return 1;
    }

    std::setvbuf( stdout, nullptr, _IOLBF, 0 );
    std::signal( SIGPIPE, SIG_IGN );
    std::filesystem::create_directories( "logs/client" );

    BbsGenerator rng = seed ? BbsGenerator( *seed ) : BbsGenerator();

    bool created = false;
    const auto keys = LoadOrCreateKeyPair( keysDir, "client", rng, bits, 30, &created );

    if ( !keys ) {
        std::println( stderr, "[Client] Помилка ключів: {}", error_to_string( keys.error() ) );
        return 1;
    }

    print_block( "[Client] Ключі клієнта", {
                                               "  " + std::string( created ? "створено нові" : "прочитано з теки" ) +
                                                   " (" + keysDir + "/client.pub, client.key)",
                                               "  n  (" + std::to_string( keys->publicKey.n.BitLength() ) +
                                                   " біт) = " + keys->publicKey.n.ToHex(),
                                               "  e  = " + keys->publicKey.e.ToHex(),
                                               "  відбиток: " + Fingerprint( keys->publicKey ),
                                           } );

    const int fd = ConnectTo( host, static_cast<uint16_t>( port ), 20 );

    if ( fd < 0 ) {
        std::println( stderr, "[Client] Не вдалося підключитись до {}:{}", host, port );
        return 1;
    }

    std::println( "[Client] Підключено до {}:{}", host, port );

    std::ofstream logFile( "logs/client/session_activity.log", std::ios::app );
    logFile << "[Client] connected to " << host << ":" << port << "\n";
    logFile.flush();

    FrameReader reader;

    Transport transport{
        [fd]( const Frame& frame ) { return SendFrame( fd, frame ); },
        [fd, &reader]() { return ReadFrame( fd, reader ); },
    };

    StepReporter report = [step]( const std::string& title, const std::vector<std::string>& lines ) {
        print_block( "[Client] " + title, lines );

        if ( step ) {
            std::print( "  (Enter - далі) " );
            std::fflush( stdout );
            std::string wait;
            std::getline( std::cin, wait );
        }
    };

    const auto result = RunHandshake( transport, true, *keys, rng, report );

    if ( !result ) {
        std::println( stderr, "[Client] Рукостискання не вдалося: {}", error_to_string( result.error() ) );
        logFile << "[Client] handshake failed: " << error_to_string( result.error() ) << "\n";
        CloseSocket( fd );
        return 1;
    }

    SecureChannel channel( result->secret, true, keys->privateKey, result->peer );
    ChatOptions options{ "Client", "Server", &logFile };

    RunChat( fd, reader, channel, options );

    CloseSocket( fd );
    return 0;
}
