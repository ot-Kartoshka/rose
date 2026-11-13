#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <print>
#include <string>

#include "Chat.hpp"
#include "Console.hpp"
#include "KeyFiles.hpp"
#include "Net.hpp"

namespace {

void PrintUsage( const char* prog ) {

    std::println( stderr, "Використання: {} --port <N> [--keys <тека>] [--bits <N>] [--seed <N>] [--step] [--once]",
                  prog );
    std::println( stderr, "  --port   порт, що слухається (за замовчуванням 4433)" );
    std::println( stderr, "  --keys   тека з ключами server.pub / server.key (створюються, якщо їх немає)" );
    std::println( stderr, "  --bits   довжина кожного простого при створенні ключів (за замовчуванням 256)" );
    std::println( stderr, "  --seed   зерно датчика (для відтворюваності)" );
    std::println( stderr, "  --step   зупинятись після кожного кроку рукостискання (Enter - далі)" );
    std::println( stderr, "  --once   обслужити одного клієнта й завершити" );
}

}

int main( int argc, char** argv ) {

    int port = 4433;
    std::string keysDir = "keys";
    size_t bits = 256;
    std::optional<uint64_t> seed;
    bool step = false;
    bool once = false;

    for ( int i = 1; i < argc; ++i ) {

        const std::string arg = argv[i];
        auto next = [&]() -> std::string { return ( i + 1 < argc ) ? argv[++i] : std::string{}; };

        if ( arg == "--port" )
            port = std::stoi( next() );
        else if ( arg == "--keys" )
            keysDir = next();
        else if ( arg == "--bits" )
            bits = static_cast<size_t>( std::stoul( next() ) );
        else if ( arg == "--seed" )
            seed = std::stoull( next() );
        else if ( arg == "--step" )
            step = true;
        else if ( arg == "--once" )
            once = true;
        else if ( arg == "--help" ) {
            PrintUsage( argv[0] );
            return 0;
        } else {
            PrintUsage( argv[0] );
            return 1;
        }
    }

    if ( bits < 32 || port <= 0 || port > 65535 ) {
        PrintUsage( argv[0] );
        return 1;
    }

    std::setvbuf( stdout, nullptr, _IOLBF, 0 );
    std::signal( SIGPIPE, SIG_IGN );
    std::filesystem::create_directories( "logs/server" );

    BbsGenerator rng = seed ? BbsGenerator( *seed ) : BbsGenerator();

    bool created = false;
    const auto keys = LoadOrCreateKeyPair( keysDir, "server", rng, bits, 30, &created );

    if ( !keys ) {
        std::println( stderr, "[Server] Помилка ключів: {}", error_to_string( keys.error() ) );
        return 1;
    }

    print_block( "[Server] Ключі сервера", {
                                               "  " + std::string( created ? "створено нові" : "прочитано з теки" ) +
                                                   " (" + keysDir + "/server.pub, server.key)",
                                               "  n  (" + std::to_string( keys->publicKey.n.BitLength() ) +
                                                   " біт) = " + keys->publicKey.n.ToHex(),
                                               "  e  = " + keys->publicKey.e.ToHex(),
                                               "  відбиток: " + Fingerprint( keys->publicKey ),
                                           } );

    const int listenFd = ListenOn( static_cast<uint16_t>( port ) );

    if ( listenFd < 0 ) {
        std::perror( "[Server] bind/listen" );
        return 1;
    }

    std::println( "[Server] Слухаю порт {}...", port );

    std::ofstream logFile( "logs/server/session_activity.log", std::ios::app );

    while ( true ) {

        std::println( "[Server] Очікую підключення..." );

        std::string peerName;
        const int fd = AcceptClient( listenFd, peerName );

        if ( fd < 0 ) {
            std::perror( "[Server] accept" );
            continue;
        }

        std::println( "[Server] Підключився клієнт {}", peerName );
        logFile << "[Server] client connected: " << peerName << "\n";
        logFile.flush();

        FrameReader reader;

        Transport transport{
            [fd]( const Frame& frame ) { return SendFrame( fd, frame ); },
            [fd, &reader]() { return ReadFrame( fd, reader ); },
        };

        StepReporter report = [step]( const std::string& title, const std::vector<std::string>& lines ) {
            print_block( "[Server] " + title, lines );

            if ( step ) {
                std::print( "  (Enter - далі) " );
                std::fflush( stdout );
                std::string wait;
                std::getline( std::cin, wait );
            }
        };

        const auto result = RunHandshake( transport, false, *keys, rng, report );

        if ( !result ) {
            std::println( stderr, "[Server] Рукостискання не вдалося: {}", error_to_string( result.error() ) );
            logFile << "[Server] handshake failed: " << error_to_string( result.error() ) << "\n";
            CloseSocket( fd );
            if ( once ) break;
            continue;
        }

        SecureChannel channel( result->secret, false, keys->privateKey, result->peer );
        ChatOptions options{ "Server", "Client", &logFile };

        RunChat( fd, reader, channel, options );

        CloseSocket( fd );
        std::println( "[Server] Сеанс завершено." );

        if ( once ) break;
    }

    CloseSocket( listenFd );
    return 0;
}
