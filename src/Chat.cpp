#include <poll.h>
#include <unistd.h>

#include <cstdio>
#include <iostream>
#include <print>

#include "Chat.hpp"
#include "Console.hpp"
#include "Net.hpp"

namespace {

constexpr size_t kMaxLine = 2000;

struct Screen {

    bool terminal = isatty( STDOUT_FILENO ) != 0;
    std::string prompt;

    void ShowPrompt() const {
        std::print( "{}", prompt );
        std::fflush( stdout );
    }

    void Line( const std::string& text ) const {
        if ( terminal ) std::print( "\r\033[K" );
        std::println( "{}", text );
        ShowPrompt();
    }
};

void Log( const ChatOptions& options, const std::string& text ) {

    if ( options.log ) {
        *options.log << text << "\n";
        options.log->flush();
    }
}

void ShowHelp( const Screen& screen ) {

    screen.Line( "  bye            завершити сеанс" );
    screen.Line( "  /info          стан каналу" );
    screen.Line( "  /tamper текст  надіслати повідомлення з навмисно зіпсованим підписом" );
}

}

int RunChat( int fd, FrameReader& reader, SecureChannel& channel, const ChatOptions& options ) {

    Screen screen;
    screen.prompt = options.ownLabel + " (you) > ";

    std::println( "Захищений канал відкрито. bye - завершити, /help - команди." );
    screen.ShowPrompt();

    bool running = true;
    bool input = true;

    while ( running ) {

        pollfd fds[2]{};
        fds[0].fd = STDIN_FILENO;
        fds[0].events = input ? POLLIN : 0;
        fds[1].fd = fd;
        fds[1].events = POLLIN;

        if ( poll( fds, 2, -1 ) < 0 ) {
            if ( errno == EINTR ) break;
            std::perror( "poll" );
            return 1;
        }

        if ( fds[1].revents & ( POLLIN | POLLHUP | POLLERR ) ) {

            if ( !ReadAvailable( fd, reader ) ) {
                screen.Line( "[" + options.ownLabel + "] З'єднання закрито співрозмовником." );
                Log( options, "[" + options.ownLabel + "] connection closed by peer" );
                break;
            }

            while ( auto frame = reader.Next() ) {

                if ( frame->type == FrameType::Bye ) {
                    screen.Line( "[" + options.ownLabel + "] " + options.peerLabel + " завершив сеанс." );
                    Log( options, "[" + options.ownLabel + "] peer ended the session" );
                    running = false;
                    break;
                }

                if ( frame->type != FrameType::Message ) continue;

                const auto text = channel.Open( frame->payload );

                if ( text ) {
                    screen.Line( options.peerLabel + " > " + *text + "   " + verdict( true ) + " підпис вірний" );
                    Log( options, "[" + options.ownLabel + "] received: " + *text );
                } else {
                    screen.Line( "[!] Повідомлення відхилено: " + std::string( error_to_string( text.error() ) ) );
                    Log( options, "[" + options.ownLabel +
                                      "] rejected message: " + std::string( error_to_string( text.error() ) ) );
                }
            }

            if ( reader.Broken() ) {
                screen.Line( "[!] Порушено формат кадрів, з'єднання закривається." );
                break;
            }
        }

        if ( running && ( fds[0].revents & ( POLLIN | POLLHUP ) ) ) {

            std::string line;

            if ( !std::getline( std::cin, line ) ) {
                SendFrame( fd, Frame{ FrameType::Bye, "" } );
                input = false;
                break;
            }

            if ( line.empty() ) {
                screen.ShowPrompt();
                continue;
            }

            if ( line == "bye" ) {
                SendFrame( fd, Frame{ FrameType::Bye, "" } );
                std::println( "[{}] Сеанс завершено.", options.ownLabel );
                Log( options, "[" + options.ownLabel + "] session closed by us" );
                break;
            }

            if ( line == "/help" ) {
                ShowHelp( screen );
                continue;
            }

            if ( line == "/info" ) {
                screen.Line( "  надіслано повідомлень: " + std::to_string( channel.SentCount() ) +
                             ", отримано: " + std::to_string( channel.ReceivedCount() ) );
                continue;
            }

            bool forged = false;
            std::string text = line;

            if ( line.starts_with( "/tamper " ) ) {
                forged = true;
                text = line.substr( 8 );
            }

            if ( text.size() > kMaxLine ) text.resize( kMaxLine );

            const auto payload = forged ? channel.SealWithBadSignature( text ) : channel.Seal( text );

            if ( !payload || !SendFrame( fd, Frame{ FrameType::Message, *payload } ) ) {
                screen.Line( "[!] Не вдалося надіслати повідомлення." );
                break;
            }

            Log( options, "[" + options.ownLabel + "] sent" + ( forged ? " (forged signature)" : "" ) + ": " + text );
            if ( forged )
                screen.Line( "  (надіслано з навмисно зіпсованим підписом)" );
            else
                screen.ShowPrompt();
        }
    }

    return 0;
}
