#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <thread>

#include "Net.hpp"

int ListenOn( uint16_t port ) {

    int fd = socket( AF_INET, SOCK_STREAM, 0 );
    if ( fd < 0 ) return -1;

    int yes = 1;
    setsockopt( fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof( yes ) );

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons( port );

    if ( bind( fd, reinterpret_cast<sockaddr*>( &addr ), sizeof( addr ) ) < 0 || listen( fd, 5 ) < 0 ) {
        close( fd );
        return -1;
    }

    return fd;
}

int AcceptClient( int listenFd, std::string& peerName ) {

    sockaddr_in peer{};
    socklen_t length = sizeof( peer );

    int fd = accept( listenFd, reinterpret_cast<sockaddr*>( &peer ), &length );
    if ( fd < 0 ) return -1;

    char text[INET_ADDRSTRLEN] = {};
    inet_ntop( AF_INET, &peer.sin_addr, text, sizeof( text ) );
    peerName = std::string( text ) + ":" + std::to_string( ntohs( peer.sin_port ) );

    return fd;
}

int ConnectTo( const std::string& host, uint16_t port, int attempts ) {

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* found = nullptr;
    if ( getaddrinfo( host.c_str(), std::to_string( port ).c_str(), &hints, &found ) != 0 ) return -1;

    int fd = -1;

    for ( int attempt = 0; attempt < attempts && fd < 0; ++attempt ) {

        int candidate = socket( found->ai_family, found->ai_socktype, found->ai_protocol );
        if ( candidate < 0 ) break;

        if ( connect( candidate, found->ai_addr, found->ai_addrlen ) == 0 ) {
            fd = candidate;
            break;
        }

        close( candidate );
        std::this_thread::sleep_for( std::chrono::milliseconds( 200 ) );
    }

    freeaddrinfo( found );
    return fd;
}

bool SendFrame( int fd, const Frame& frame ) {

    const std::string data = EncodeFrame( frame );
    size_t sent = 0;

    while ( sent < data.size() ) {

        ssize_t n = send( fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL );
        if ( n <= 0 ) return false;

        sent += static_cast<size_t>( n );
    }

    return true;
}

bool ReadAvailable( int fd, FrameReader& reader ) {

    char buffer[4096];
    ssize_t n = recv( fd, buffer, sizeof( buffer ), 0 );

    if ( n <= 0 ) return false;

    reader.Feed( buffer, static_cast<size_t>( n ) );
    return !reader.Broken();
}

std::optional<Frame> ReadFrame( int fd, FrameReader& reader ) {

    while ( true ) {

        if ( auto frame = reader.Next() ) return frame;
        if ( reader.Broken() || !ReadAvailable( fd, reader ) ) return std::nullopt;
    }
}

void CloseSocket( int fd ) {

    if ( fd >= 0 ) close( fd );
}
