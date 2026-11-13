#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "Channel.hpp"

int ListenOn( uint16_t port );
int AcceptClient( int listenFd, std::string& peerName );
int ConnectTo( const std::string& host, uint16_t port, int attempts );

bool SendFrame( int fd, const Frame& frame );

bool ReadAvailable( int fd, FrameReader& reader );

std::optional<Frame> ReadFrame( int fd, FrameReader& reader );

void CloseSocket( int fd );
