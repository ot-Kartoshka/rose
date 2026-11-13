#pragma once

#include <iosfwd>
#include <string>

#include "Channel.hpp"

struct ChatOptions {

    std::string ownLabel;
    std::string peerLabel;
    std::ostream* log = nullptr;
};

int RunChat( int fd, FrameReader& reader, SecureChannel& channel, const ChatOptions& options );
