#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "BigInt.hpp"
#include "Errors.hpp"
#include "Random.hpp"
#include "Rsa.hpp"

enum class FrameType : uint8_t {

    PublicKey = 1,
    KeyPackage = 2,
    Confirm = 3,
    Message = 4,
    Bye = 5

};

struct Frame {

    FrameType type = FrameType::Bye;
    std::string payload;
};

std::string EncodeFrame( const Frame& frame );

class FrameReader {

  public:
    void Feed( const char* data, size_t size );
    std::optional<Frame> Next();
    bool Broken() const noexcept { return broken; }

  private:
    std::string buffer;
    bool broken = false;
};

std::string EncodePublicKey( const PublicKey& key );
std::expected<PublicKey, Error> DecodePublicKey( std::string_view text );

std::string Fingerprint( const PublicKey& key );

bool IsKeySender( const PublicKey& own, const PublicKey& peer, bool weAreClient );

std::string ConfirmationTag( const BigInt& secret );

class SecureChannel {

  public:
    SecureChannel( const BigInt& secret, bool weAreClient, PrivateKey ownKey, PublicKey peerKey );

    std::expected<std::string, Error> Seal( std::string_view text );
    std::expected<std::string, Error> Open( std::string_view payload );

    std::expected<std::string, Error> SealWithBadSignature( std::string_view text );

    uint64_t SentCount() const noexcept { return sendSeq; }
    uint64_t ReceivedCount() const noexcept { return receiveSeq; }

  private:
    std::array<uint8_t, 32> key;
    uint8_t sendDirection;
    uint8_t receiveDirection;
    uint64_t sendSeq = 0;
    uint64_t receiveSeq = 0;
    PrivateKey own;
    PublicKey peer;

    std::expected<std::string, Error> Build( std::string_view text, bool corruptSignature );
};

struct Transport {

    std::function<bool( const Frame& )> send;
    std::function<std::optional<Frame>()> receive;
};

struct HandshakeResult {

    BigInt secret;
    PublicKey peer;
    bool weSentKey = false;
};

using StepReporter = std::function<void( const std::string& title, const std::vector<std::string>& lines )>;

std::expected<HandshakeResult, Error> RunHandshake( Transport& transport, bool weAreClient, const KeyPair& own,
                                                    BbsGenerator& rng, const StepReporter& report );
