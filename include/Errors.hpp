#pragma once

#include <string_view>

enum class Error {
    InvalidInput,
    ParseError,
    NotANumber,
    InvalidBitLength,
    InvalidInterval,
    PrimeNotFound,
    NoInverse,
    InvalidPrimes,
    OutOfRange,
    ModulusTooSmall,
    SignatureInvalid,
    InvalidKey,
    FileReadError,
    FileWriteError,
    MalformedMessage,
    ReplayDetected,
    NetworkError
};

std::string_view error_to_string( Error err );
