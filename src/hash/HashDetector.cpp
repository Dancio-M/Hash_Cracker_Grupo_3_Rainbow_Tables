/*
©AngelaMos | 2026
HashDetector.cpp

Hash algorithm selection by hex digest length and digest normalization

Validates hexadecimal input and selects an algorithm by digest length.

Key exports:
  HashDetector::detect    - Returns a default HashType for the hex length
  HashDetector::normalize - Validates the expected length and lowercases ASCII hex

Connects to:
  hash/HashDetector.hpp - class declaration and HashType enum
  config/Config.hpp     - MD5_HEX_LENGTH, SHA1_HEX_LENGTH, SHA256_HEX_LENGTH,
                           SHA512_HEX_LENGTH constants
  main.cpp              - called when --type=auto
*/

#include "src/hash/HashDetector.hpp"
#include "src/config/Config.hpp"
#include <algorithm>


namespace {

bool is_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

} // namespace

std::expected<std::string, CrackError> HashDetector::normalize(std::string_view hash,
                                                              std::size_t expected_length) {
    if (hash.size() != expected_length || !std::ranges::all_of(hash, is_hex)) {
        return std::unexpected(CrackError::InvalidHash);
    }
    std::string normalized(hash);
    for (char &c : normalized) {
        if (c >= 'A' && c <= 'F') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return normalized;
}

std::expected<HashType, CrackError> HashDetector::detect(std::string_view hash) {

    if (!std::ranges::all_of(hash, is_hex)) {
        return std::unexpected(CrackError::InvalidHash);
    }

    switch (hash.size()) {
        case config::MD5_HEX_LENGTH:
            return HashType::MD5;
        case config::SHA1_HEX_LENGTH:
            return HashType::SHA1;
        case config::SHA256_HEX_LENGTH:
            return HashType::SHA256;
        case config::SHA512_HEX_LENGTH:
            return HashType::SHA512;
        default:
            return std::unexpected(CrackError::InvalidHash);
    }
}
