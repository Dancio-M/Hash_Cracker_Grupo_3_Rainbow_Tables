#pragma once

#include <cstddef>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct RainbowParameters {
    std::string alphabet;
    std::size_t candidate_length;
    std::size_t chain_length;
    std::size_t chain_count;
};

enum class RainbowError { InvalidParameters, InvalidDigest, IncompatibleTable, Read, Write, Hash };

std::string_view rainbow_error_message(RainbowError error);

class RainbowTable {
  public:
    static std::expected<RainbowTable, RainbowError> generate(RainbowParameters parameters);
    static std::expected<RainbowTable, RainbowError> load(const std::filesystem::path &path);

    std::expected<void, RainbowError> save(const std::filesystem::path &path) const;
    std::expected<std::optional<std::string>, RainbowError> lookup(std::string_view digest) const;

  private:
    RainbowTable(RainbowParameters parameters, std::size_t domain_size);
    std::string candidate(std::size_t index) const;
    std::optional<std::size_t> candidate_index(std::string_view candidate) const;
    std::size_t reduce(std::string_view digest, std::size_t position) const;
    void add_chain(std::size_t start, std::size_t end);

    RainbowParameters parameters_;
    std::vector<std::size_t> endpoints_;
    std::vector<std::vector<std::size_t>> starts_by_endpoint_;
};
