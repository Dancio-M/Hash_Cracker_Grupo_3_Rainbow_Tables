#include "src/rainbow/RainbowTable.hpp"
#include "src/hash/HashDetector.hpp"
#include "src/hash/SHA256Hasher.hpp"

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <utility>
#include <unistd.h>

namespace {

constexpr std::string_view version = "rainbow-table-v1";
constexpr std::string_view algorithm = "algorithm=sha256";
constexpr std::size_t max_domain = 4096;
constexpr std::size_t max_chain_length = 64;
constexpr std::size_t max_alphabet_length = 62;

std::optional<std::size_t> domain_size(const RainbowParameters &parameters) {
    const auto &alphabet = parameters.alphabet;
    if (alphabet.empty() || alphabet.size() > max_alphabet_length ||
        parameters.candidate_length == 0 ||
        parameters.candidate_length > (std::string{}.max_size() - 1) / 2 ||
        parameters.chain_length == 0 || parameters.chain_length > max_chain_length ||
        parameters.chain_count == 0) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < alphabet.size(); ++i) {
        char c = alphabet[i];
        bool alphanumeric = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9');
        if (!alphanumeric || alphabet.find(c) != i) {
            return std::nullopt;
        }
    }

    std::size_t size = 1;
    if (alphabet.size() > 1) {
        for (std::size_t i = 0; i < parameters.candidate_length; ++i) {
            if (size > max_domain / alphabet.size()) {
                return std::nullopt;
            }
            size *= alphabet.size();
        }
    }
    if (parameters.chain_count > size) {
        return std::nullopt;
    }
    return size;
}

std::expected<std::string, RainbowError> read_line(std::ifstream &input, std::size_t limit) {
    std::string line;
    char c;
    while (input.get(c) && c != '\n') {
        if (line.size() == limit) {
            return std::unexpected(RainbowError::IncompatibleTable);
        }
        line += c;
    }
    if (input.bad()) {
        return std::unexpected(RainbowError::Read);
    }
    if (input.eof() && line.empty()) {
        return std::unexpected(RainbowError::IncompatibleTable);
    }
    return line;
}

std::optional<std::size_t> read_number(std::string_view line, std::string_view prefix) {
    if (!line.starts_with(prefix)) {
        return std::nullopt;
    }
    line.remove_prefix(prefix.size());
    std::size_t number{};
    const auto end = line.data() + line.size();
    auto [ptr, error] = std::from_chars(line.data(), end, number);
    if (error != std::errc{} || ptr != end) {
        return std::nullopt;
    }
    return number;
}

struct TemporaryFile {
    std::string path;
    int fd;
    bool published = false;

    ~TemporaryFile() {
        if (fd >= 0) {
            close(fd);
        }
        if (!published) {
            unlink(path.c_str());
        }
    }
};

} // namespace

std::string_view rainbow_error_message(RainbowError error) {
    switch (error) {
        case RainbowError::InvalidParameters:
            return "Invalid rainbow table parameters";
        case RainbowError::InvalidDigest:
            return "Invalid SHA-256 digest";
        case RainbowError::IncompatibleTable:
            return "Incompatible rainbow table";
        case RainbowError::Read:
            return "Could not read rainbow table";
        case RainbowError::Write:
            return "Could not write rainbow table";
        case RainbowError::Hash:
            return "SHA-256 computation failed";
    }
    return "Rainbow table error";
}

RainbowTable::RainbowTable(RainbowParameters parameters, std::size_t domain_size)
    : parameters_(std::move(parameters)), starts_by_endpoint_(domain_size) {
    endpoints_.reserve(parameters_.chain_count);
}

std::string RainbowTable::candidate(std::size_t index) const {
    const auto &alphabet = parameters_.alphabet;
    std::string result(parameters_.candidate_length, alphabet.front());
    for (auto pos = result.rbegin(); index != 0; ++pos) {
        *pos = alphabet[index % alphabet.size()];
        index /= alphabet.size();
    }
    return result;
}

std::optional<std::size_t> RainbowTable::candidate_index(std::string_view text) const {
    if (text.size() != parameters_.candidate_length) {
        return std::nullopt;
    }
    std::size_t index = 0;
    for (char c : text) {
        const auto digit = parameters_.alphabet.find(c);
        if (digit == std::string::npos) {
            return std::nullopt;
        }
        index = index * parameters_.alphabet.size() + digit;
    }
    return index;
}

std::size_t RainbowTable::reduce(std::string_view digest, std::size_t position) const {
    // The hasher and target validation guarantee eight hexadecimal characters here.
    std::uint64_t prefix{};
    std::from_chars(digest.data(), digest.data() + 8, prefix, 16);
    return static_cast<std::size_t>((prefix + position) % starts_by_endpoint_.size());
}

void RainbowTable::add_chain(std::size_t start, std::size_t end) {
    endpoints_.push_back(end);
    starts_by_endpoint_[end].push_back(start);
}

std::expected<RainbowTable, RainbowError> RainbowTable::generate(RainbowParameters parameters) {
    auto size = domain_size(parameters);
    if (!size) {
        return std::unexpected(RainbowError::InvalidParameters);
    }

    RainbowTable table(std::move(parameters), *size);
    SHA256Hasher hasher;
    for (std::size_t start = 0; start < table.parameters_.chain_count; ++start) {
        auto index = start;
        for (std::size_t position = 0; position < table.parameters_.chain_length; ++position) {
            auto digest = hasher.hash(table.candidate(index));
            if (digest.empty()) {
                return std::unexpected(RainbowError::Hash);
            }
            index = table.reduce(digest, position);
        }
        table.add_chain(start, index);
    }
    return table;
}

std::expected<void, RainbowError> RainbowTable::save(const std::filesystem::path &path) const {
    auto temporary_path = path.string() + ".tmp.XXXXXX";
    int fd = mkstemp(temporary_path.data());
    if (fd < 0) {
        return std::unexpected(RainbowError::Write);
    }
    TemporaryFile temporary{std::move(temporary_path), fd};
    const auto close_file = [](std::FILE *file) { std::fclose(file); };
    std::unique_ptr<std::FILE, decltype(close_file)> output(fdopen(fd, "wb"), close_file);
    if (!output) {
        return std::unexpected(RainbowError::Write);
    }
    temporary.fd = -1;

    const auto &params = parameters_;
    if (std::fprintf(output.get(),
                     "%s\n%s\nalphabet=%s\ncandidate-length=%zu\nchain-length=%zu\nchain-count=%zu\n",
                     version.data(), algorithm.data(), params.alphabet.c_str(),
                     params.candidate_length, params.chain_length, params.chain_count) < 0) {
        return std::unexpected(RainbowError::Write);
    }
    for (std::size_t start = 0; start < endpoints_.size(); ++start) {
        auto first = candidate(start);
        auto last = candidate(endpoints_[start]);
        if (std::fprintf(output.get(), "%s\t%s\n", first.c_str(), last.c_str()) < 0) {
            return std::unexpected(RainbowError::Write);
        }
    }
    if (std::fclose(output.release()) != 0) {
        return std::unexpected(RainbowError::Write);
    }
    std::error_code error;
    std::filesystem::rename(temporary.path, path, error);
    if (error) {
        return std::unexpected(RainbowError::Write);
    }
    temporary.published = true;
    return {};
}

std::expected<RainbowTable, RainbowError> RainbowTable::load(const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return std::unexpected(RainbowError::Read);
    }

    constexpr std::string_view alphabet_prefix = "alphabet=";
    std::string header[6];
    for (auto &line : header) {
        auto read = read_line(input, alphabet_prefix.size() + max_alphabet_length);
        if (!read) {
            return std::unexpected(read.error());
        }
        line = std::move(*read);
    }

    auto candidate_length = read_number(header[3], "candidate-length=");
    auto chain_length = read_number(header[4], "chain-length=");
    auto chain_count = read_number(header[5], "chain-count=");
    if (header[0] != version || header[1] != algorithm || !header[2].starts_with(alphabet_prefix) ||
        !candidate_length || !chain_length || !chain_count) {
        return std::unexpected(RainbowError::IncompatibleTable);
    }
    RainbowParameters params{header[2].substr(alphabet_prefix.size()), *candidate_length,
                             *chain_length, *chain_count};
    auto size = domain_size(params);
    if (!size) {
        return std::unexpected(RainbowError::IncompatibleTable);
    }

    RainbowTable table(std::move(params), *size);
    for (std::size_t start = 0; start < *chain_count; ++start) {
        auto line = read_line(input, *candidate_length * 2 + 1);
        if (!line) {
            return std::unexpected(line.error());
        }
        if (line->size() != *candidate_length * 2 + 1 || (*line)[*candidate_length] != '\t') {
            return std::unexpected(RainbowError::IncompatibleTable);
        }
        std::string_view row(*line);
        auto first = table.candidate_index(row.substr(0, *candidate_length));
        auto last = table.candidate_index(row.substr(*candidate_length + 1));
        // The format fixes the order and starting point of each row.
        if (first != start || !last) {
            return std::unexpected(RainbowError::IncompatibleTable);
        }
        table.add_chain(start, *last);
    }
    if (input.peek() != std::char_traits<char>::eof()) {
        return std::unexpected(RainbowError::IncompatibleTable);
    }
    if (input.bad()) {
        return std::unexpected(RainbowError::Read);
    }
    return table;
}

std::expected<std::optional<std::string>, RainbowError>
RainbowTable::lookup(std::string_view digest) const {
    auto target = HashDetector::normalize(digest, SHA256Hasher::digest_length());
    if (!target) {
        return std::unexpected(RainbowError::InvalidDigest);
    }

    SHA256Hasher hasher;
    for (auto position = parameters_.chain_length; position-- > 0;) {
        auto end = reduce(*target, position);
        for (auto next = position + 1; next < parameters_.chain_length; ++next) {
            auto hash = hasher.hash(candidate(end));
            if (hash.empty()) {
                return std::unexpected(RainbowError::Hash);
            }
            end = reduce(hash, next);
        }

        for (auto start : starts_by_endpoint_[end]) {
            auto index = start;
            for (std::size_t step = 0; step < parameters_.chain_length; ++step) {
                auto text = candidate(index);
                auto hash = hasher.hash(text);
                if (hash.empty()) {
                    return std::unexpected(RainbowError::Hash);
                }
                if (hash == *target) {
                    return std::optional(std::move(text));
                }
                index = reduce(hash, step);
            }
        }
    }
    return std::nullopt;
}
