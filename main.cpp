/*
©AngelaMos | 2026
main.cpp

CLI entry point with hash type dispatch and attack mode selection

Parses command-line arguments via boost::program_options and routes table
generation, table lookup, batch dictionary scans, and single-target
attacks. build_charset assembles a brute-force character set from named
tokens. Table generation takes a literal alphabet instead.

Connects to:
  config/Config.hpp         - CrackConfig, CrackResult, charset constants, defaults
  core/Concepts.hpp         - CrackError enum for error propagation
  core/Engine.hpp           - Engine::crack<H, A> template drives the crack session
  hash/HashDetector.hpp     - HashDetector::detect for auto-detection
  hash/MD5Hasher.hpp et al. - Concrete hasher types for dispatch
  attack/BruteForceAttack.hpp - BruteForceAttack for exhaustive mode
  attack/DictionaryAttack.hpp - DictionaryAttack for wordlist mode
  attack/RuleAttack.hpp       - RuleAttack for mutation mode
*/

#include "src/attack/BruteForceAttack.hpp"
#include "src/attack/DictionaryAttack.hpp"
#include "src/attack/RuleAttack.hpp"
#include "src/config/Config.hpp"
#include "src/core/Concepts.hpp"
#include "src/core/Engine.hpp"
#include "src/hash/HashDetector.hpp"
#include "src/hash/MD5Hasher.hpp"
#include "src/hash/SHA1Hasher.hpp"
#include "src/hash/SHA256Hasher.hpp"
#include "src/hash/SHA512Hasher.hpp"
#include "src/rainbow/RainbowTable.hpp"
#include <algorithm>
#include <array>
#include <boost/program_options.hpp>
#include <chrono>
#include <cstdio>
#include <exception>
#include <expected>
#include <fstream>
#include <iostream>
#include <optional>
#include <print>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace po = boost::program_options;

static std::string build_charset(const std::string &spec) {
    std::string result;

    auto has = [&](std::string_view token) { return spec.find(token) != std::string::npos; };

    if (has("lower")) {
        result += config::CHARSET_LOWER;
    }
    if (has("upper")) {
        result += config::CHARSET_UPPER;
    }
    if (has("digits")) {
        result += config::CHARSET_DIGITS;
    }
    if (has("special")) {
        result += config::CHARSET_SPECIAL;
    }

    if (result.empty()) {
        result += config::CHARSET_LOWER;
        result += config::CHARSET_DIGITS;
    }

    return result;
}

template <Hasher H>
static auto dispatch_attack(const CrackConfig &cfg) -> std::expected<CrackResult, CrackError> {
    if (cfg.bruteforce) {
        return Engine::crack<H, BruteForceAttack>(cfg);
    }
    if (cfg.use_rules) {
        return Engine::crack<H, RuleAttack>(cfg);
    }
    return Engine::crack<H, DictionaryAttack>(cfg);
}

template <typename Action>
static auto dispatch_hasher(HashType type, Action action) {
    using Result = decltype(action.template operator()<MD5Hasher>());
    switch (type) {
        case HashType::MD5:
            return action.template operator()<MD5Hasher>();
        case HashType::SHA1:
            return action.template operator()<SHA1Hasher>();
        case HashType::SHA256:
            return action.template operator()<SHA256Hasher>();
        case HashType::SHA512:
            return action.template operator()<SHA512Hasher>();
        case HashType::SHA3_256:
            return action.template operator()<SHA3_256Hasher>();
        case HashType::SHA3_512:
            return action.template operator()<SHA3_512Hasher>();
    }
    return Result(std::unexpected(CrackError::UnsupportedAlgorithm));
}

static std::optional<HashType> parse_hash_type(std::string_view type) {
    constexpr std::array<std::pair<std::string_view, HashType>, 6> types{{
        {"md5", HashType::MD5}, {"sha1", HashType::SHA1}, {"sha256", HashType::SHA256},
        {"sha512", HashType::SHA512}, {"sha3-256", HashType::SHA3_256},
        {"sha3-512", HashType::SHA3_512},
    }};
    for (auto [name, algorithm] : types) {
        if (type == name) {
            return algorithm;
        }
    }
    return std::nullopt;
}

static bool supplied(const po::variables_map &vm, const char *name) {
    return vm.count(name) != 0 && !vm[name].defaulted();
}

template <std::size_t N>
static bool any_supplied(const po::variables_map &vm, const char *const (&options)[N]) {
    return std::ranges::any_of(options, [&](const char *name) { return supplied(vm, name); });
}

template <Hasher H>
static std::expected<bool, CrackError> run_batch(const std::string &path,
                                                const std::string &wordlist) {
    std::ifstream input(path);
    if (!input) {
        return std::unexpected(CrackError::FileNotFound);
    }

    std::vector<std::string> lines;
    std::unordered_map<std::string, std::optional<std::string>> targets;
    for (std::string line; std::getline(input, line);) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        auto digest = HashDetector::normalize(line, H::digest_length());
        if (digest) {
            targets.try_emplace(*digest);
        }
        lines.push_back(digest ? std::move(*digest) : std::string{});
    }
    if (input.bad()) {
        return std::unexpected(CrackError::FileNotFound);
    }

    auto dictionary = DictionaryAttack::create(wordlist, 0, 1);
    if (!dictionary) {
        return std::unexpected(dictionary.error());
    }
    auto remaining = targets.size();
    H hasher;
    while (remaining != 0) {
        auto word = dictionary->next();
        if (!word) {
            break;
        }
        auto digest = hasher.hash(*word);
        if (digest.empty()) {
            return std::unexpected(CrackError::OpenSSLError);
        }
        auto target = targets.find(digest);
        if (target != targets.end() && !target->second) {
            target->second = std::move(*word);
            --remaining;
        }
    }

    bool all_found = !lines.empty();
    for (std::size_t i = 0; i < lines.size(); ++i) {
        const auto &digest = lines[i];
        if (digest.empty()) {
            std::println("Line {}: INVALID HASH", i + 1);
            all_found = false;
        } else if (const auto &word = targets.at(digest)) {
            std::println("Line {}: FOUND {} {}", i + 1, digest, *word);
        } else {
            std::println("Line {}: NOT FOUND {}", i + 1, digest);
            all_found = false;
        }
    }
    return all_found;
}

static int rainbow_failure(RainbowError error) {
    std::println(stderr, "Error: {}", rainbow_error_message(error));
    return 2;
}

static constexpr const char *table_parameters[] = {"table-charset", "table-length",
                                                   "chain-length", "chain-count"};

static int run_rainbow_mode(const po::variables_map &vm) {
    constexpr const char *attack_options[] = {"wordlist", "bruteforce", "charset", "max-length",
                                              "rules", "chain-rules", "salt", "salt-position",
                                              "batch", "threads", "output"};
    const bool generate = supplied(vm, "generate-table");
    const bool lookup = supplied(vm, "rainbow");
    if (generate == lookup || any_supplied(vm, attack_options)) {
        std::println(stderr, "Error: Choose one table mode and omit attack options");
        return 2;
    }
    if (supplied(vm, "type") && vm["type"].as<std::string>() != "sha256") {
        std::println(stderr, "Error: Table modes require SHA-256");
        return 2;
    }

    using Clock = std::chrono::steady_clock;
    using Milliseconds = std::chrono::duration<double, std::milli>;
    if (generate) {
        if (supplied(vm, "hash")) {
            std::println(stderr, "Error: --hash is only used for table lookup");
            return 2;
        }
        const auto present = [&](const char *name) { return supplied(vm, name); };
        if (!std::ranges::all_of(table_parameters, present)) {
            std::println(stderr, "Error: Generation requires all four table parameters");
            return 2;
        }
        const auto start = Clock::now();
        auto table = RainbowTable::generate({vm["table-charset"].as<std::string>(),
                                             vm["table-length"].as<std::size_t>(),
                                             vm["chain-length"].as<std::size_t>(),
                                             vm["chain-count"].as<std::size_t>()});
        if (!table) {
            return rainbow_failure(table.error());
        }
        auto saved = table->save(vm["generate-table"].as<std::string>());
        if (!saved) {
            return rainbow_failure(saved.error());
        }
        std::println(stderr, "Generation and write: {:.3f} ms",
                     Milliseconds(Clock::now() - start).count());
        return 0;
    }

    if (!supplied(vm, "hash") || any_supplied(vm, table_parameters)) {
        std::println(stderr, "Error: Lookup requires --hash and reads its table parameters");
        return 2;
    }
    const auto &target = vm["hash"].as<std::string>();
    if (!HashDetector::normalize(target, SHA256Hasher::digest_length())) {
        return rainbow_failure(RainbowError::InvalidDigest);
    }
    const auto start = Clock::now();
    auto table = RainbowTable::load(vm["rainbow"].as<std::string>());
    const auto loaded = Clock::now();
    if (!table) {
        return rainbow_failure(table.error());
    }
    auto result = table->lookup(target);
    const auto finished = Clock::now();
    if (!result) {
        return rainbow_failure(result.error());
    }
    std::println(stderr, "Load: {:.3f} ms", Milliseconds(loaded - start).count());
    std::println(stderr, "Lookup: {:.3f} ms", Milliseconds(finished - loaded).count());
    if (!*result) {
        std::println("NOT FOUND");
        return 1;
    }
    std::println("{}", **result);
    return 0;
}

static std::string json_escape(std::string_view s) {
    std::string result;
    result.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"':
                result += "\\\"";
                break;
            case '\\':
                result += "\\\\";
                break;
            case '\n':
                result += "\\n";
                break;
            case '\r':
                result += "\\r";
                break;
            case '\t':
                result += "\\t";
                break;
            default:
                result += c;
                break;
        }
    }
    return result;
}

static void write_json_result(const std::string &path, const CrackResult &result) {
    auto *f = std::fopen(path.c_str(), "w");
    if (!f) {
        return;
    }

    std::fprintf(f,
                 "{\n"
                 "  \"plaintext\": \"%s\",\n"
                 "  \"hash\": \"%s\",\n"
                 "  \"algorithm\": \"%s\",\n"
                 "  \"elapsed_seconds\": %.4f,\n"
                 "  \"candidates_tested\": %zu,\n"
                 "  \"hashes_per_second\": %.2f\n"
                 "}\n",
                 json_escape(result.plaintext).c_str(), json_escape(result.hash).c_str(),
                 json_escape(result.algorithm).c_str(), result.elapsed_seconds,
                 result.candidates_tested, result.hashes_per_second);

    std::fclose(f);
}

int main(int argc, char *argv[]) {
    po::options_description desc("hashcracker - Multi-threaded hash cracking tool");
    desc.add_options()("help,h", "Show help message")("hash", po::value<std::string>(),
                                                      "Target hash to crack")(
        "type", po::value<std::string>()->default_value("auto"),
        "Hash type: md5, sha1, sha256, sha512, sha3-256, sha3-512, auto")(
        "wordlist,w", po::value<std::string>(), "Path to wordlist file")(
        "bruteforce,b", "Use brute-force attack mode")(
        "charset", po::value<std::string>()->default_value("lower,digits"),
        "Character sets: lower,upper,digits,special")(
        "max-length", po::value<std::size_t>()->default_value(config::DEFAULT_MAX_BRUTE_LENGTH),
        "Max password length for brute-force")("rules,r",
                                               "Apply mutation rules to dictionary words")(
        "chain-rules", "Chain mutation rules in combination")("salt", po::value<std::string>(),
                                                              "Salt value to prepend/append")(
        "salt-position", po::value<std::string>()->default_value("prepend"),
        "Salt position: prepend or append")(
        "threads,t", po::value<unsigned>()->default_value(config::DEFAULT_THREAD_COUNT),
        "Thread count (0 = auto)")("output,o", po::value<std::string>(),
                                   "Write JSON result to file")(
        "batch", po::value<std::string>(), "File of target hashes for one dictionary pass")(
        "generate-table", po::value<std::string>(), "Write a SHA-256 rainbow table")(
        "rainbow", po::value<std::string>(), "Look up a digest using a SHA-256 rainbow table")(
        "table-charset", po::value<std::string>(), "Literal ASCII alphanumeric alphabet")(
        "table-length", po::value<std::size_t>(), "Fixed candidate length")(
        "chain-length", po::value<std::size_t>(), "Hash and reduction steps per chain")(
        "chain-count", po::value<std::size_t>(), "Number of chains to generate");

    bool table_mode = false;
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        table_mode |= arg == "--generate-table" || arg.starts_with("--generate-table=") ||
                      arg == "--rainbow" || arg.starts_with("--rainbow=");
    }

    po::variables_map vm;
    try {
        auto parsed = po::parse_command_line(argc, argv, desc);
        table_mode = std::ranges::any_of(parsed.options, [](const auto &option) {
            return option.string_key == "generate-table" || option.string_key == "rainbow";
        });
        po::store(parsed, vm);
        po::notify(vm);
    } catch (const po::error &e) {
        std::println(stderr, "Error: {}", e.what());
        return table_mode ? 2 : 1;
    }

    if (vm.count("help")) {
        std::cout << desc << std::endl;
        return 0;
    }
    if (table_mode) {
        try {
            return run_rainbow_mode(vm);
        } catch (const std::exception &e) {
            std::println(stderr, "Error: {}", e.what());
            return 2;
        }
    }
    if (any_supplied(vm, table_parameters)) {
        std::println(stderr, "Error: Table parameters require --generate-table");
        return 2;
    }

    if (supplied(vm, "batch")) {
        constexpr const char *unsupported[] = {"hash", "bruteforce", "charset", "max-length",
                                               "rules", "chain-rules", "salt", "salt-position",
                                               "threads", "output"};
        auto type = parse_hash_type(vm["type"].as<std::string>());
        if (!type || !supplied(vm, "wordlist") || any_supplied(vm, unsupported)) {
            std::println(stderr, "Error: --batch requires a wordlist and an explicit hash type");
            return 1;
        }
        auto result = dispatch_hasher(*type, [&]<Hasher H> {
            return run_batch<H>(vm["batch"].as<std::string>(), vm["wordlist"].as<std::string>());
        });
        if (!result) {
            std::println(stderr, "Error: {}", crack_error_message(result.error()));
            return 1;
        }
        return *result ? 0 : 1;
    }

    if (!vm.count("hash")) {
        std::cout << desc << std::endl;
        return 1;
    }

    CrackConfig cfg;
    cfg.target_hash = vm["hash"].as<std::string>();
    cfg.hash_type = vm["type"].as<std::string>();
    cfg.thread_count = vm["threads"].as<unsigned>();
    cfg.bruteforce = vm.count("bruteforce") > 0;
    cfg.use_rules = vm.count("rules") > 0;
    cfg.chain_rules = vm.count("chain-rules") > 0;
    cfg.max_length = vm["max-length"].as<std::size_t>();

    if (vm.count("wordlist")) {
        cfg.wordlist_path = vm["wordlist"].as<std::string>();
    }
    if (vm.count("salt")) {
        cfg.salt = vm["salt"].as<std::string>();
    }
    cfg.salt_position = vm["salt-position"].as<std::string>();
    if (vm.count("output")) {
        cfg.output_path = vm["output"].as<std::string>();
    }

    if (cfg.bruteforce) {
        cfg.charset = build_charset(vm["charset"].as<std::string>());
    } else if (cfg.wordlist_path.empty()) {
        std::println(stderr, "Error: --wordlist required for dictionary/rule attacks");
        return 1;
    }

    HashType hash_type;
    if (cfg.hash_type == "auto") {
        auto detected = HashDetector::detect(cfg.target_hash);
        if (!detected.has_value()) {
            std::println(stderr, "Error: {}", crack_error_message(detected.error()));
            return 1;
        }
        hash_type = *detected;
    } else if (auto explicit_type = parse_hash_type(cfg.hash_type)) {
        hash_type = *explicit_type;
    } else {
        std::println(stderr, "Error: Unknown hash type '{}'", cfg.hash_type);
        return 1;
    }

    auto result = dispatch_hasher(hash_type, [&]<Hasher H> { return dispatch_attack<H>(cfg); });

    if (result.has_value() && !cfg.output_path.empty()) {
        write_json_result(cfg.output_path, *result);
    }

    return result.has_value() ? 0 : 1;
}
