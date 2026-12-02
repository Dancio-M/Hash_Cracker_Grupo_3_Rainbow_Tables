#include "src/hash/SHA256Hasher.hpp"
#include "src/rainbow/RainbowTable.hpp"
#include <cstdlib>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>

namespace {

class RainbowTableTest : public testing::Test {
  protected:
    void SetUp() override {
        auto name = (std::filesystem::temp_directory_path() / "hashcracker-test.XXXXXX").string();
        ASSERT_NE(mkdtemp(name.data()), nullptr);
        directory = name;
        path = directory / "test.rt";
    }

    void TearDown() override {
        if (!directory.empty()) {
            std::filesystem::remove_all(directory);
        }
    }

    static std::string contents(const std::filesystem::path &file) {
        std::ifstream input(file, std::ios::binary);
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }

    std::filesystem::path directory;
    std::filesystem::path path;
};

constexpr RainbowParameters demo{"abcdef", 3, 6, 32};

TEST_F(RainbowTableTest, ReducesUsingTheStepPosition) {
    auto first = RainbowTable::generate({"abcdef", 3, 1, 1});
    auto second = RainbowTable::generate({"abcdef", 3, 2, 1});
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    ASSERT_TRUE(first->save(path));
    EXPECT_TRUE(contents(path).ends_with("aaa\tecb\n"));
    ASSERT_TRUE(second->save(path));
    EXPECT_TRUE(contents(path).ends_with("aaa\tabf\n"));
}

TEST_F(RainbowTableTest, GeneratesDeterministicRowsInAlphabetOrderAndReloads) {
    auto first = RainbowTable::generate({"z1a", 2, 1, 4});
    auto second = RainbowTable::generate({"z1a", 2, 1, 4});
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    ASSERT_TRUE(first->save(path));
    auto data = contents(path);
    EXPECT_TRUE(data.starts_with("rainbow-table-v1\nalgorithm=sha256\nalphabet=z1a\n"
                                 "candidate-length=2\nchain-length=1\nchain-count=4\nzz\t"));
    auto row1 = data.find("\nz1\t");
    auto row2 = data.find("\nza\t");
    auto row3 = data.find("\n1z\t");
    ASSERT_NE(row3, std::string::npos);
    EXPECT_LT(row1, row2);
    EXPECT_LT(row2, row3);

    ASSERT_TRUE(second->save(path));
    EXPECT_EQ(contents(path), data);
    auto loaded = RainbowTable::load(path);
    ASSERT_TRUE(loaded);
    ASSERT_TRUE(loaded->save(path));
    EXPECT_EQ(contents(path), data);
}

TEST_F(RainbowTableTest, FindsStartAndInteriorAndDistinguishesAbsenceFromInvalidDigest) {
    auto table = RainbowTable::generate(demo);
    ASSERT_TRUE(table);
    ASSERT_TRUE(table->save(path));
    auto loaded = RainbowTable::load(path);
    ASSERT_TRUE(loaded);

    SHA256Hasher hasher;
    auto start = loaded->lookup(hasher.hash("aaa"));
    auto interior = loaded->lookup("C2B449CB522A1A684CC5F446CACE6944E2CD30D5CDC0D96C2E1C03443A81B432");
    auto missing = loaded->lookup(hasher.hash("afd"));
    auto invalid = loaded->lookup(std::string(64, 'g'));
    ASSERT_TRUE(start);
    ASSERT_TRUE(interior);
    ASSERT_TRUE(missing);
    ASSERT_FALSE(invalid);
    EXPECT_EQ(*start, "aaa");
    EXPECT_EQ(*interior, "edd");
    EXPECT_FALSE(missing->has_value());
    EXPECT_EQ(invalid.error(), RainbowError::InvalidDigest);
}

TEST_F(RainbowTableTest, TriesSecondChainWhenEndpointCollides) {
    const auto target = SHA256Hasher{}.hash("fdc");
    auto before_collision = RainbowTable::generate({"abcdef", 3, 6, 10});
    ASSERT_TRUE(before_collision);
    auto absent = before_collision->lookup(target);
    ASSERT_TRUE(absent);
    EXPECT_FALSE(absent->has_value());

    auto table = RainbowTable::generate({"abcdef", 3, 6, 11});
    ASSERT_TRUE(table);
    ASSERT_TRUE(table->save(path));
    const auto data = contents(path);
    auto first = data.find("\naac\tabe\n");
    auto second = data.find("\nabe\tabe\n");
    ASSERT_NE(second, std::string::npos);
    EXPECT_LT(first, second);

    auto loaded = RainbowTable::load(path);
    ASSERT_TRUE(loaded);
    auto found = loaded->lookup(target);
    ASSERT_TRUE(found);
    EXPECT_EQ(*found, "fdc");
}

TEST_F(RainbowTableTest, RejectsInvalidParameters) {
    for (auto params : {RainbowParameters{"", 3, 6, 1}, {"aab", 3, 6, 1}, {"a-", 3, 6, 1},
                        {"ab", 0, 6, 1}, {"ab", 13, 6, 1}, {"ab", 2, 0, 1},
                        {"ab", 2, 65, 1}, {"ab", 2, 6, 0}, {"ab", 2, 6, 5}}) {
        auto table = RainbowTable::generate(params);
        ASSERT_FALSE(table);
        EXPECT_EQ(table.error(), RainbowError::InvalidParameters);
    }
    EXPECT_TRUE(RainbowTable::generate({"ab", 12, 64, 1}));
    EXPECT_TRUE(RainbowTable::generate({"z", 15, 1, 1}));
}

TEST_F(RainbowTableTest, RejectsInvalidFileAndReportsIoErrors) {
    auto absent = RainbowTable::load(path);
    ASSERT_FALSE(absent);
    EXPECT_EQ(absent.error(), RainbowError::Read);

    auto table = RainbowTable::generate(demo);
    ASSERT_TRUE(table);
    auto write = table->save(directory);
    ASSERT_FALSE(write);
    EXPECT_EQ(write.error(), RainbowError::Write);

    auto check_file = [&](std::string_view header, std::string_view algorithm,
                          std::string_view count, std::string_view rows) {
        std::ofstream(path) << header << "\nalgorithm=" << algorithm
                            << "\nalphabet=ab\ncandidate-length=1\nchain-length=1\nchain-count="
                            << count << '\n' << rows;
        auto loaded = RainbowTable::load(path);
        ASSERT_FALSE(loaded);
        EXPECT_EQ(loaded.error(), RainbowError::IncompatibleTable);
    };

    check_file("rainbow-table-v2", "sha256", "1", "a\tb\n");
    check_file("rainbow-table-v1", "sha512", "1", "a\tb\n");
    check_file("rainbow-table-v1", "sha256", "3", "a\tb\n");
    check_file("rainbow-table-v1", "sha256", "2", "a\tb\n");
    check_file("rainbow-table-v1", "sha256", "1", "a\tb\nb\tb\n");
    check_file("rainbow-table-v1", "sha256", "1", "a\tc\n");
    check_file("rainbow-table-v1", "sha256", "1", "c\tb\n");
    check_file("rainbow-table-v1", "sha256", "2", "b\tb\na\tb\n");
}

} // namespace
