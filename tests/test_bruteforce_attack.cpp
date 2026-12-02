/*
©AngelaMos | 2026
test_bruteforce_attack.cpp

Tests for brute-force keyspace generation and thread partitioning

Verifies single-char generation, multi-length enumeration up to
max_length, correct keyspace total (sum of charset^len), and that
splitting across multiple threads produces the same combined set without
duplicates or gaps.

Connects to:
  attack/BruteForceAttack.hpp - BruteForceAttack tested
*/

#include "src/attack/BruteForceAttack.hpp"
#include <gtest/gtest.h>
#include <set>
#include <vector>

TEST(BruteForceAttackTest, GeneratesAllSingleCharCombinations) {
    BruteForceAttack attack("ab", 1, 0, 1);
    std::vector<std::string> results;
    while (auto candidate = attack.next()) {
        results.push_back(std::move(*candidate));
    }
    EXPECT_EQ(results.size(), 2);
    EXPECT_EQ(results[0], "a");
    EXPECT_EQ(results[1], "b");
}

TEST(BruteForceAttackTest, GeneratesUpToMaxLength) {
    BruteForceAttack attack("ab", 2, 0, 1);
    std::vector<std::string> results;
    while (auto candidate = attack.next()) {
        results.push_back(std::move(*candidate));
    }
    EXPECT_EQ(results.size(), 6);
}

TEST(BruteForceAttackTest, PartitionsKeyspace) {
    BruteForceAttack serial("abc", 3, 0, 1);
    std::set<std::string> expected;
    while (auto candidate = serial.next()) {
        expected.insert(*candidate);
    }

    constexpr unsigned threads = 4;
    std::set<std::string> actual;
    for (unsigned i = 0; i < threads; ++i) {
        BruteForceAttack shard("abc", 3, i, threads);
        const auto expected_size = expected.size() / threads + (i < expected.size() % threads);
        while (auto candidate = shard.next()) {
            EXPECT_TRUE(actual.insert(*candidate).second) << *candidate;
        }
        EXPECT_EQ(shard.progress(), expected_size);
    }
    EXPECT_EQ(actual, expected);
}

TEST(BruteForceAttackTest, ReportsCorrectTotal) {
    BruteForceAttack attack("abc", 3, 0, 1);
    EXPECT_EQ(attack.total(), 3 + 9 + 27);
}

TEST(BruteForceAttackTest, GeneratesCorrectTwoCharCombinations) {
    BruteForceAttack attack("ab", 2, 0, 1);
    std::set<std::string> results;
    while (auto candidate = attack.next()) {
        results.insert(*candidate);
    }
    EXPECT_TRUE(results.contains("a"));
    EXPECT_TRUE(results.contains("b"));
    EXPECT_TRUE(results.contains("aa"));
    EXPECT_TRUE(results.contains("ab"));
    EXPECT_TRUE(results.contains("ba"));
    EXPECT_TRUE(results.contains("bb"));
}
