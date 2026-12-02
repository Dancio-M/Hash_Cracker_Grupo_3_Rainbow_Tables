/*
©AngelaMos | 2026
test_dictionary_attack.cpp

Tests for memory-mapped wordlist reading and thread partitioning

Loads tests/data/small_wordlist.txt (10 words) and verifies all words
are read in order, first/last word content, correct total count,
multi-thread partitioning that covers all words without overlap, and
graceful CrackError on missing files.

Connects to:
  attack/DictionaryAttack.hpp - DictionaryAttack tested
  tests/data/small_wordlist.txt - fixture wordlist
*/

#include "src/attack/DictionaryAttack.hpp"
#include <gtest/gtest.h>
#include <set>
#include <vector>

TEST(DictionaryAttackTest, ReadsAllWords) {
    auto attack = DictionaryAttack::create("tests/data/small_wordlist.txt", 0, 1);
    ASSERT_TRUE(attack.has_value());

    std::vector<std::string> words;
    while (auto word = attack->next()) {
        words.push_back(std::move(*word));
    }
    EXPECT_EQ(words.size(), 10);
    EXPECT_EQ(words.front(), "password");
    EXPECT_EQ(words.back(), "trustno1");
}

TEST(DictionaryAttackTest, PartitionsAcrossThreads) {
    constexpr auto path = "tests/data/small_wordlist.txt";
    auto serial = DictionaryAttack::create(path, 0, 1);
    ASSERT_TRUE(serial);
    std::set<std::string> expected;
    while (auto word = serial->next()) {
        expected.insert(*word);
    }

    constexpr unsigned threads = 3;
    std::set<std::string> actual;
    for (unsigned i = 0; i < threads; ++i) {
        auto shard = DictionaryAttack::create(path, i, threads);
        ASSERT_TRUE(shard);
        while (auto word = shard->next()) {
            EXPECT_TRUE(actual.insert(*word).second) << *word;
        }
        EXPECT_EQ(shard->progress(), shard->total());
    }
    EXPECT_EQ(actual, expected);
}

TEST(DictionaryAttackTest, ReportsTotal) {
    auto attack = DictionaryAttack::create("tests/data/small_wordlist.txt", 0, 1);
    ASSERT_TRUE(attack.has_value());
    EXPECT_EQ(attack->total(), 10);
}

TEST(DictionaryAttackTest, MissingFileReturnsError) {
    auto attack = DictionaryAttack::create("nonexistent.txt", 0, 1);
    EXPECT_FALSE(attack.has_value());
}
