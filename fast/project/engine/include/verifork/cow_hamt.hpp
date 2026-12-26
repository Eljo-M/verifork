#pragma once

#include "verifork/types.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace verifork {

struct KvValue {
    std::string data;
    TaintMask taint = kTaintClean;
    uint64_t version = 0;
    Epoch epoch = 0;

    bool operator==(const KvValue& other) const noexcept {
        return data == other.data &&
               taint == other.taint &&
               version == other.version &&
               epoch == other.epoch;
    }

    bool operator!=(const KvValue& other) const noexcept {
        return !(*this == other);
    }
};

// Persistent, structural-sharing 32-way Hash Array Mapped Trie (HAMT)
// for O(1) copy-on-write MVCC branching, O(Delta) structural diffing,
// and deterministic three-way branch merges.
class CowHamt {
public:
    using HashFn = uint64_t (*)(const std::string&) noexcept;

    struct DiffEntry {
        enum Kind { Added, Modified, Deleted } kind;
        std::string key;
        std::optional<KvValue> before;
        std::optional<KvValue> after;

        bool operator==(const DiffEntry& other) const noexcept {
            return kind == other.kind &&
                   key == other.key &&
                   before == other.before &&
                   after == other.after;
        }
    };

    struct MergeResult;

    CowHamt() noexcept;
    explicit CowHamt(HashFn hash_fn) noexcept;

    static uint64_t default_hash(const std::string& key) noexcept;

    // O(1) shared-pointer root clone with zero copying of unaffected subtrees.
    CowHamt fork() const noexcept;

    // Path-copying immutable update; returns a new root without mutating *this.
    CowHamt put(const std::string& key, KvValue val) const;

    // Path-copying immutable removal; sets *removed if provided.
    CowHamt erase(const std::string& key, bool* removed = nullptr) const;

    // Point lookup in O(log_32 N).
    std::optional<KvValue> get(const std::string& key) const;

    size_t size() const noexcept;
    size_t node_count() const noexcept;
    bool empty() const noexcept { return size() == 0; }

    // Deterministic lexicographically ordered traversal.
    std::map<std::string, KvValue> to_sorted_map() const;

    // Canonical deterministic 64-bit fingerprint independent of insertion order.
    uint64_t state_hash() const;

    // Structural O(Delta) diff skipping identical shared subtrees (a.get() == b.get()).
    static std::vector<DiffEntry> diff(const CowHamt& base, const CowHamt& target);

    // Three-way MVCC merge detecting write-write and write-delete conflicts,
    // merging disjoint changes cleanly, and preserving taint joins on convergent writes.
    static MergeResult merge_three_way(const CowHamt& base, const CowHamt& left, const CowHamt& right);

    // Counts distinct physical Node allocations across a set of snapshots (for sharing verification).
    static size_t count_unique_nodes(const std::vector<CowHamt>& trees);

private:
    enum class NodeKind : uint8_t {
        Internal = 0,
        Leaf = 1,
        Collision = 2
    };

    struct Node {
        // Nodes are immutable after publication. A new node always starts cold.
        // No auxiliary object or reference is published through this atomic.
        mutable std::atomic<uint64_t> canonical_cache{0};
        NodeKind kind = NodeKind::Leaf;
        uint32_t bitmap = 0;
        uint64_t hash = 0;
        size_t subtree_size = 0;
        size_t subtree_nodes = 1;

        // Internal node payload (children indexed via std::popcount on bitmap).
        std::vector<std::shared_ptr<const Node>> children;

        // Leaf node payload.
        std::string key;
        KvValue value;

        // Collision node payload (kept sorted by key for determinism).
        std::vector<std::pair<std::string, KvValue>> entries;

        static std::shared_ptr<const Node> make_leaf(uint64_t h, std::string k, KvValue v);
        static std::shared_ptr<const Node> make_collision(
            uint64_t h, std::vector<std::pair<std::string, KvValue>> sorted_entries);
        static std::shared_ptr<const Node> make_internal(
            uint32_t bm, std::vector<std::shared_ptr<const Node>> kids);
    };

    CowHamt(std::shared_ptr<const Node> root, HashFn hash_fn) noexcept;

    static constexpr uint32_t kBitsPerLevel = 5u;
    static constexpr uint32_t kLevelMask = 0x1Fu;

    static uint32_t chunk_at(uint64_t hash, uint32_t shift) noexcept;
    static size_t slot_index(uint32_t bitmap, uint32_t bit) noexcept;

    static std::shared_ptr<const Node> put_node(
        const std::shared_ptr<const Node>& node,
        uint64_t hash,
        const std::string& key,
        KvValue&& val,
        uint32_t shift);

    static std::shared_ptr<const Node> erase_node(
        const std::shared_ptr<const Node>& node,
        uint64_t hash,
        const std::string& key,
        uint32_t shift,
        bool& removed);

    static const KvValue* get_node(
        const Node* node,
        uint64_t hash,
        const std::string& key,
        uint32_t shift) noexcept;

    static void collect_map(const Node* node, std::map<std::string, KvValue>& out);
    static void collect_refs(
        const Node* node,
        std::vector<std::pair<const std::string*, const KvValue*>>& out);
    static void collect_diff_all(
        const Node* node,
        DiffEntry::Kind kind,
        std::vector<DiffEntry>& out);
    static void diff_nodes(
        const std::shared_ptr<const Node>& a,
        const std::shared_ptr<const Node>& b,
        uint32_t shift,
        std::vector<DiffEntry>& out);
    static void diff_same_hash(
        const Node* a,
        const Node* b,
        std::vector<DiffEntry>& out);

    std::shared_ptr<const Node> root_;
    HashFn hash_fn_ = &CowHamt::default_hash;
};

struct CowHamt::MergeResult {
    Status status = Status::Ok;
    CowHamt merged;
    std::vector<std::string> conflict_keys;
};

} // namespace verifork
