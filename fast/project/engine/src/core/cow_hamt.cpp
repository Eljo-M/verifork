#include "verifork/cow_hamt.hpp"

#include <algorithm>
#include <bit>
#include <set>

namespace verifork {

namespace {

inline uint64_t hash_u32_le(uint64_t seed, uint32_t v) noexcept {
    uint8_t buf[4];
    write_le32(buf, v);
    return fnv1a_64(buf, sizeof(buf), seed);
}

inline uint64_t hash_u64_le(uint64_t seed, uint64_t v) noexcept {
    uint8_t buf[8];
    write_le64(buf, v);
    return fnv1a_64(buf, sizeof(buf), seed);
}

inline uint64_t hash_bytes_framed(uint64_t seed, const std::string& s) noexcept {
    seed = hash_u64_le(seed, static_cast<uint64_t>(s.size()));
    if (!s.empty()) {
        seed = fnv1a_64(s.data(), s.size(), seed);
    }
    return seed;
}

} // namespace

std::shared_ptr<const CowHamt::Node> CowHamt::Node::make_leaf(
    uint64_t h, std::string k, KvValue v) {
    auto n = std::make_shared<Node>();
    n->kind = NodeKind::Leaf;
    n->hash = h;
    n->subtree_size = 1;
    n->subtree_nodes = 1;
    n->key = std::move(k);
    n->value = std::move(v);
    return n;
}

std::shared_ptr<const CowHamt::Node> CowHamt::Node::make_collision(
    uint64_t h, std::vector<std::pair<std::string, KvValue>> sorted_entries) {
    auto n = std::make_shared<Node>();
    n->kind = NodeKind::Collision;
    n->hash = h;
    n->subtree_size = sorted_entries.size();
    n->subtree_nodes = 1;
    n->entries = std::move(sorted_entries);
    return n;
}

std::shared_ptr<const CowHamt::Node> CowHamt::Node::make_internal(
    uint32_t bm, std::vector<std::shared_ptr<const Node>> kids) {
    auto n = std::make_shared<Node>();
    n->kind = NodeKind::Internal;
    n->bitmap = bm;
    size_t total_size = 0;
    size_t total_nodes = 1;
    for (const auto& child : kids) {
        total_size += child->subtree_size;
        total_nodes += child->subtree_nodes;
    }
    n->subtree_size = total_size;
    n->subtree_nodes = total_nodes;
    n->children = std::move(kids);
    return n;
}

CowHamt::CowHamt() noexcept : root_(nullptr), hash_fn_(&CowHamt::default_hash) {}

CowHamt::CowHamt(HashFn hash_fn) noexcept
    : root_(nullptr), hash_fn_(hash_fn ? hash_fn : &CowHamt::default_hash) {}

CowHamt::CowHamt(std::shared_ptr<const Node> root, HashFn hash_fn) noexcept
    : root_(std::move(root)), hash_fn_(hash_fn ? hash_fn : &CowHamt::default_hash) {}

uint64_t CowHamt::default_hash(const std::string& key) noexcept {
    uint64_t h = fnv1a_64(key.data(), key.size());
    return DeterministicRng::splitmix64(h ^ static_cast<uint64_t>(key.size()));
}

uint32_t CowHamt::chunk_at(uint64_t hash, uint32_t shift) noexcept {
    if (shift >= 64u) {
        return 0u;
    }
    return static_cast<uint32_t>((hash >> shift) & kLevelMask);
}

size_t CowHamt::slot_index(uint32_t bitmap, uint32_t bit) noexcept {
    return static_cast<size_t>(std::popcount(bitmap & (bit - 1u)));
}

CowHamt CowHamt::fork() const noexcept {
    return CowHamt(root_, hash_fn_);
}

CowHamt CowHamt::put(const std::string& key, KvValue val) const {
    const uint64_t h = hash_fn_(key);
    auto new_root = put_node(root_, h, key, std::move(val), 0u);
    return CowHamt(std::move(new_root), hash_fn_);
}

CowHamt CowHamt::erase(const std::string& key, bool* removed) const {
    bool did_remove = false;
    const uint64_t h = hash_fn_(key);
    auto new_root = erase_node(root_, h, key, 0u, did_remove);
    if (removed) {
        *removed = did_remove;
    }
    if (!did_remove) {
        return *this;
    }
    return CowHamt(std::move(new_root), hash_fn_);
}

std::optional<KvValue> CowHamt::get(const std::string& key) const {
    const uint64_t h = hash_fn_(key);
    const KvValue* found = get_node(root_.get(), h, key, 0u);
    if (!found) {
        return std::nullopt;
    }
    return *found;
}

size_t CowHamt::size() const noexcept {
    return root_ ? root_->subtree_size : 0u;
}

size_t CowHamt::node_count() const noexcept {
    return root_ ? root_->subtree_nodes : 0u;
}

std::shared_ptr<const CowHamt::Node> CowHamt::put_node(
    const std::shared_ptr<const Node>& node,
    uint64_t hash,
    const std::string& key,
    KvValue&& val,
    uint32_t shift) {
    if (!node) {
        return Node::make_leaf(hash, key, std::move(val));
    }

    if (node->kind == NodeKind::Leaf) {
        if (node->hash == hash) {
            if (node->key == key) {
                if (node->value == val) {
                    return node;
                }
                return Node::make_leaf(hash, key, std::move(val));
            }
            // Identical 64-bit hash with distinct keys -> Collision node (sorted by key).
            std::vector<std::pair<std::string, KvValue>> entries;
            entries.reserve(2);
            if (node->key < key) {
                entries.emplace_back(node->key, node->value);
                entries.emplace_back(key, std::move(val));
            } else {
                entries.emplace_back(key, std::move(val));
                entries.emplace_back(node->key, node->value);
            }
            return Node::make_collision(hash, std::move(entries));
        }

        // Different hashes: promote into an Internal node at the current shift.
        const uint32_t existing_bit = 1u << chunk_at(node->hash, shift);
        std::vector<std::shared_ptr<const Node>> kids;
        kids.reserve(2);
        kids.push_back(node);
        auto internal = Node::make_internal(existing_bit, std::move(kids));
        return put_node(internal, hash, key, std::move(val), shift);
    }

    if (node->kind == NodeKind::Collision) {
        if (node->hash == hash) {
            auto entries = node->entries;
            auto it = std::lower_bound(
                entries.begin(), entries.end(), key,
                [](const std::pair<std::string, KvValue>& e, const std::string& k) {
                    return e.first < k;
                });
            if (it != entries.end() && it->first == key) {
                if (it->second == val) {
                    return node;
                }
                it->second = std::move(val);
            } else {
                entries.emplace(it, key, std::move(val));
            }
            return Node::make_collision(hash, std::move(entries));
        }

        // Different hash collided with prefix of an existing Collision node: wrap in Internal.
        const uint32_t existing_bit = 1u << chunk_at(node->hash, shift);
        std::vector<std::shared_ptr<const Node>> kids;
        kids.reserve(2);
        kids.push_back(node);
        auto internal = Node::make_internal(existing_bit, std::move(kids));
        return put_node(internal, hash, key, std::move(val), shift);
    }

    // Internal node path-copying update.
    const uint32_t bit = 1u << chunk_at(hash, shift);
    const size_t idx = slot_index(node->bitmap, bit);

    if ((node->bitmap & bit) == 0u) {
        auto kids = node->children;
        kids.insert(kids.begin() + static_cast<std::ptrdiff_t>(idx),
                    Node::make_leaf(hash, key, std::move(val)));
        return Node::make_internal(node->bitmap | bit, std::move(kids));
    }

    auto updated_child = put_node(node->children[idx], hash, key, std::move(val), shift + kBitsPerLevel);
    if (updated_child.get() == node->children[idx].get()) {
        return node;
    }

    auto kids = node->children;
    kids[idx] = std::move(updated_child);
    return Node::make_internal(node->bitmap, std::move(kids));
}

std::shared_ptr<const CowHamt::Node> CowHamt::erase_node(
    const std::shared_ptr<const Node>& node,
    uint64_t hash,
    const std::string& key,
    uint32_t shift,
    bool& removed) {
    if (!node) {
        return nullptr;
    }

    if (node->kind == NodeKind::Leaf) {
        if (node->hash == hash && node->key == key) {
            removed = true;
            return nullptr;
        }
        return node;
    }

    if (node->kind == NodeKind::Collision) {
        if (node->hash != hash) {
            return node;
        }
        auto it = std::lower_bound(
            node->entries.begin(), node->entries.end(), key,
            [](const std::pair<std::string, KvValue>& e, const std::string& k) {
                return e.first < k;
            });
        if (it == node->entries.end() || it->first != key) {
            return node;
        }
        removed = true;
        if (node->entries.size() == 2u) {
            const size_t keep_idx = (it == node->entries.begin()) ? 1u : 0u;
            return Node::make_leaf(hash, node->entries[keep_idx].first, node->entries[keep_idx].second);
        }
        auto entries = node->entries;
        entries.erase(entries.begin() + std::distance(node->entries.begin(), it));
        return Node::make_collision(hash, std::move(entries));
    }

    // Internal node.
    const uint32_t bit = 1u << chunk_at(hash, shift);
    if ((node->bitmap & bit) == 0u) {
        return node;
    }

    const size_t idx = slot_index(node->bitmap, bit);
    auto updated_child = erase_node(node->children[idx], hash, key, shift + kBitsPerLevel, removed);
    if (!removed) {
        return node;
    }

    if (!updated_child) {
        const uint32_t new_bitmap = node->bitmap & ~bit;
        if (new_bitmap == 0u) {
            return nullptr;
        }
        auto kids = node->children;
        kids.erase(kids.begin() + static_cast<std::ptrdiff_t>(idx));
        // Collapse single-child Internal node when child is Leaf or Collision to keep shape canonical.
        if (kids.size() == 1u && kids[0]->kind != NodeKind::Internal) {
            return kids[0];
        }
        return Node::make_internal(new_bitmap, std::move(kids));
    }

    auto kids = node->children;
    kids[idx] = std::move(updated_child);
    if (kids.size() == 1u && kids[0]->kind != NodeKind::Internal) {
        return kids[0];
    }
    return Node::make_internal(node->bitmap, std::move(kids));
}

const KvValue* CowHamt::get_node(
    const Node* node,
    uint64_t hash,
    const std::string& key,
    uint32_t shift) noexcept {
    while (node) {
        if (node->kind == NodeKind::Leaf) {
            if (node->hash == hash && node->key == key) {
                return &node->value;
            }
            return nullptr;
        }
        if (node->kind == NodeKind::Collision) {
            if (node->hash != hash) {
                return nullptr;
            }
            auto it = std::lower_bound(
                node->entries.begin(), node->entries.end(), key,
                [](const std::pair<std::string, KvValue>& e, const std::string& k) {
                    return e.first < k;
                });
            if (it != node->entries.end() && it->first == key) {
                return &it->second;
            }
            return nullptr;
        }
        const uint32_t bit = 1u << chunk_at(hash, shift);
        if ((node->bitmap & bit) == 0u) {
            return nullptr;
        }
        const size_t idx = slot_index(node->bitmap, bit);
        node = node->children[idx].get();
        shift += kBitsPerLevel;
    }
    return nullptr;
}

void CowHamt::collect_map(const Node* node, std::map<std::string, KvValue>& out) {
    if (!node) {
        return;
    }
    if (node->kind == NodeKind::Leaf) {
        out.emplace(node->key, node->value);
        return;
    }
    if (node->kind == NodeKind::Collision) {
        for (const auto& kv : node->entries) {
            out.emplace(kv.first, kv.second);
        }
        return;
    }
    for (const auto& child : node->children) {
        collect_map(child.get(), out);
    }
}

std::map<std::string, KvValue> CowHamt::to_sorted_map() const {
    std::map<std::string, KvValue> out;
    collect_map(root_.get(), out);
    return out;
}

void CowHamt::collect_refs(
    const Node* node,
    std::vector<std::pair<const std::string*, const KvValue*>>& out) {
    if (!node) {
        return;
    }
    if (node->kind == NodeKind::Leaf) {
        out.emplace_back(&node->key, &node->value);
        return;
    }
    if (node->kind == NodeKind::Collision) {
        for (const auto& kv : node->entries) {
            out.emplace_back(&kv.first, &kv.second);
        }
        return;
    }
    for (const auto& child : node->children) {
        collect_refs(child.get(), out);
    }
}

uint64_t CowHamt::state_hash() const {
    // Equal roots share every key, byte, taint, version and epoch. Store only
    // the canonical result. Zero is a legal answer and causes recomputation.
    if (root_) {
        const auto saved = root_->canonical_cache.load(std::memory_order_relaxed);
        if (saved != 0) return saved;
    }
    std::vector<std::pair<const std::string*, const KvValue*>> refs;
    refs.reserve(size());
    collect_refs(root_.get(), refs);

    std::sort(refs.begin(), refs.end(), [](const auto& lhs, const auto& rhs) {
        return *lhs.first < *rhs.first;
    });

    uint64_t h = fnv1a_64("VFK_HAMT_V1", 11u);
    h = hash_u64_le(h, static_cast<uint64_t>(refs.size()));
    for (const auto& entry : refs) {
        h = hash_bytes_framed(h, *entry.first);
        h = hash_bytes_framed(h, entry.second->data);
        h = hash_u32_le(h, entry.second->taint);
        h = hash_u64_le(h, entry.second->version);
        h = hash_u64_le(h, entry.second->epoch);
    }
    if (root_) root_->canonical_cache.store(h, std::memory_order_relaxed);
    return h;
}

void CowHamt::collect_diff_all(
    const Node* node,
    DiffEntry::Kind kind,
    std::vector<DiffEntry>& out) {
    if (!node) {
        return;
    }
    if (node->kind == NodeKind::Leaf) {
        if (kind == DiffEntry::Added) {
            out.push_back(DiffEntry{DiffEntry::Added, node->key, std::nullopt, node->value});
        } else {
            out.push_back(DiffEntry{DiffEntry::Deleted, node->key, node->value, std::nullopt});
        }
        return;
    }
    if (node->kind == NodeKind::Collision) {
        for (const auto& kv : node->entries) {
            if (kind == DiffEntry::Added) {
                out.push_back(DiffEntry{DiffEntry::Added, kv.first, std::nullopt, kv.second});
            } else {
                out.push_back(DiffEntry{DiffEntry::Deleted, kv.first, kv.second, std::nullopt});
            }
        }
        return;
    }
    for (const auto& child : node->children) {
        collect_diff_all(child.get(), kind, out);
    }
}

void CowHamt::diff_same_hash(
    const Node* a,
    const Node* b,
    std::vector<DiffEntry>& out) {
    // Both a and b are Leaf or Collision with identical hash.
    auto get_view = [](const Node* n, std::vector<std::pair<const std::string*, const KvValue*>>& v) {
        if (n->kind == NodeKind::Leaf) {
            v.emplace_back(&n->key, &n->value);
        } else {
            v.reserve(n->entries.size());
            for (const auto& kv : n->entries) {
                v.emplace_back(&kv.first, &kv.second);
            }
        }
    };

    std::vector<std::pair<const std::string*, const KvValue*>> va;
    std::vector<std::pair<const std::string*, const KvValue*>> vb;
    get_view(a, va);
    get_view(b, vb);

    size_t ia = 0;
    size_t ib = 0;
    while (ia < va.size() && ib < vb.size()) {
        const std::string& ka = *va[ia].first;
        const std::string& kb = *vb[ib].first;
        if (ka < kb) {
            out.push_back(DiffEntry{DiffEntry::Deleted, ka, *va[ia].second, std::nullopt});
            ++ia;
        } else if (kb < ka) {
            out.push_back(DiffEntry{DiffEntry::Added, kb, std::nullopt, *vb[ib].second});
            ++ib;
        } else {
            if (*va[ia].second != *vb[ib].second) {
                out.push_back(DiffEntry{DiffEntry::Modified, ka, *va[ia].second, *vb[ib].second});
            }
            ++ia;
            ++ib;
        }
    }
    while (ia < va.size()) {
        out.push_back(DiffEntry{DiffEntry::Deleted, *va[ia].first, *va[ia].second, std::nullopt});
        ++ia;
    }
    while (ib < vb.size()) {
        out.push_back(DiffEntry{DiffEntry::Added, *vb[ib].first, std::nullopt, *vb[ib].second});
        ++ib;
    }
}

void CowHamt::diff_nodes(
    const std::shared_ptr<const Node>& a,
    const std::shared_ptr<const Node>& b,
    uint32_t shift,
    std::vector<DiffEntry>& out) {
    // Structural subtree skip: identical shared pointers have zero diff.
    if (a.get() == b.get()) {
        return;
    }
    if (!a) {
        collect_diff_all(b.get(), DiffEntry::Added, out);
        return;
    }
    if (!b) {
        collect_diff_all(a.get(), DiffEntry::Deleted, out);
        return;
    }

    if (a->kind == NodeKind::Internal && b->kind == NodeKind::Internal) {
        uint32_t mask = a->bitmap | b->bitmap;
        while (mask != 0u) {
            const uint32_t lsb_idx = static_cast<uint32_t>(std::countr_zero(mask));
            const uint32_t bit = 1u << lsb_idx;
            mask &= (mask - 1u);

            const bool in_a = (a->bitmap & bit) != 0u;
            const bool in_b = (b->bitmap & bit) != 0u;
            if (in_a && in_b) {
                const size_t ia = slot_index(a->bitmap, bit);
                const size_t ib = slot_index(b->bitmap, bit);
                diff_nodes(a->children[ia], b->children[ib], shift + kBitsPerLevel, out);
            } else if (in_a) {
                collect_diff_all(a->children[slot_index(a->bitmap, bit)].get(), DiffEntry::Deleted, out);
            } else {
                collect_diff_all(b->children[slot_index(b->bitmap, bit)].get(), DiffEntry::Added, out);
            }
        }
        return;
    }

    if (a->kind != NodeKind::Internal && b->kind == NodeKind::Internal) {
        const uint32_t a_bit = 1u << chunk_at(a->hash, shift);
        uint32_t mask = b->bitmap;
        bool matched_slot = false;
        while (mask != 0u) {
            const uint32_t lsb_idx = static_cast<uint32_t>(std::countr_zero(mask));
            const uint32_t bit = 1u << lsb_idx;
            mask &= (mask - 1u);

            const size_t ib = slot_index(b->bitmap, bit);
            if (bit == a_bit) {
                matched_slot = true;
                diff_nodes(a, b->children[ib], shift + kBitsPerLevel, out);
            } else {
                collect_diff_all(b->children[ib].get(), DiffEntry::Added, out);
            }
        }
        if (!matched_slot) {
            collect_diff_all(a.get(), DiffEntry::Deleted, out);
        }
        return;
    }

    if (a->kind == NodeKind::Internal && b->kind != NodeKind::Internal) {
        const uint32_t b_bit = 1u << chunk_at(b->hash, shift);
        uint32_t mask = a->bitmap;
        bool matched_slot = false;
        while (mask != 0u) {
            const uint32_t lsb_idx = static_cast<uint32_t>(std::countr_zero(mask));
            const uint32_t bit = 1u << lsb_idx;
            mask &= (mask - 1u);

            const size_t ia = slot_index(a->bitmap, bit);
            if (bit == b_bit) {
                matched_slot = true;
                diff_nodes(a->children[ia], b, shift + kBitsPerLevel, out);
            } else {
                collect_diff_all(a->children[ia].get(), DiffEntry::Deleted, out);
            }
        }
        if (!matched_slot) {
            collect_diff_all(b.get(), DiffEntry::Added, out);
        }
        return;
    }

    // Both a and b are Leaf or Collision.
    if (a->hash == b->hash) {
        diff_same_hash(a.get(), b.get(), out);
    } else {
        collect_diff_all(a.get(), DiffEntry::Deleted, out);
        collect_diff_all(b.get(), DiffEntry::Added, out);
    }
}

std::vector<CowHamt::DiffEntry> CowHamt::diff(const CowHamt& base, const CowHamt& target) {
    std::vector<DiffEntry> out;
    if (base.hash_fn_ == target.hash_fn_) {
        diff_nodes(base.root_, target.root_, 0u, out);
        std::sort(out.begin(), out.end(), [](const DiffEntry& lhs, const DiffEntry& rhs) {
            return lhs.key < rhs.key;
        });
        return out;
    }

    // Fallback when comparing trees built with different hash functions.
    const auto mb = base.to_sorted_map();
    const auto mt = target.to_sorted_map();
    auto ib = mb.begin();
    auto it = mt.begin();
    while (ib != mb.end() && it != mt.end()) {
        if (ib->first < it->first) {
            out.push_back(DiffEntry{DiffEntry::Deleted, ib->first, ib->second, std::nullopt});
            ++ib;
        } else if (it->first < ib->first) {
            out.push_back(DiffEntry{DiffEntry::Added, it->first, std::nullopt, it->second});
            ++it;
        } else {
            if (ib->second != it->second) {
                out.push_back(DiffEntry{DiffEntry::Modified, ib->first, ib->second, it->second});
            }
            ++ib;
            ++it;
        }
    }
    while (ib != mb.end()) {
        out.push_back(DiffEntry{DiffEntry::Deleted, ib->first, ib->second, std::nullopt});
        ++ib;
    }
    while (it != mt.end()) {
        out.push_back(DiffEntry{DiffEntry::Added, it->first, std::nullopt, it->second});
        ++it;
    }
    return out;
}

CowHamt::MergeResult CowHamt::merge_three_way(
    const CowHamt& base, const CowHamt& left, const CowHamt& right) {
    MergeResult result;
    const auto diff_left = diff(base, left);
    const auto diff_right = diff(base, right);

    CowHamt merged = left;
    size_t il = 0;
    size_t ir = 0;

    while (il < diff_left.size() && ir < diff_right.size()) {
        const auto& dl = diff_left[il];
        const auto& dr = diff_right[ir];

        if (dl.key < dr.key) {
            // Left-only change is already present in merged (started from left).
            ++il;
        } else if (dr.key < dl.key) {
            // Right-only change: apply directly onto merged.
            if (dr.kind == DiffEntry::Deleted) {
                merged = merged.erase(dr.key);
            } else {
                merged = merged.put(dr.key, *dr.after);
            }
            ++ir;
        } else {
            // Both branches touched the same key.
            if (dl.kind == DiffEntry::Deleted && dr.kind == DiffEntry::Deleted) {
                // Convergent delete; already deleted in merged.
            } else if (dl.kind == DiffEntry::Deleted || dr.kind == DiffEntry::Deleted) {
                // Delete vs Modify/Add conflict.
                result.conflict_keys.push_back(dl.key);
            } else {
                // Both Added or both Modified.
                if (dl.after->data == dr.after->data) {
                    // Convergent payload: preserve taint join and highest version/epoch.
                    KvValue joined = *dl.after;
                    joined.taint = taint_join(dl.after->taint, dr.after->taint);
                    if (dr.after->version > joined.version) {
                        joined.version = dr.after->version;
                    }
                    if (dr.after->epoch > joined.epoch) {
                        joined.epoch = dr.after->epoch;
                    }
                    if (joined != *dl.after) {
                        merged = merged.put(dl.key, std::move(joined));
                    }
                } else {
                    // Write-write conflict on different values.
                    result.conflict_keys.push_back(dl.key);
                }
            }
            ++il;
            ++ir;
        }
    }

    while (ir < diff_right.size()) {
        const auto& dr = diff_right[ir];
        if (dr.kind == DiffEntry::Deleted) {
            merged = merged.erase(dr.key);
        } else {
            merged = merged.put(dr.key, *dr.after);
        }
        ++ir;
    }

    if (!result.conflict_keys.empty()) {
        result.status = Status::BranchConflict;
        result.merged = base;
    } else {
        result.status = Status::Ok;
        result.merged = std::move(merged);
    }
    return result;
}

size_t CowHamt::count_unique_nodes(const std::vector<CowHamt>& trees) {
    std::set<const Node*> seen;
    std::vector<const Node*> stack;
    for (const auto& t : trees) {
        if (t.root_) {
            stack.push_back(t.root_.get());
        }
    }
    while (!stack.empty()) {
        const Node* cur = stack.back();
        stack.pop_back();
        if (!seen.insert(cur).second) {
            continue;
        }
        if (cur->kind == NodeKind::Internal) {
            for (const auto& child : cur->children) {
                stack.push_back(child.get());
            }
        }
    }
    return seen.size();
}

} // namespace verifork
