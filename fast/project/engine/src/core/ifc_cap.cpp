#include "verifork/ifc_cap.hpp"

#include <limits>

namespace verifork {

namespace {

inline constexpr uint64_t rotl64(uint64_t x, int b) noexcept {
    return (x << b) | (x >> (64 - b));
}

inline void sipround(uint64_t& v0, uint64_t& v1, uint64_t& v2, uint64_t& v3) noexcept {
    v0 += v1;
    v1 = rotl64(v1, 13);
    v1 ^= v0;
    v0 = rotl64(v0, 32);
    v2 += v3;
    v3 = rotl64(v3, 16);
    v3 ^= v2;
    v0 += v3;
    v3 = rotl64(v3, 21);
    v3 ^= v0;
    v2 += v1;
    v1 = rotl64(v1, 17);
    v1 ^= v2;
    v2 = rotl64(v2, 32);
}

// Deterministic SipHash-2-4 keyed 64-bit MAC.
uint64_t siphash24(uint64_t k0, uint64_t k1, const uint8_t* data, size_t len) noexcept {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const size_t full_blocks = len / 8;
    for (size_t i = 0; i < full_blocks; ++i) {
        const uint64_t m = read_le64(data + i * 8);
        v3 ^= m;
        sipround(v0, v1, v2, v3);
        sipround(v0, v1, v2, v3);
        v0 ^= m;
    }

    uint64_t b = static_cast<uint64_t>(len & 0xFFu) << 56;
    const size_t rem = len & 7u;
    const uint8_t* tail = data + full_blocks * 8;
    for (size_t i = 0; i < rem; ++i) {
        b |= static_cast<uint64_t>(tail[i]) << (i * 8);
    }

    v3 ^= b;
    sipround(v0, v1, v2, v3);
    sipround(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xFFULL;
    for (int i = 0; i < 4; ++i) {
        sipround(v0, v1, v2, v3);
    }

    return v0 ^ v1 ^ v2 ^ v3;
}

inline void append_u32(std::vector<uint8_t>& buf, uint32_t v) {
    uint8_t tmp[4];
    write_le32(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 4);
}

inline void append_u64(std::vector<uint8_t>& buf, uint64_t v) {
    uint8_t tmp[8];
    write_le64(tmp, v);
    buf.insert(buf.end(), tmp, tmp + 8);
}

inline void append_str(std::vector<uint8_t>& buf, const std::string& s) {
    append_u64(buf, static_cast<uint64_t>(s.size()));
    buf.insert(buf.end(), s.begin(), s.end());
}

inline uint64_t hash_u8(uint64_t h, uint8_t v) noexcept {
    return fnv1a_64(&v, 1, h);
}

inline uint64_t hash_u32(uint64_t h, uint32_t v) noexcept {
    uint8_t tmp[4];
    write_le32(tmp, v);
    return fnv1a_64(tmp, 4, h);
}

inline uint64_t hash_u64(uint64_t h, uint64_t v) noexcept {
    uint8_t tmp[8];
    write_le64(tmp, v);
    return fnv1a_64(tmp, 8, h);
}

inline uint64_t hash_str(uint64_t h, const std::string& s) noexcept {
    h = hash_u64(h, static_cast<uint64_t>(s.size()));
    if (!s.empty()) {
        h = fnv1a_64(s.data(), s.size(), h);
    }
    return h;
}

inline bool checked_add(uint64_t& acc, uint64_t val) noexcept {
    if (acc > std::numeric_limits<uint64_t>::max() - val) {
        return false;
    }
    acc += val;
    return true;
}

constexpr uint32_t kPathScopedPerms =
    kPermKvRead | kPermKvWrite | kPermVfsRead | kPermVfsWrite;

constexpr uint32_t kSinkScopedPerms =
    kPermToolPure | kPermToolIdempotent | kPermToolCompensatable | kPermToolIrreversible;

constexpr TaintMask kUntrustedControlMask =
    kTaintUntrustedTool | kTaintExternalWeb;

constexpr uint32_t kControlSensitivePerms =
    kPermToolIrreversible | kPermToolCompensatable | kPermDelegate | kPermVfsWrite;

} // namespace

IfcCapManager::IfcCapManager(uint64_t secret_seed) noexcept {
    key_k0_ = DeterministicRng::splitmix64(secret_seed ^ 0xA0761D6478BD642FULL);
    key_k1_ = DeterministicRng::splitmix64(key_k0_ ^ 0xE7037ED1A0B428DBULL);
}

uint64_t IfcCapManager::compute_mac(const CapabilityToken& tok) const noexcept {
    std::vector<uint8_t> buf;
    buf.reserve(80 + tok.path_prefix.size() + tok.sink_prefix.size());

    // Domain separation tag.
    append_u32(buf, 0x56464350u); // "VFCP"
    append_u64(buf, tok.cap_id);
    append_u64(buf, tok.parent_cap_id);
    append_u64(buf, tok.owner_branch);
    append_u64(buf, tok.fence_epoch);
    append_u32(buf, tok.perms);
    append_u32(buf, tok.max_sink_taint);
    append_u64(buf, tok.budget_micro_units);
    append_u64(buf, static_cast<uint64_t>(tok.expires_at_ns));
    append_str(buf, tok.path_prefix);
    append_str(buf, tok.sink_prefix);

    return siphash24(key_k0_, key_k1_, buf.data(), buf.size());
}

bool IfcCapManager::verify_mac(const CapabilityToken& tok) const noexcept {
    const uint64_t expected = compute_mac(tok);
    return (expected ^ tok.mac_tag) == 0ULL;
}

bool IfcCapManager::has_path_traversal(const std::string& path) noexcept {
    if (path.find('\0') != std::string::npos) {
        return true;
    }
    return path.find("..") != std::string::npos;
}

bool IfcCapManager::path_within_prefix(const std::string& candidate,
                                       const std::string& prefix) noexcept {
    if (has_path_traversal(candidate) || has_path_traversal(prefix)) {
        return false;
    }
    if (prefix.empty()) {
        return true;
    }
    if (candidate.size() < prefix.size()) {
        return false;
    }
    if (candidate.compare(0, prefix.size(), prefix) != 0) {
        return false;
    }
    if (candidate.size() == prefix.size()) {
        return true;
    }
    if (prefix.back() == '/') {
        return true;
    }
    return candidate[prefix.size()] == '/';
}

bool IfcCapManager::sink_within_prefix(const std::string& candidate,
                                       const std::string& prefix) noexcept {
    if (candidate.find('\0') != std::string::npos || prefix.find('\0') != std::string::npos) {
        return false;
    }
    if (prefix.empty()) {
        return true;
    }
    if (candidate.size() < prefix.size()) {
        return false;
    }
    return candidate.compare(0, prefix.size(), prefix) == 0;
}

bool IfcCapManager::tokens_immutable_equal(const CapabilityToken& a,
                                           const CapabilityToken& b) noexcept {
    return a.cap_id == b.cap_id &&
           a.parent_cap_id == b.parent_cap_id &&
           a.owner_branch == b.owner_branch &&
           a.fence_epoch == b.fence_epoch &&
           a.perms == b.perms &&
           a.max_sink_taint == b.max_sink_taint &&
           a.budget_micro_units == b.budget_micro_units &&
           a.expires_at_ns == b.expires_at_ns &&
           a.path_prefix == b.path_prefix &&
           a.sink_prefix == b.sink_prefix &&
           a.mac_tag == b.mac_tag;
}

Status IfcCapManager::mint_root(BranchId branch,
                                uint32_t perms,
                                TaintMask max_sink_taint,
                                uint64_t budget_micro_units,
                                TimestampNs expires_at_ns,
                                const std::string& path_prefix,
                                const std::string& sink_prefix,
                                Epoch fence_epoch,
                                CapabilityToken& out_tok) {
    if (branch == kInvalidBranchId || (perms & ~kPermAll) != 0u ||
        has_path_traversal(path_prefix) || sink_prefix.find('\0') != std::string::npos) {
        return Status::InvalidArgument;
    }
    if (fence_epoch == 0 || fence_epoch < min_active_epoch_) {
        return Status::FencedStaleEpoch;
    }

    uint64_t current_total = total_minted_budget();
    if (!checked_add(current_total, budget_micro_units)) {
        return Status::QuotaExceeded;
    }

    CapabilityToken tok;
    tok.cap_id = next_cap_id_++;
    tok.parent_cap_id = 0;
    tok.owner_branch = branch;
    tok.fence_epoch = fence_epoch;
    tok.perms = perms;
    tok.max_sink_taint = max_sink_taint;
    tok.budget_micro_units = budget_micro_units;
    tok.expires_at_ns = expires_at_ns;
    tok.path_prefix = path_prefix;
    tok.sink_prefix = sink_prefix;
    tok.revoked = false;
    tok.mac_tag = compute_mac(tok);

    TokenRecord rec;
    rec.token = tok;
    rec.root_cap_id = tok.cap_id;
    rec.remaining_budget = budget_micro_units;
    rec.spent_budget = 0;

    tokens_.emplace(tok.cap_id, std::move(rec));
    root_pools_.emplace(tok.cap_id, RootBudgetPool{budget_micro_units, 0});
    branch_caps_[branch].push_back(tok.cap_id);

    out_tok = tok;
    return Status::Ok;
}

Status IfcCapManager::delegate(CapId parent_cap_id,
                               BranchId child_branch,
                               uint32_t req_perms,
                               TaintMask req_max_sink_taint,
                               uint64_t req_budget,
                               TimestampNs req_expires_at_ns,
                               const std::string& req_path_prefix,
                               const std::string& req_sink_prefix,
                               Epoch fence_epoch,
                               TimestampNs now_ns,
                               CapabilityToken& out_child) {
    if (child_branch == kInvalidBranchId || (req_perms & ~kPermAll) != 0u) {
        return Status::InvalidArgument;
    }

    auto it = tokens_.find(parent_cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }

    TokenRecord& parent_rec = it->second;
    const CapabilityToken& parent = parent_rec.token;

    if (!verify_mac(parent)) {
        return Status::CapabilityDenied;
    }
    if (parent.revoked) {
        return Status::Revoked;
    }
    if (now_ns > parent.expires_at_ns) {
        return Status::CapabilityDenied;
    }
    if (fence_epoch == 0 || parent.fence_epoch < min_active_epoch_ ||
        fence_epoch != parent.fence_epoch) {
        return Status::FencedStaleEpoch;
    }
    if ((parent.perms & kPermDelegate) == 0u) {
        return Status::CapabilityDenied;
    }

    // Strict monotonic attenuation lattice checks.
    if ((req_perms & ~parent.perms) != 0u) {
        return Status::CapabilityDenied;
    }
    if (!taint_leq(req_max_sink_taint, parent.max_sink_taint)) {
        return Status::CapabilityDenied;
    }
    if (req_expires_at_ns > parent.expires_at_ns) {
        return Status::CapabilityDenied;
    }
    if (!path_within_prefix(req_path_prefix, parent.path_prefix)) {
        return Status::CapabilityDenied;
    }
    if (!sink_within_prefix(req_sink_prefix, parent.sink_prefix)) {
        return Status::CapabilityDenied;
    }

    // Conserved budget transfer from parent's remaining available budget.
    if (req_budget > parent_rec.remaining_budget) {
        return Status::BudgetExceeded;
    }
    parent_rec.remaining_budget -= req_budget;

    CapabilityToken child;
    child.cap_id = next_cap_id_++;
    child.parent_cap_id = parent_cap_id;
    child.owner_branch = child_branch;
    child.fence_epoch = fence_epoch;
    child.perms = req_perms;
    child.max_sink_taint = req_max_sink_taint;
    child.budget_micro_units = req_budget;
    child.expires_at_ns = req_expires_at_ns;
    child.path_prefix = req_path_prefix;
    child.sink_prefix = req_sink_prefix;
    child.revoked = false;
    child.mac_tag = compute_mac(child);

    TokenRecord child_rec;
    child_rec.token = child;
    child_rec.root_cap_id = parent_rec.root_cap_id;
    child_rec.remaining_budget = req_budget;
    child_rec.spent_budget = 0;

    parent_rec.children.push_back(child.cap_id);
    tokens_.emplace(child.cap_id, std::move(child_rec));
    branch_caps_[child_branch].push_back(child.cap_id);

    out_child = child;
    return Status::Ok;
}

uint64_t IfcCapManager::revoke_subtree(CapId cap_id) noexcept {
    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return 0;
    }

    uint64_t reclaimed = 0;
    TokenRecord& rec = it->second;
    if (!rec.token.revoked) {
        rec.token.revoked = true;
        reclaimed += rec.remaining_budget;
        rec.remaining_budget = 0;
    }

    for (CapId child_id : rec.children) {
        reclaimed += revoke_subtree(child_id);
    }
    return reclaimed;
}

Status IfcCapManager::revoke(CapId cap_id) {
    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }

    const CapId root_id = it->second.root_cap_id;
    CapId ancestor_id = it->second.token.parent_cap_id;

    // Revoke target and all descendants, collecting all unspent reserved budget.
    const uint64_t reclaimed = revoke_subtree(cap_id);

    if (reclaimed > 0) {
        // Return unspent budget to the nearest non-revoked ancestor, or root pool.
        while (ancestor_id != 0) {
            auto anc_it = tokens_.find(ancestor_id);
            if (anc_it == tokens_.end()) {
                break;
            }
            if (!anc_it->second.token.revoked) {
                anc_it->second.remaining_budget += reclaimed;
                return Status::Ok;
            }
            ancestor_id = anc_it->second.token.parent_cap_id;
        }
        auto pool_it = root_pools_.find(root_id);
        if (pool_it != root_pools_.end()) {
            pool_it->second.reclaimed_pool += reclaimed;
        }
    }

    return Status::Ok;
}

Status IfcCapManager::release_branch_budgets(BranchId aborted_branch) {
    if (aborted_branch == kInvalidBranchId) {
        return Status::InvalidArgument;
    }

    auto it = branch_caps_.find(aborted_branch);
    if (it == branch_caps_.end()) {
        return Status::Ok;
    }

    // CapIds are assigned monotonically so parents always precede children.
    for (CapId cap_id : it->second) {
        auto tok_it = tokens_.find(cap_id);
        if (tok_it != tokens_.end() && !tok_it->second.token.revoked) {
            Status s = revoke(cap_id);
            if (s != Status::Ok) {
                return s;
            }
        }
    }

    return Status::Ok;
}

Status IfcCapManager::authorize_action(CapId cap_id,
                                       uint32_t required_perm,
                                       const std::string& target_path_or_sink,
                                       TaintMask control_flow_taint,
                                       TaintMask payload_taint,
                                       uint64_t cost_micro_units,
                                       Epoch fence_epoch,
                                       TimestampNs now_ns) {
    if (required_perm == kPermNone || (required_perm & ~kPermAll) != 0u) {
        return Status::InvalidArgument;
    }

    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }

    TokenRecord& rec = it->second;
    const CapabilityToken& tok = rec.token;

    if (!verify_mac(tok)) {
        return Status::CapabilityDenied;
    }
    if (tok.revoked) {
        return Status::Revoked;
    }
    if (now_ns > tok.expires_at_ns) {
        return Status::CapabilityDenied;
    }
    if (fence_epoch == 0 || tok.fence_epoch < min_active_epoch_ ||
        fence_epoch != tok.fence_epoch) {
        return Status::FencedStaleEpoch;
    }
    if ((required_perm & ~tok.perms) != 0u) {
        return Status::CapabilityDenied;
    }

    // Dual-Channel IFC: Non-Interference Rule (control-flow integrity).
    if ((control_flow_taint & kUntrustedControlMask) != 0u &&
        (required_perm & kControlSensitivePerms) != 0u) {
        return Status::TaintViolation;
    }

    // Dual-Channel IFC: Sink Taint Rule (confidentiality / exfiltration guard).
    if (!taint_leq(payload_taint, tok.max_sink_taint)) {
        return Status::TaintViolation;
    }

    // Prefix scope checks.
    if ((required_perm & kPathScopedPerms) != 0u) {
        if (!path_within_prefix(target_path_or_sink, tok.path_prefix)) {
            return Status::CapabilityDenied;
        }
    }
    if ((required_perm & kSinkScopedPerms) != 0u) {
        if (!sink_within_prefix(target_path_or_sink, tok.sink_prefix)) {
            return Status::CapabilityDenied;
        }
    }

    // Conserved budget enforcement.
    if (cost_micro_units > rec.remaining_budget) {
        return Status::BudgetExceeded;
    }

    rec.remaining_budget -= cost_micro_units;
    rec.spent_budget += cost_micro_units;
    return Status::Ok;
}

Status IfcCapManager::authorize_action(const CapabilityToken& presented_tok,
                                       uint32_t required_perm,
                                       const std::string& target_path_or_sink,
                                       TaintMask control_flow_taint,
                                       TaintMask payload_taint,
                                       uint64_t cost_micro_units,
                                       Epoch fence_epoch,
                                       TimestampNs now_ns) {
    if (!verify_mac(presented_tok)) {
        return Status::CapabilityDenied;
    }

    auto it = tokens_.find(presented_tok.cap_id);
    if (it == tokens_.end()) {
        return Status::CapabilityDenied;
    }
    if (!tokens_immutable_equal(presented_tok, it->second.token)) {
        return Status::CapabilityDenied;
    }

    return authorize_action(presented_tok.cap_id,
                            required_perm,
                            target_path_or_sink,
                            control_flow_taint,
                            payload_taint,
                            cost_micro_units,
                            fence_epoch,
                            now_ns);
}

Status IfcCapManager::declassify(CapId cap_id,
                                 TaintMask input_taint,
                                 TaintMask bits_to_clear,
                                 Epoch fence_epoch,
                                 TimestampNs now_ns,
                                 TaintMask& out_taint) {
    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }

    const CapabilityToken& tok = it->second.token;
    if (!verify_mac(tok)) {
        return Status::CapabilityDenied;
    }
    if (tok.revoked) {
        return Status::Revoked;
    }
    if (now_ns > tok.expires_at_ns) {
        return Status::CapabilityDenied;
    }
    if (fence_epoch == 0 || tok.fence_epoch < min_active_epoch_ ||
        fence_epoch != tok.fence_epoch) {
        return Status::FencedStaleEpoch;
    }
    if ((tok.perms & kPermDeclassify) == 0u) {
        return Status::CapabilityDenied;
    }

    const TaintMask cleared = input_taint & bits_to_clear;
    out_taint = input_taint & ~bits_to_clear;

    DeclassificationAuditEntry entry;
    entry.audit_seq = next_audit_seq_++;
    entry.cap_id = tok.cap_id;
    entry.owner_branch = tok.owner_branch;
    entry.fence_epoch = fence_epoch;
    entry.timestamp_ns = now_ns;
    entry.input_taint = input_taint;
    entry.bits_cleared = cleared;
    entry.output_taint = out_taint;
    declassification_audit_.push_back(entry);

    return Status::Ok;
}

void IfcCapManager::advance_epoch(Epoch min_active_epoch) noexcept {
    if (min_active_epoch > min_active_epoch_) {
        min_active_epoch_ = min_active_epoch;
    }
}

Status IfcCapManager::get_token(CapId cap_id, CapabilityToken& out_tok) const {
    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }
    out_tok = it->second.token;
    return Status::Ok;
}

Status IfcCapManager::get_budget_info(CapId cap_id,
                                      uint64_t& out_remaining,
                                      uint64_t& out_spent) const {
    auto it = tokens_.find(cap_id);
    if (it == tokens_.end()) {
        return Status::NotFound;
    }
    out_remaining = it->second.remaining_budget;
    out_spent = it->second.spent_budget;
    return Status::Ok;
}

uint64_t IfcCapManager::total_minted_budget() const noexcept {
    uint64_t total = 0;
    for (const auto& kv : root_pools_) {
        total += kv.second.minted_budget;
    }
    return total;
}

uint64_t IfcCapManager::total_spent_budget() const noexcept {
    uint64_t total = 0;
    for (const auto& kv : tokens_) {
        total += kv.second.spent_budget;
    }
    return total;
}

uint64_t IfcCapManager::total_reserved_budget() const noexcept {
    uint64_t total = 0;
    for (const auto& kv : tokens_) {
        if (!kv.second.token.revoked) {
            total += kv.second.remaining_budget;
        }
    }
    return total;
}

uint64_t IfcCapManager::total_reclaimed_root_budget() const noexcept {
    uint64_t total = 0;
    for (const auto& kv : root_pools_) {
        total += kv.second.reclaimed_pool;
    }
    return total;
}

bool IfcCapManager::verify_budget_conservation() const noexcept {
    std::map<CapId, uint64_t> tree_accounted;
    for (const auto& kv : root_pools_) {
        tree_accounted.emplace(kv.first, kv.second.reclaimed_pool);
    }

    for (const auto& kv : tokens_) {
        const TokenRecord& rec = kv.second;
        if (rec.token.revoked && rec.remaining_budget != 0) {
            return false;
        }
        auto pool_it = tree_accounted.find(rec.root_cap_id);
        if (pool_it == tree_accounted.end()) {
            return false;
        }
        if (!checked_add(pool_it->second, rec.remaining_budget)) {
            return false;
        }
        if (!checked_add(pool_it->second, rec.spent_budget)) {
            return false;
        }
    }

    uint64_t global_minted = 0;
    uint64_t global_accounted = 0;
    for (const auto& kv : root_pools_) {
        auto acc_it = tree_accounted.find(kv.first);
        if (acc_it == tree_accounted.end()) {
            return false;
        }
        if (acc_it->second != kv.second.minted_budget) {
            return false;
        }
        if (!checked_add(global_minted, kv.second.minted_budget)) {
            return false;
        }
        if (!checked_add(global_accounted, acc_it->second)) {
            return false;
        }
    }

    return global_minted == global_accounted;
}

uint64_t IfcCapManager::state_hash() const {
    uint64_t h = 14695981039346656037ULL;
    h = hash_u64(h, next_cap_id_);
    h = hash_u64(h, min_active_epoch_);
    h = hash_u64(h, next_audit_seq_);

    for (const auto& kv : root_pools_) {
        h = hash_u64(h, kv.first);
        h = hash_u64(h, kv.second.minted_budget);
        h = hash_u64(h, kv.second.reclaimed_pool);
    }

    for (const auto& kv : tokens_) {
        const TokenRecord& rec = kv.second;
        const CapabilityToken& t = rec.token;
        h = hash_u64(h, t.cap_id);
        h = hash_u64(h, t.parent_cap_id);
        h = hash_u64(h, t.owner_branch);
        h = hash_u64(h, t.fence_epoch);
        h = hash_u32(h, t.perms);
        h = hash_u32(h, t.max_sink_taint);
        h = hash_u64(h, t.budget_micro_units);
        h = hash_u64(h, static_cast<uint64_t>(t.expires_at_ns));
        h = hash_str(h, t.path_prefix);
        h = hash_str(h, t.sink_prefix);
        h = hash_u64(h, t.mac_tag);
        h = hash_u8(h, static_cast<uint8_t>(t.revoked ? 1u : 0u));
        h = hash_u64(h, rec.root_cap_id);
        h = hash_u64(h, rec.remaining_budget);
        h = hash_u64(h, rec.spent_budget);
    }

    for (const auto& entry : declassification_audit_) {
        h = hash_u64(h, entry.audit_seq);
        h = hash_u64(h, entry.cap_id);
        h = hash_u64(h, entry.owner_branch);
        h = hash_u64(h, entry.fence_epoch);
        h = hash_u64(h, static_cast<uint64_t>(entry.timestamp_ns));
        h = hash_u32(h, entry.input_taint);
        h = hash_u32(h, entry.bits_cleared);
        h = hash_u32(h, entry.output_taint);
    }

    return h;
}

} // namespace verifork
