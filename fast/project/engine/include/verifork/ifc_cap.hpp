#pragma once

#include "verifork/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace verifork {

struct DeclassificationAuditEntry {
    uint64_t audit_seq = 0;
    CapId cap_id = 0;
    BranchId owner_branch = kInvalidBranchId;
    Epoch fence_epoch = 0;
    TimestampNs timestamp_ns = 0;
    TaintMask input_taint = kTaintClean;
    TaintMask bits_cleared = kTaintClean;
    TaintMask output_taint = kTaintClean;
};

// Persistent Dual-Channel Information Flow Control (IFC) & Monotonic Capability/Budget Lattice.
class IfcCapManager {
public:
    explicit IfcCapManager(uint64_t secret_seed = 0x56464B3149464331ULL) noexcept;

    // 64-bit keyed MAC (SipHash-2-4) over all immutable fields of CapabilityToken.
    uint64_t compute_mac(const CapabilityToken& tok) const noexcept;
    bool verify_mac(const CapabilityToken& tok) const noexcept;

    // Mint a new root capability with its own conserved budget pool.
    Status mint_root(BranchId branch,
                     uint32_t perms,
                     TaintMask max_sink_taint,
                     uint64_t budget_micro_units,
                     TimestampNs expires_at_ns,
                     const std::string& path_prefix,
                     const std::string& sink_prefix,
                     Epoch fence_epoch,
                     CapabilityToken& out_tok);

    // Strictly monotonic delegation with conserved budget transfer from parent to child.
    Status delegate(CapId parent_cap_id,
                    BranchId child_branch,
                    uint32_t req_perms,
                    TaintMask req_max_sink_taint,
                    uint64_t req_budget,
                    TimestampNs req_expires_at_ns,
                    const std::string& req_path_prefix,
                    const std::string& req_sink_prefix,
                    Epoch fence_epoch,
                    TimestampNs now_ns,
                    CapabilityToken& out_child);

    // Cascading revocation of cap_id and all descendants, reclaiming unspent budget
    // to the nearest non-revoked ancestor (or root pool).
    Status revoke(CapId cap_id);

    // Reclaim unspent reserved budgets for all tokens owned by an aborted speculative branch.
    Status release_branch_budgets(BranchId aborted_branch);

    // Dual-channel IFC + capability + prefix + epoch + budget authorization by CapId.
    Status authorize_action(CapId cap_id,
                            uint32_t required_perm,
                            const std::string& target_path_or_sink,
                            TaintMask control_flow_taint,
                            TaintMask payload_taint,
                            uint64_t cost_micro_units,
                            Epoch fence_epoch,
                            TimestampNs now_ns);

    // Overload validating a caller-presented CapabilityToken (rejects forged/tampered MAC).
    Status authorize_action(const CapabilityToken& presented_tok,
                            uint32_t required_perm,
                            const std::string& target_path_or_sink,
                            TaintMask control_flow_taint,
                            TaintMask payload_taint,
                            uint64_t cost_micro_units,
                            Epoch fence_epoch,
                            TimestampNs now_ns);

    // Explicit audited declassification requiring kPermDeclassify.
    Status declassify(CapId cap_id,
                      TaintMask input_taint,
                      TaintMask bits_to_clear,
                      Epoch fence_epoch,
                      TimestampNs now_ns,
                      TaintMask& out_taint);

    // Advance global fencing epoch floor (monotonically non-decreasing).
    void advance_epoch(Epoch min_active_epoch) noexcept;
    Epoch min_active_epoch() const noexcept { return min_active_epoch_; }

    // Inspection & invariant verification queries.
    Status get_token(CapId cap_id, CapabilityToken& out_tok) const;
    Status get_budget_info(CapId cap_id, uint64_t& out_remaining, uint64_t& out_spent) const;
    bool verify_budget_conservation() const noexcept;
    uint64_t state_hash() const;

    uint64_t total_minted_budget() const noexcept;
    uint64_t total_spent_budget() const noexcept;
    uint64_t total_reserved_budget() const noexcept;
    uint64_t total_reclaimed_root_budget() const noexcept;
    size_t token_count() const noexcept { return tokens_.size(); }
    const std::vector<DeclassificationAuditEntry>& declassification_audit() const noexcept {
        return declassification_audit_;
    }

private:
    struct TokenRecord {
        CapabilityToken token;
        CapId root_cap_id = 0;
        uint64_t remaining_budget = 0;
        uint64_t spent_budget = 0;
        std::vector<CapId> children;
    };

    struct RootBudgetPool {
        uint64_t minted_budget = 0;
        uint64_t reclaimed_pool = 0;
    };

    static bool has_path_traversal(const std::string& path) noexcept;
    static bool path_within_prefix(const std::string& candidate, const std::string& prefix) noexcept;
    static bool sink_within_prefix(const std::string& candidate, const std::string& prefix) noexcept;
    static bool tokens_immutable_equal(const CapabilityToken& a, const CapabilityToken& b) noexcept;

    uint64_t revoke_subtree(CapId cap_id) noexcept;

    uint64_t key_k0_ = 0;
    uint64_t key_k1_ = 0;
    CapId next_cap_id_ = 1;
    Epoch min_active_epoch_ = 1;
    uint64_t next_audit_seq_ = 1;

    std::map<CapId, TokenRecord> tokens_;
    std::map<CapId, RootBudgetPool> root_pools_;
    std::map<BranchId, std::vector<CapId>> branch_caps_;
    std::vector<DeclassificationAuditEntry> declassification_audit_;
};

} // namespace verifork
