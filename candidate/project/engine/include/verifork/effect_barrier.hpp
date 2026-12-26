#pragma once

#include "verifork/sim_runtime.hpp"
#include "verifork/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace verifork {

using ForkGroupId = uint64_t;

struct EffectRecord {
    EffectId effect_id = 0;
    IdempotencyKey key{};
    EffectClass effect_class = EffectClass::Pure;
    EffectState state = EffectState::Staged;
    std::string sink_name;
    std::string payload;
    std::string compensation_payload;
    TaintMask payload_taint = kTaintClean;
    TimestampNs staged_at_ns = 0;
    TimestampNs dispatched_at_ns = 0;
    TimestampNs visibility_window_ns = 0;
    uint32_t attempts = 0;
};

struct StageEffectRequest {
    IdempotencyKey key{};
    EffectClass effect_class = EffectClass::Pure;
    std::string sink_name;
    std::string payload;
    std::string compensation_payload;
    TaintMask payload_taint = kTaintClean;
    TimestampNs visibility_window_ns = 0;
};

struct ForkGroup {
    ForkGroupId group_id = 0;
    WorkflowId workflow_id = 0;
    std::vector<BranchId> branches;
    BranchId winning_branch = kInvalidBranchId;
    Epoch commit_epoch = 0;
};

// Deterministic mock external sink for invariant verification (exactly-once delivery oracle).
struct ExternalSinkModel {
    std::map<IdempotencyKey, uint32_t> delivery_counts;
    std::map<IdempotencyKey, std::string> committed_payloads;
    std::map<EffectId, uint32_t> compensation_counts;
    uint64_t total_deliveries = 0;
    uint64_t total_compensations = 0;

    Status deliver(const IdempotencyKey& key, const std::string& payload) {
        uint32_t& count = delivery_counts[key];
        ++count;
        ++total_deliveries;
        committed_payloads[key] = payload;
        return count == 1u ? Status::Ok : Status::EffectDuplicateBlocked;
    }

    Status deliver(const EffectRecord& rec) {
        return deliver(rec.key, rec.payload);
    }

    void record_compensation(EffectId effect_id) {
        ++compensation_counts[effect_id];
        ++total_compensations;
    }

    bool has_observed_commit(const IdempotencyKey& key) const noexcept {
        auto it = delivery_counts.find(key);
        return it != delivery_counts.end() && it->second > 0u;
    }

    uint32_t delivery_count(const IdempotencyKey& key) const noexcept {
        auto it = delivery_counts.find(key);
        return it != delivery_counts.end() ? it->second : 0u;
    }

    uint32_t max_deliveries_per_key() const noexcept {
        uint32_t max_count = 0u;
        for (const auto& kv : delivery_counts) {
            if (kv.second > max_count) {
                max_count = kv.second;
            }
        }
        return max_count;
    }

    uint64_t state_hash() const noexcept {
        uint64_t h = 14695981039346656037ULL;
        uint8_t buf[8];
        auto hash_u64 = [&](uint64_t v) {
            write_le64(buf, v);
            h = fnv1a_64(buf, 8, h);
        };
        auto hash_u32 = [&](uint32_t v) {
            write_le32(buf, v);
            h = fnv1a_64(buf, 4, h);
        };
        auto hash_str = [&](const std::string& s) {
            hash_u64(static_cast<uint64_t>(s.size()));
            if (!s.empty()) {
                h = fnv1a_64(s.data(), s.size(), h);
            }
        };

        hash_u64(total_deliveries);
        hash_u64(total_compensations);
        hash_u64(static_cast<uint64_t>(delivery_counts.size()));
        for (const auto& kv : delivery_counts) {
            hash_u64(kv.first.workflow_id);
            hash_u64(kv.first.branch_id);
            hash_u64(kv.first.step_seq);
            hash_u64(kv.first.fence_epoch);
            hash_u32(kv.second);
        }
        hash_u64(static_cast<uint64_t>(committed_payloads.size()));
        for (const auto& kv : committed_payloads) {
            hash_u64(kv.first.workflow_id);
            hash_u64(kv.first.branch_id);
            hash_u64(kv.first.step_seq);
            hash_u64(kv.first.fence_epoch);
            hash_str(kv.second);
        }
        hash_u64(static_cast<uint64_t>(compensation_counts.size()));
        for (const auto& kv : compensation_counts) {
            hash_u64(kv.first);
            hash_u32(kv.second);
        }
        return h;
    }
};

// Effect-Typed Virtualization & Verify-Wait-Key Fenced Outbox.
// Enforces speculative quarantine for Irreversible effects, single-winner fork commit
// atomicity, monotonic per-workflow epoch fencing, evidence-gated retry admissibility,
// and reverse-order saga compensation for Compensatable effects.
class EffectBarrier {
public:
    explicit EffectBarrier(ISimRuntime* runtime = nullptr) noexcept;

    // Registers a speculative fork group of sibling branches. All branches in the group
    // start in BranchState::Active and have Irreversible effects quarantined until
    // commit_fork_winner() atomically selects a single winner.
    Status register_fork_group(ForkGroupId group_id,
                               WorkflowId workflow_id,
                               const std::vector<BranchId>& branches,
                               Epoch fence_epoch = 0);

    // Atomically commits winning_branch within group_id, transitions all sibling branches'
    // Staged effects to EffectState::Aborted, and unlocks winning_branch's effects for dispatch.
    Status commit_fork_winner(ForkGroupId group_id, BranchId winning_branch, Epoch fence_epoch);

    // Explicitly aborts a branch and transitions any remaining Staged effects on it to Aborted.
    Status abort_branch(BranchId branch_id, WorkflowId workflow_id, Epoch fence_epoch);

    // Advances the monotonic fence epoch for workflow_id, fencing out stale/zombie workers.
    Status advance_fence_epoch(WorkflowId workflow_id, Epoch new_epoch);

    // Stages an effect in the fenced outbox.
    Status stage_effect(const StageEffectRequest& req, TimestampNs now_ns, EffectId* out_effect_id);

    // Transitions Staged -> InFlight if branch is admissible, epoch is fresh, and Verify-Wait-Key
    // invariants hold.
    Status dispatch_effect(EffectId effect_id, Epoch fence_epoch, TimestampNs now_ns);

    // Marks an InFlight effect as Committed under a valid fence_epoch.
    Status ack_effect(EffectId effect_id, Epoch fence_epoch, TimestampNs now_ns);

    // Handles a post-dispatch timeout or worker crash. Non-idempotent effects (Irreversible,
    // Compensatable) transition to AmbiguousNeedsEvidence to block blind retries.
    Status mark_timeout_or_crash(EffectId effect_id, TimestampNs now_ns);

    // Resolves an AmbiguousNeedsEvidence effect using observed evidence from the remote sink.
    Status reconcile_evidence(EffectId effect_id, bool sink_observed_commit, TimestampNs now_ns);

    // Runs reverse-order saga compensation for all executed Compensatable effects on branch_id
    // and aborts any remaining Staged effects. Returns the ordered list of compensated EffectIds.
    std::vector<EffectId> compensate_branch(BranchId branch_id, TimestampNs now_ns);

    const EffectRecord* get_effect(EffectId effect_id) const noexcept;
    const EffectRecord* find_by_key(const IdempotencyKey& key) const noexcept;
    const ForkGroup* get_fork_group(ForkGroupId group_id) const noexcept;
    BranchState branch_state(BranchId branch_id) const noexcept;
    bool is_branch_speculative(BranchId branch_id) const noexcept;
    bool is_visibility_window_expired(EffectId effect_id, TimestampNs now_ns) const noexcept;
    Epoch highest_fence_epoch(WorkflowId workflow_id) const noexcept;
    size_t effect_count() const noexcept;
    const std::map<EffectId, EffectRecord>& effects() const noexcept;
    const std::map<ForkGroupId, ForkGroup>& fork_groups() const noexcept;

    // Canonical deterministic state hash computed strictly over ordered std::map state.
    uint64_t state_hash() const;

private:
    Status check_and_advance_epoch(WorkflowId workflow_id, Epoch fence_epoch);
    void emit_trace_event(BranchId branch_id, const char* kind, const std::string& detail, TimestampNs now_ns);

    ISimRuntime* runtime_ = nullptr;
    EffectId next_effect_id_ = 1;
    uint64_t trace_seq_ = 0;

    // Strictly ordered std::map containers for deterministic iteration and hashing.
    std::map<WorkflowId, Epoch> highest_fence_epoch_;
    std::map<ForkGroupId, ForkGroup> fork_groups_;
    std::map<BranchId, ForkGroupId> branch_to_group_;
    std::map<BranchId, BranchState> branch_states_;
    std::map<EffectId, EffectRecord> effects_;
    std::map<IdempotencyKey, EffectId> key_to_effect_;
    std::map<BranchId, std::vector<EffectId>> branch_effects_;
};

} // namespace verifork
