#pragma once

#include "verifork/cow_hamt.hpp"
#include "verifork/cow_vfs.hpp"
#include "verifork/effect_barrier.hpp"
#include "verifork/ifc_cap.hpp"
#include "verifork/sim_runtime.hpp"
#include "verifork/types.hpp"
#include "verifork/wal.hpp"
#include "verifork/wire_codec.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace verifork {

class VeriForkKernel {
public:
    static constexpr CapId kRootCapId = 1u;
    static constexpr WorkflowId kDefaultWorkflowId = 1u;
    static constexpr uint64_t kRootBudgetMicroUnits = 1000000000ULL;
    static constexpr TimestampNs kFarFutureNs = 4102444800000000000LL; // 2100-01-01T00:00:00Z

    explicit VeriForkKernel(ISimRuntime& rt,
                            uint64_t kernel_secret = 0x56464B31A5A5A5A5ULL);

    VeriForkKernel(const VeriForkKernel&) = delete;
    VeriForkKernel& operator=(const VeriForkKernel&) = delete;

    // Branch lifecycle (O(1) CoW fork of both CowHamt and CowVfs).
    Status fork_branch(BranchId parent_branch,
                       ForkGroupId fork_group_id,
                       Epoch fence_epoch,
                       BranchId& out_new_branch);

    Status commit_branch(ForkGroupId fork_group_id,
                         BranchId winning_branch,
                         Epoch fence_epoch);

    Status abort_branch(BranchId branch_id,
                        Epoch fence_epoch,
                        std::vector<EffectId>* out_compensated = nullptr);

    Status merge_branches(BranchId base_branch,
                          BranchId left_branch,
                          BranchId right_branch,
                          Epoch fence_epoch,
                          BranchId& out_merged_branch,
                          std::vector<std::string>* out_conflicts = nullptr);

    Status diff_branches(BranchId base_branch,
                         BranchId target_branch,
                         std::vector<CowHamt::DiffEntry>& out_kv_diffs,
                         std::vector<VfsDiff>& out_vfs_diffs) const;

    // Versioned, IFC-guarded KV operations.
    Status kv_put(BranchId branch_id,
                  CapId cap_id,
                  Epoch fence_epoch,
                  TaintMask control_taint,
                  TaintMask value_taint,
                  const std::string& key,
                  const std::string& value);

    Status kv_get(BranchId branch_id,
                  CapId cap_id,
                  Epoch fence_epoch,
                  const std::string& key,
                  std::optional<KvValue>& out_val);

    Status kv_delete(BranchId branch_id,
                     CapId cap_id,
                     Epoch fence_epoch,
                     const std::string& key,
                     bool* out_removed = nullptr);

    // Copy-on-write, IFC-guarded VFS operations.
    Status vfs_write(BranchId branch_id,
                     CapId cap_id,
                     Epoch fence_epoch,
                     TaintMask control_taint,
                     TaintMask content_taint,
                     const std::string& path,
                     const std::string& content);

    Status vfs_read(BranchId branch_id,
                    CapId cap_id,
                    Epoch fence_epoch,
                    const std::string& path,
                    VfsFile& out_file);

    Status vfs_delete(BranchId branch_id,
                      CapId cap_id,
                      Epoch fence_epoch,
                      const std::string& path);

    // Effect-typed barrier & saga compensation.
    Status stage_effect(WorkflowId workflow_id,
                        BranchId branch_id,
                        uint64_t step_seq,
                        Epoch fence_epoch,
                        CapId cap_id,
                        EffectClass effect_class,
                        TaintMask control_taint,
                        TaintMask payload_taint,
                        uint64_t cost_micro_units,
                        const std::string& sink_name,
                        const std::string& payload,
                        const std::string& comp_payload,
                        EffectId& out_effect_id,
                        EffectState* out_state = nullptr);

    Status dispatch_effect(EffectId effect_id, Epoch fence_epoch);
    Status ack_effect(EffectId effect_id, Epoch fence_epoch);
    Status mark_effect_timeout(EffectId effect_id);
    Status reconcile_effect(EffectId effect_id, bool sink_observed_commit);
    std::vector<EffectId> compensate_branch(BranchId branch_id);

    // Capabilities & Dual-Channel IFC.
    Status delegate_cap(CapId parent_cap_id,
                        BranchId child_branch,
                        uint32_t perms,
                        TaintMask max_sink_taint,
                        uint64_t budget,
                        TimestampNs expires_at_ns,
                        const std::string& path_prefix,
                        const std::string& sink_prefix,
                        Epoch fence_epoch,
                        CapabilityToken& out_child);

    Status revoke_cap(CapId cap_id);

    Status check_ifc(CapId cap_id,
                     uint32_t required_perm,
                     const std::string& target_path_or_sink,
                     TaintMask control_flow_taint,
                     TaintMask payload_taint,
                     uint64_t cost_micro_units,
                     Epoch fence_epoch);

    // WAL durability & crash recovery.
    Status wal_flush();
    bool storage_failed() const noexcept { return wal_.storage_failed(); }
    RecoveryReport recover_from_wal();

    // Telemetry & canonical state fingerprint.
    wire::StatsResp stats() const;
    uint64_t state_hash() const;

    // Unified binary IPC wire frame dispatcher.
    Status handle_wire_frame(const wire::DecodedFrame& req,
                             std::vector<uint8_t>& out_resp_payload,
                             uint16_t& out_resp_flags);

    bool shutdown_requested() const noexcept { return shutdown_requested_; }
    BranchId committed_branch_id() const noexcept { return committed_branch_id_; }
    Epoch committed_epoch() const noexcept { return committed_epoch_; }
    const CapabilityToken& root_cap() const noexcept { return root_cap_; }
    const EffectBarrier& effect_barrier() const noexcept { return effect_barrier_; }
    const IfcCapManager& ifc_cap() const noexcept { return ifc_cap_; }
    const BranchWal& wal() const noexcept { return wal_; }

private:
    struct BranchSlot {
        BranchId branch_id = kInvalidBranchId;
        BranchId parent_branch = kInvalidBranchId;
        ForkGroupId fork_group_id = 0;
        BranchState state = BranchState::Active;
        Epoch created_epoch = 1;
        CowHamt kv;
        CowVfs vfs;
    };

    struct KernelForkGroup {
        ForkGroupId group_id = 0;
        WorkflowId workflow_id = kDefaultWorkflowId;
        std::vector<BranchId> branches;
        BranchId winning_branch = kInvalidBranchId;
        Epoch commit_epoch = 0;
    };

    void init_root_state();
    static std::string kv_path_for_cap(const std::string& key);
    static uint32_t perm_for_effect_class(EffectClass ec) noexcept;

    Status authorize_cap(CapId cap_id,
                         uint32_t required_perm,
                         const std::string& target_path_or_sink,
                         TaintMask control_flow_taint,
                         TaintMask payload_taint,
                         uint64_t cost_micro_units,
                         Epoch fence_epoch);

    Status replay_record(const WalRecord& rec);

    ISimRuntime& rt_;
    uint64_t kernel_secret_ = 0;
    BranchWal wal_;
    EffectBarrier effect_barrier_;
    IfcCapManager ifc_cap_;

    CapabilityToken root_cap_{};
    BranchId next_branch_id_ = 2u;
    ForkGroupId next_eb_group_id_ = 1u;
    BranchId committed_branch_id_ = kRootBranchId;
    Epoch committed_epoch_ = 1u;

    std::map<BranchId, BranchSlot> branches_;
    std::map<ForkGroupId, KernelForkGroup> fork_groups_;
    std::map<BranchId, ForkGroupId> branch_to_eb_group_;

    uint64_t blocked_duplicates_ = 0u;
    uint64_t taint_violations_ = 0u;
    bool replaying_wal_ = false;
    bool shutdown_requested_ = false;
};

} // namespace verifork
