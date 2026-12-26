#include "verifork/kernel.hpp"

#include <algorithm>
#include <utility>

namespace verifork {

namespace {

enum class EffectAction : uint8_t {
    Dispatch = 1,
    Ack = 2,
    Timeout = 3,
    Reconcile = 4,
    CompensateBranch = 5
};

constexpr TaintMask kAllTaintBits =
    kTaintUntrustedTool | kTaintExternalWeb | kTaintUserPrompt |
    kTaintSecretPii | kTaintCredential | kTaintCrossAgent | kTaintSpeculative;

inline uint64_t hash_u8(uint64_t h, uint8_t v) noexcept {
    return fnv1a_64(&v, 1u, h);
}

inline uint64_t hash_u64(uint64_t h, uint64_t v) noexcept {
    uint8_t buf[8];
    write_le64(buf, v);
    return fnv1a_64(buf, 8u, h);
}

inline uint16_t flags_for_status(Status s) noexcept {
    uint16_t flags = kWireFlagNone;
    if (s != Status::Ok) {
        flags |= kWireFlagIsError;
    }
    if (s == Status::FencedStaleEpoch) {
        flags |= kWireFlagFenced;
    }
    return flags;
}

} // namespace

VeriForkKernel::VeriForkKernel(ISimRuntime& rt, uint64_t kernel_secret)
    : rt_(rt),
      kernel_secret_(kernel_secret),
      wal_(rt),
      effect_barrier_(&rt),
      ifc_cap_(kernel_secret) {
    init_root_state();
}

void VeriForkKernel::init_root_state() {
    branches_.clear();
    fork_groups_.clear();
    branch_to_eb_group_.clear();
    effect_barrier_ = EffectBarrier(&rt_);
    ifc_cap_ = IfcCapManager(kernel_secret_);

    next_branch_id_ = kRootBranchId + 1u;
    next_eb_group_id_ = 1u;
    committed_branch_id_ = kRootBranchId;
    committed_epoch_ = 1u;
    blocked_duplicates_ = 0u;
    taint_violations_ = 0u;

    BranchSlot root;
    root.branch_id = kRootBranchId;
    root.parent_branch = kInvalidBranchId;
    root.fork_group_id = 0u;
    root.state = BranchState::Active;
    root.created_epoch = 1u;
    branches_.emplace(kRootBranchId, std::move(root));

    // Mint root capability cap_id = 1 with kPermAll, 1B micro-units budget,
    // path "/" and wildcard sink "" (kernel normalizes "*" -> "").
    (void)ifc_cap_.mint_root(kRootBranchId,
                             kPermAll,
                             kAllTaintBits,
                             kRootBudgetMicroUnits,
                             kFarFutureNs,
                             "/",
                             "",
                             1u,
                             root_cap_);
}

std::string VeriForkKernel::kv_path_for_cap(const std::string& key) {
    if (!key.empty() && key.front() == '/') {
        return key;
    }
    return "/" + key;
}

uint32_t VeriForkKernel::perm_for_effect_class(EffectClass ec) noexcept {
    switch (ec) {
        case EffectClass::Pure: return kPermToolPure;
        case EffectClass::Idempotent: return kPermToolIdempotent;
        case EffectClass::Compensatable: return kPermToolCompensatable;
        case EffectClass::Irreversible: return kPermToolIrreversible;
    }
    return kPermToolIrreversible;
}

Status VeriForkKernel::authorize_cap(CapId cap_id,
                                     uint32_t required_perm,
                                     const std::string& target_path_or_sink,
                                     TaintMask control_flow_taint,
                                     TaintMask payload_taint,
                                     uint64_t cost_micro_units,
                                     Epoch fence_epoch) {
    if (fence_epoch == 0u) {
        return Status::FencedStaleEpoch;
    }

    CapabilityToken tok;
    Status get_s = ifc_cap_.get_token(cap_id, tok);
    if (get_s != Status::Ok) {
        return get_s;
    }
    if (fence_epoch < ifc_cap_.min_active_epoch() || fence_epoch < tok.fence_epoch) {
        return Status::FencedStaleEpoch;
    }

    // Capabilities minted at an active epoch remain valid for monotonic future epochs
    // unless min_active_epoch advances past them.
    const Epoch effective_epoch = tok.fence_epoch;
    Status s = ifc_cap_.authorize_action(cap_id,
                                         required_perm,
                                         target_path_or_sink,
                                         control_flow_taint,
                                         payload_taint,
                                         cost_micro_units,
                                         effective_epoch,
                                         rt_.now_ns());
    if (s == Status::TaintViolation) {
        ++taint_violations_;
    }
    return s;
}

Status VeriForkKernel::fork_branch(BranchId parent_branch,
                                   ForkGroupId fork_group_id,
                                   Epoch fence_epoch,
                                   BranchId& out_new_branch) {
    out_new_branch = kInvalidBranchId;
    if (parent_branch == kInvalidBranchId || fence_epoch == 0u) {
        return Status::InvalidArgument;
    }

    auto pit = branches_.find(parent_branch);
    if (pit == branches_.end()) {
        return Status::NotFound;
    }
    if (pit->second.state == BranchState::Aborted ||
        pit->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    if (fork_group_id != 0u) {
        auto git = fork_groups_.find(fork_group_id);
        if (git != fork_groups_.end() && git->second.winning_branch != kInvalidBranchId) {
            return Status::BranchConflict;
        }
    }

    const BranchId new_id = next_branch_id_;
    if (fork_group_id != 0u) {
        const ForkGroupId eb_gid = next_eb_group_id_;
        Status eb_s = effect_barrier_.register_fork_group(
            eb_gid, kDefaultWorkflowId, {new_id}, fence_epoch);
        if (eb_s != Status::Ok) {
            return eb_s;
        }
        ++next_eb_group_id_;
        branch_to_eb_group_[new_id] = eb_gid;

        auto& grp = fork_groups_[fork_group_id];
        if (grp.group_id == 0u) {
            grp.group_id = fork_group_id;
            grp.workflow_id = kDefaultWorkflowId;
        }
        grp.branches.push_back(new_id);
    }

    ++next_branch_id_;

    BranchSlot child;
    child.branch_id = new_id;
    child.parent_branch = parent_branch;
    child.fork_group_id = fork_group_id;
    child.state = BranchState::Active;
    child.created_epoch = fence_epoch;
    child.kv = pit->second.kv.fork();
    child.vfs = pit->second.vfs.fork();
    branches_.emplace(new_id, std::move(child));

    if (!replaying_wal_) {
        wire::ByteWriter w(24u);
        w.write_u64(parent_branch);
        w.write_u64(fork_group_id);
        w.write_u64(new_id);
        Status ws = wal_.append(WalRecordType::BranchFork, new_id, fence_epoch, w.bytes());
        if (ws != Status::Ok) {
            return ws;
        }
    }

    out_new_branch = new_id;
    return Status::Ok;
}

Status VeriForkKernel::commit_branch(ForkGroupId fork_group_id,
                                     BranchId winning_branch,
                                     Epoch fence_epoch) {
    if (fork_group_id == 0u || winning_branch == kInvalidBranchId || fence_epoch == 0u) {
        return Status::InvalidArgument;
    }

    auto git = fork_groups_.find(fork_group_id);
    if (git == fork_groups_.end()) {
        return Status::NotFound;
    }
    KernelForkGroup& group = git->second;
    if (group.winning_branch != kInvalidBranchId) {
        return Status::BranchConflict;
    }

    auto member_it = std::find(group.branches.begin(), group.branches.end(), winning_branch);
    if (member_it == group.branches.end()) {
        return Status::NotFound;
    }

    auto win_it = branches_.find(winning_branch);
    if (win_it == branches_.end()) {
        return Status::NotFound;
    }
    if (win_it->second.state != BranchState::Active) {
        return Status::BranchNotActive;
    }

    auto eb_it = branch_to_eb_group_.find(winning_branch);
    if (eb_it == branch_to_eb_group_.end()) {
        return Status::InternalError;
    }

    Status eb_s = effect_barrier_.commit_fork_winner(eb_it->second, winning_branch, fence_epoch);
    if (eb_s != Status::Ok) {
        return eb_s;
    }

    group.winning_branch = winning_branch;
    group.commit_epoch = fence_epoch;
    win_it->second.state = BranchState::Committed;

    // Abort all sibling branches and release their reserved capability budgets.
    for (BranchId sibling : group.branches) {
        if (sibling == winning_branch) {
            continue;
        }
        auto sib_it = branches_.find(sibling);
        if (sib_it != branches_.end() && sib_it->second.state == BranchState::Active) {
            sib_it->second.state = BranchState::Aborted;
        }
        (void)effect_barrier_.abort_branch(sibling, group.workflow_id, fence_epoch);
        (void)ifc_cap_.release_branch_budgets(sibling);
    }

    // Promote winning CowHamt + CowVfs onto root branch as latest committed baseline.
    auto root_it = branches_.find(kRootBranchId);
    if (root_it != branches_.end()) {
        root_it->second.kv = win_it->second.kv.fork();
        root_it->second.vfs = win_it->second.vfs.fork();
        if ((winning_branch & 15u) == 0u) {
            root_it->second.vfs = root_it->second.vfs.compact();
        }
    }
    committed_branch_id_ = winning_branch;
    committed_epoch_ = fence_epoch;

    if (!replaying_wal_) {
        wire::ByteWriter w(16u);
        w.write_u64(fork_group_id);
        w.write_u64(winning_branch);
        uint64_t lsn = 0u;
        Status ws = wal_.append(WalRecordType::BranchCommit, winning_branch, fence_epoch, w.bytes(), &lsn);
        if (ws != Status::Ok) {
            return ws;
        }
        Status fs = wal_.flush();
        if (fs != Status::Ok) {
            return fs;
        }
        uint64_t commit_digest = fnv1a_64(&lsn, sizeof(lsn));
        commit_digest ^= win_it->second.kv.state_hash() * 1099511628211ULL;
        commit_digest ^= win_it->second.vfs.state_hash() * 1099511628211ULL;
        Status sbs = wal_.write_superblock(lsn, winning_branch, fence_epoch, commit_digest);
        if (sbs != Status::Ok) {
            return sbs;
        }
    }

    return Status::Ok;
}

Status VeriForkKernel::abort_branch(BranchId branch_id,
                                    Epoch fence_epoch,
                                    std::vector<EffectId>* out_compensated) {
    if (branch_id == kInvalidBranchId || branch_id == kRootBranchId || fence_epoch == 0u) {
        return Status::InvalidArgument;
    }

    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Committed) {
        return Status::BranchConflict;
    }

    Status eb_s = effect_barrier_.abort_branch(branch_id, kDefaultWorkflowId, fence_epoch);
    if (eb_s != Status::Ok) {
        return eb_s;
    }

    std::vector<EffectId> comp = effect_barrier_.compensate_branch(branch_id, rt_.now_ns());
    (void)ifc_cap_.release_branch_budgets(branch_id);

    it->second.state = comp.empty() ? BranchState::Aborted : BranchState::Compensated;
    if (out_compensated != nullptr) {
        *out_compensated = comp;
    }

    if (!replaying_wal_) {
        wire::ByteWriter w(8u);
        w.write_u64(branch_id);
        Status ws = wal_.append(WalRecordType::BranchAbort, branch_id, fence_epoch, w.bytes());
        if (ws != Status::Ok) {
            return ws;
        }
    }

    return Status::Ok;
}

Status VeriForkKernel::merge_branches(BranchId base_branch,
                                      BranchId left_branch,
                                      BranchId right_branch,
                                      Epoch fence_epoch,
                                      BranchId& out_merged_branch,
                                      std::vector<std::string>* out_conflicts) {
    out_merged_branch = kInvalidBranchId;
    if (fence_epoch == 0u) {
        return Status::InvalidArgument;
    }
    auto bit = branches_.find(base_branch);
    auto lit = branches_.find(left_branch);
    auto rit = branches_.find(right_branch);
    if (bit == branches_.end() || lit == branches_.end() || rit == branches_.end()) {
        return Status::NotFound;
    }

    auto kv_res = CowHamt::merge_three_way(bit->second.kv, lit->second.kv, rit->second.kv);
    auto vfs_res = CowVfs::merge_three_way(bit->second.vfs, lit->second.vfs, rit->second.vfs);

    if (kv_res.status != Status::Ok || vfs_res.status != Status::Ok) {
        if (out_conflicts != nullptr) {
            out_conflicts->clear();
            out_conflicts->insert(out_conflicts->end(),
                                  kv_res.conflict_keys.begin(), kv_res.conflict_keys.end());
            out_conflicts->insert(out_conflicts->end(),
                                  vfs_res.conflict_paths.begin(), vfs_res.conflict_paths.end());
        }
        return Status::BranchConflict;
    }

    const BranchId merged_id = next_branch_id_++;
    BranchSlot slot;
    slot.branch_id = merged_id;
    slot.parent_branch = base_branch;
    slot.fork_group_id = 0u;
    slot.state = BranchState::Active;
    slot.created_epoch = fence_epoch;
    slot.kv = std::move(kv_res.merged);
    slot.vfs = std::move(vfs_res.merged);
    branches_.emplace(merged_id, std::move(slot));

    out_merged_branch = merged_id;
    return Status::Ok;
}

Status VeriForkKernel::diff_branches(BranchId base_branch,
                                     BranchId target_branch,
                                     std::vector<CowHamt::DiffEntry>& out_kv_diffs,
                                     std::vector<VfsDiff>& out_vfs_diffs) const {
    auto bit = branches_.find(base_branch);
    auto tit = branches_.find(target_branch);
    if (bit == branches_.end() || tit == branches_.end()) {
        return Status::NotFound;
    }
    out_kv_diffs = CowHamt::diff(bit->second.kv, tit->second.kv);
    out_vfs_diffs = CowVfs::diff(bit->second.vfs, tit->second.vfs);
    return Status::Ok;
}

Status VeriForkKernel::kv_put(BranchId branch_id,
                              CapId cap_id,
                              Epoch fence_epoch,
                              TaintMask control_taint,
                              TaintMask value_taint,
                              const std::string& key,
                              const std::string& value) {
    if (key.empty()) {
        return Status::InvalidArgument;
    }
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    Status auth = authorize_cap(cap_id,
                                kPermKvWrite,
                                kv_path_for_cap(key),
                                control_taint,
                                value_taint,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    uint64_t next_ver = 1u;
    if (auto existing = it->second.kv.get(key)) {
        next_ver = existing->version + 1u;
    }
    KvValue kv_val;
    kv_val.data = value;
    kv_val.taint = taint_join(control_taint, value_taint);
    kv_val.version = next_ver;
    kv_val.epoch = fence_epoch;

    auto candidate = it->second.kv.put(key, kv_val);

    if (!replaying_wal_) {
        wire::ByteWriter w(32u + key.size() + value.size());
        w.write_u32(kv_val.taint);
        w.write_u64(kv_val.version);
        if (!w.write_string(key) || !w.write_string(value)) {
            return Status::InvalidArgument;
        }
        Status ws = wal_.append(WalRecordType::KvPut, branch_id, fence_epoch, w.bytes());
        if (ws != Status::Ok) {
            return ws;
        }
    }

    it->second.kv = std::move(candidate);
    return Status::Ok;
}

Status VeriForkKernel::kv_get(BranchId branch_id,
                              CapId cap_id,
                              Epoch fence_epoch,
                              const std::string& key,
                              std::optional<KvValue>& out_val) {
    out_val.reset();
    if (key.empty()) {
        return Status::InvalidArgument;
    }
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    Status auth = authorize_cap(cap_id,
                                kPermKvRead,
                                kv_path_for_cap(key),
                                kTaintClean,
                                kTaintClean,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    out_val = it->second.kv.get(key);
    return Status::Ok;
}

Status VeriForkKernel::kv_delete(BranchId branch_id,
                                 CapId cap_id,
                                 Epoch fence_epoch,
                                 const std::string& key,
                                 bool* out_removed) {
    if (key.empty()) {
        return Status::InvalidArgument;
    }
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    Status auth = authorize_cap(cap_id,
                                kPermKvWrite,
                                kv_path_for_cap(key),
                                kTaintClean,
                                kTaintClean,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    bool removed = false;
    auto candidate = it->second.kv.erase(key, &removed);

    if (!replaying_wal_) {
        wire::ByteWriter w(8u + key.size());
        if (!w.write_string(key)) {
            return Status::InvalidArgument;
        }
        Status ws = wal_.append(WalRecordType::KvDelete, branch_id, fence_epoch, w.bytes());
        if (ws != Status::Ok) {
            return ws;
        }
    }

    it->second.kv = std::move(candidate);
    if (out_removed != nullptr) {
        *out_removed = removed;
    }
    return Status::Ok;
}

Status VeriForkKernel::vfs_write(BranchId branch_id,
                                 CapId cap_id,
                                 Epoch fence_epoch,
                                 TaintMask control_taint,
                                 TaintMask content_taint,
                                 const std::string& path,
                                 const std::string& content) {
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    std::string norm_path;
    Status ns = CowVfs::normalize_path(path, norm_path);
    if (ns != Status::Ok) {
        return ns;
    }

    Status auth = authorize_cap(cap_id,
                                kPermVfsWrite,
                                norm_path,
                                control_taint,
                                content_taint,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    const TaintMask combined = taint_join(control_taint, content_taint);
    const TimestampNs now = rt_.now_ns();
    auto candidate = it->second.vfs.fork();
    Status ws = candidate.write_file(norm_path, content, combined, now);
    if (ws != Status::Ok) {
        return ws;
    }

    if (!replaying_wal_) {
        wire::ByteWriter w(24u + norm_path.size() + content.size());
        w.write_u32(combined);
        w.write_i64(now);
        if (!w.write_string(norm_path) || !w.write_string(content)) {
            return Status::InvalidArgument;
        }
        Status wal_s = wal_.append(WalRecordType::VfsWrite, branch_id, fence_epoch, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }

    it->second.vfs = candidate.layer_depth() > 64u ? candidate.compact() : std::move(candidate);
    return Status::Ok;
}

Status VeriForkKernel::vfs_read(BranchId branch_id,
                                CapId cap_id,
                                Epoch fence_epoch,
                                const std::string& path,
                                VfsFile& out_file) {
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    std::string norm_path;
    Status ns = CowVfs::normalize_path(path, norm_path);
    if (ns != Status::Ok) {
        return ns;
    }

    Status auth = authorize_cap(cap_id,
                                kPermVfsRead,
                                norm_path,
                                kTaintClean,
                                kTaintClean,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    return it->second.vfs.read_file(norm_path, out_file);
}

Status VeriForkKernel::vfs_delete(BranchId branch_id,
                                  CapId cap_id,
                                  Epoch fence_epoch,
                                  const std::string& path) {
    auto it = branches_.find(branch_id);
    if (it == branches_.end()) {
        return Status::NotFound;
    }
    if (it->second.state == BranchState::Aborted ||
        it->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    std::string norm_path;
    Status ns = CowVfs::normalize_path(path, norm_path);
    if (ns != Status::Ok) {
        return ns;
    }

    Status auth = authorize_cap(cap_id,
                                kPermVfsWrite,
                                norm_path,
                                kTaintClean,
                                kTaintClean,
                                0u,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    auto candidate = it->second.vfs.fork();
    Status ds = candidate.delete_file(norm_path);
    if (ds != Status::Ok) {
        return ds;
    }

    if (!replaying_wal_) {
        wire::ByteWriter w(8u + norm_path.size());
        if (!w.write_string(norm_path)) {
            return Status::InvalidArgument;
        }
        Status wal_s = wal_.append(WalRecordType::VfsDelete, branch_id, fence_epoch, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }

    it->second.vfs = candidate.layer_depth() > 64u ? candidate.compact() : std::move(candidate);
    return Status::Ok;
}

Status VeriForkKernel::stage_effect(WorkflowId workflow_id,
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
                                    EffectState* out_state) {
    out_effect_id = 0u;
    auto bit = branches_.find(branch_id);
    if (bit == branches_.end()) {
        return Status::NotFound;
    }
    if (bit->second.state == BranchState::Aborted ||
        bit->second.state == BranchState::Compensated) {
        return Status::BranchNotActive;
    }

    const WorkflowId wf = (workflow_id == 0u) ? kDefaultWorkflowId : workflow_id;
    const uint32_t req_perm = perm_for_effect_class(effect_class);
    Status auth = authorize_cap(cap_id,
                                req_perm,
                                sink_name,
                                control_taint,
                                payload_taint,
                                cost_micro_units,
                                fence_epoch);
    if (auth != Status::Ok) {
        return auth;
    }

    StageEffectRequest sreq;
    sreq.key = IdempotencyKey{wf, branch_id, step_seq, fence_epoch};
    sreq.effect_class = effect_class;
    sreq.sink_name = sink_name;
    sreq.payload = payload;
    sreq.compensation_payload = comp_payload;
    sreq.payload_taint = payload_taint;
    sreq.visibility_window_ns = 0;

    const TimestampNs now = rt_.now_ns();
    Status st = effect_barrier_.stage_effect(sreq, now, &out_effect_id);
    if (st == Status::EffectDuplicateBlocked) {
        ++blocked_duplicates_;
        return st;
    }
    if (st != Status::Ok) {
        return st;
    }

    if (out_state != nullptr) {
        const EffectRecord* rec = effect_barrier_.get_effect(out_effect_id);
        *out_state = rec ? rec->state : EffectState::Staged;
    }

    if (!replaying_wal_) {
        wire::ByteWriter w(64u + sink_name.size() + payload.size() + comp_payload.size());
        w.write_u64(wf);
        w.write_u64(step_seq);
        w.write_u64(cap_id);
        w.write_u8(static_cast<uint8_t>(effect_class));
        w.write_u32(control_taint);
        w.write_u32(payload_taint);
        w.write_u64(cost_micro_units);
        w.write_i64(now);
        if (!w.write_string(sink_name) || !w.write_string(payload) || !w.write_string(comp_payload)) {
            return Status::InvalidArgument;
        }
        Status wal_s = wal_.append(WalRecordType::EffectStage, branch_id, fence_epoch, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }

    return Status::Ok;
}

Status VeriForkKernel::dispatch_effect(EffectId effect_id, Epoch fence_epoch) {
    const TimestampNs now = rt_.now_ns();
    Status st = effect_barrier_.dispatch_effect(effect_id, fence_epoch, now);
    if (st == Status::EffectDuplicateBlocked) {
        ++blocked_duplicates_;
        return st;
    }
    if (st != Status::Ok) {
        return st;
    }

    if (!replaying_wal_) {
        const EffectRecord* rec = effect_barrier_.get_effect(effect_id);
        const BranchId bid = rec ? rec->key.branch_id : kRootBranchId;
        wire::ByteWriter w(24u);
        w.write_u8(static_cast<uint8_t>(EffectAction::Dispatch));
        w.write_u64(effect_id);
        w.write_u8(0u);
        w.write_i64(now);
        Status wal_s = wal_.append(WalRecordType::EffectStateTransition, bid, fence_epoch, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }
    return Status::Ok;
}

Status VeriForkKernel::ack_effect(EffectId effect_id, Epoch fence_epoch) {
    const TimestampNs now = rt_.now_ns();
    Status st = effect_barrier_.ack_effect(effect_id, fence_epoch, now);
    if (st == Status::EffectDuplicateBlocked) {
        ++blocked_duplicates_;
        return st;
    }
    if (st != Status::Ok) {
        return st;
    }

    if (!replaying_wal_) {
        const EffectRecord* rec = effect_barrier_.get_effect(effect_id);
        const BranchId bid = rec ? rec->key.branch_id : kRootBranchId;
        wire::ByteWriter w(24u);
        w.write_u8(static_cast<uint8_t>(EffectAction::Ack));
        w.write_u64(effect_id);
        w.write_u8(0u);
        w.write_i64(now);
        Status wal_s = wal_.append(WalRecordType::EffectStateTransition, bid, fence_epoch, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }
    return Status::Ok;
}

Status VeriForkKernel::mark_effect_timeout(EffectId effect_id) {
    const TimestampNs now = rt_.now_ns();
    Status st = effect_barrier_.mark_timeout_or_crash(effect_id, now);
    if (st != Status::Ok) {
        return st;
    }

    if (!replaying_wal_) {
        const EffectRecord* rec = effect_barrier_.get_effect(effect_id);
        const BranchId bid = rec ? rec->key.branch_id : kRootBranchId;
        const Epoch ep = rec ? rec->key.fence_epoch : committed_epoch_;
        wire::ByteWriter w(24u);
        w.write_u8(static_cast<uint8_t>(EffectAction::Timeout));
        w.write_u64(effect_id);
        w.write_u8(0u);
        w.write_i64(now);
        Status wal_s = wal_.append(WalRecordType::EffectStateTransition, bid, ep, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }
    return Status::Ok;
}

Status VeriForkKernel::reconcile_effect(EffectId effect_id, bool sink_observed_commit) {
    const TimestampNs now = rt_.now_ns();
    Status st = effect_barrier_.reconcile_evidence(effect_id, sink_observed_commit, now);
    if (st != Status::Ok) {
        return st;
    }

    if (!replaying_wal_) {
        const EffectRecord* rec = effect_barrier_.get_effect(effect_id);
        const BranchId bid = rec ? rec->key.branch_id : kRootBranchId;
        const Epoch ep = rec ? rec->key.fence_epoch : committed_epoch_;
        wire::ByteWriter w(24u);
        w.write_u8(static_cast<uint8_t>(EffectAction::Reconcile));
        w.write_u64(effect_id);
        w.write_u8(sink_observed_commit ? 1u : 0u);
        w.write_i64(now);
        Status wal_s = wal_.append(WalRecordType::EffectStateTransition, bid, ep, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }
    return Status::Ok;
}

std::vector<EffectId> VeriForkKernel::compensate_branch(BranchId branch_id) {
    const TimestampNs now = rt_.now_ns();
    std::vector<EffectId> comp = effect_barrier_.compensate_branch(branch_id, now);
    auto bit = branches_.find(branch_id);
    if (bit != branches_.end() && bit->second.state != BranchState::Committed) {
        bit->second.state = BranchState::Compensated;
    }
    if (!replaying_wal_) {
        wire::ByteWriter w(24u);
        w.write_u8(static_cast<uint8_t>(EffectAction::CompensateBranch));
        w.write_u64(branch_id);
        w.write_u8(0u);
        w.write_i64(now);
        (void)wal_.append(WalRecordType::EffectStateTransition, branch_id, committed_epoch_, w.bytes());
    }
    return comp;
}

Status VeriForkKernel::delegate_cap(CapId parent_cap_id,
                                    BranchId child_branch,
                                    uint32_t perms,
                                    TaintMask max_sink_taint,
                                    uint64_t budget,
                                    TimestampNs expires_at_ns,
                                    const std::string& path_prefix,
                                    const std::string& sink_prefix,
                                    Epoch fence_epoch,
                                    CapabilityToken& out_child) {
    if (fence_epoch == 0u) {
        return Status::FencedStaleEpoch;
    }

    CapabilityToken parent;
    Status get_s = ifc_cap_.get_token(parent_cap_id, parent);
    if (get_s != Status::Ok) {
        return get_s;
    }
    if (fence_epoch < ifc_cap_.min_active_epoch() || fence_epoch < parent.fence_epoch) {
        return Status::FencedStaleEpoch;
    }

    const std::string norm_path = path_prefix.empty() ? "/" : path_prefix;
    const std::string norm_sink = (sink_prefix == "*") ? std::string() : sink_prefix;
    const TimestampNs eff_exp = (expires_at_ns <= 0) ? parent.expires_at_ns : expires_at_ns;

    Status st = ifc_cap_.delegate(parent_cap_id,
                                  child_branch,
                                  perms,
                                  max_sink_taint,
                                  budget,
                                  eff_exp,
                                  norm_path,
                                  norm_sink,
                                  parent.fence_epoch,
                                  rt_.now_ns(),
                                  out_child);
    if (st != Status::Ok) {
        return st;
    }

    if (!replaying_wal_) {
        wire::CapDelegateReq dreq;
        dreq.parent_cap_id = parent_cap_id;
        dreq.child_branch = child_branch;
        dreq.perms = perms;
        dreq.max_sink_taint = max_sink_taint;
        dreq.budget = budget;
        dreq.expires_at_ns = eff_exp;
        dreq.fence_epoch = fence_epoch;
        dreq.path_prefix = norm_path;
        dreq.sink_prefix = norm_sink;
        std::vector<uint8_t> buf;
        wire::encode(dreq, buf);
        Status wal_s = wal_.append(WalRecordType::CapDelegate, child_branch, fence_epoch, buf);
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }

    return Status::Ok;
}

Status VeriForkKernel::revoke_cap(CapId cap_id) {
    Status st = ifc_cap_.revoke(cap_id);
    if (st != Status::Ok) {
        return st;
    }
    if (!replaying_wal_) {
        wire::ByteWriter w(8u);
        w.write_u64(cap_id);
        Status wal_s = wal_.append(WalRecordType::CapRevoke, kRootBranchId, committed_epoch_, w.bytes());
        if (wal_s != Status::Ok) {
            return wal_s;
        }
    }
    return Status::Ok;
}

Status VeriForkKernel::check_ifc(CapId cap_id,
                                 uint32_t required_perm,
                                 const std::string& target_path_or_sink,
                                 TaintMask control_flow_taint,
                                 TaintMask payload_taint,
                                 uint64_t cost_micro_units,
                                 Epoch fence_epoch) {
    return authorize_cap(cap_id,
                         required_perm,
                         target_path_or_sink,
                         control_flow_taint,
                         payload_taint,
                         cost_micro_units,
                         fence_epoch);
}

Status VeriForkKernel::wal_flush() {
    Status fs = wal_.flush();
    if (fs != Status::Ok) {
        return fs;
    }
    const uint64_t durable_lsn = wal_.next_lsn() > 1u ? (wal_.next_lsn() - 1u) : 0u;
    return wal_.write_superblock(durable_lsn, committed_branch_id_, committed_epoch_, state_hash());
}

Status VeriForkKernel::replay_record(const WalRecord& rec) {
    wire::ByteReader r(rec.payload);
    switch (rec.type) {
        case WalRecordType::BranchFork: {
            BranchId parent = kInvalidBranchId;
            ForkGroupId group_id = 0u;
            BranchId expected_new = kInvalidBranchId;
            if (!r.read_u64(parent) || !r.read_u64(group_id) || !r.read_u64(expected_new)) {
                return Status::CorruptWal;
            }
            next_branch_id_ = expected_new;
            BranchId actual_new = kInvalidBranchId;
            return fork_branch(parent, group_id, rec.epoch, actual_new);
        }
        case WalRecordType::KvPut: {
            TaintMask taint = kTaintClean;
            uint64_t version = 0u;
            std::string key;
            std::string val;
            if (!r.read_u32(taint) || !r.read_u64(version) || !r.read_string(key) || !r.read_string(val)) {
                return Status::CorruptWal;
            }
            auto it = branches_.find(rec.branch_id);
            if (it == branches_.end()) {
                return Status::CorruptWal;
            }
            it->second.kv = it->second.kv.put(key, KvValue{val, taint, version, rec.epoch});
            return Status::Ok;
        }
        case WalRecordType::KvDelete: {
            std::string key;
            if (!r.read_string(key)) {
                return Status::CorruptWal;
            }
            auto it = branches_.find(rec.branch_id);
            if (it == branches_.end()) {
                return Status::CorruptWal;
            }
            it->second.kv = it->second.kv.erase(key, nullptr);
            return Status::Ok;
        }
        case WalRecordType::VfsWrite: {
            TaintMask taint = kTaintClean;
            TimestampNs mtime = 0;
            std::string path;
            std::string content;
            if (!r.read_u32(taint) || !r.read_i64(mtime) || !r.read_string(path) || !r.read_string(content)) {
                return Status::CorruptWal;
            }
            auto it = branches_.find(rec.branch_id);
            if (it == branches_.end()) {
                return Status::CorruptWal;
            }
            return it->second.vfs.write_file(path, content, taint, mtime);
        }
        case WalRecordType::VfsDelete: {
            std::string path;
            if (!r.read_string(path)) {
                return Status::CorruptWal;
            }
            auto it = branches_.find(rec.branch_id);
            if (it == branches_.end()) {
                return Status::CorruptWal;
            }
            return it->second.vfs.delete_file(path);
        }
        case WalRecordType::EffectStage: {
            WorkflowId wf = 0u;
            uint64_t step_seq = 0u;
            CapId cap_id = 0u;
            uint8_t ec_raw = 0u;
            TaintMask ctrl_taint = 0u;
            TaintMask pay_taint = 0u;
            uint64_t cost = 0u;
            TimestampNs ts = 0;
            std::string sink;
            std::string payload;
            std::string comp;
            if (!r.read_u64(wf) || !r.read_u64(step_seq) || !r.read_u64(cap_id) ||
                !r.read_u8(ec_raw) || !r.read_u32(ctrl_taint) || !r.read_u32(pay_taint) ||
                !r.read_u64(cost) || !r.read_i64(ts) || !r.read_string(sink) ||
                !r.read_string(payload) || !r.read_string(comp)) {
                return Status::CorruptWal;
            }
            const auto ec = static_cast<EffectClass>(ec_raw);
            Status auth = authorize_cap(cap_id, perm_for_effect_class(ec), sink, ctrl_taint, pay_taint, cost, rec.epoch);
            if (auth != Status::Ok) {
                return auth;
            }
            StageEffectRequest sreq;
            sreq.key = IdempotencyKey{wf, rec.branch_id, step_seq, rec.epoch};
            sreq.effect_class = ec;
            sreq.sink_name = sink;
            sreq.payload = payload;
            sreq.compensation_payload = comp;
            sreq.payload_taint = pay_taint;
            EffectId eid = 0u;
            return effect_barrier_.stage_effect(sreq, ts, &eid);
        }
        case WalRecordType::EffectStateTransition: {
            uint8_t act_raw = 0u;
            uint64_t target_id = 0u;
            uint8_t flag = 0u;
            TimestampNs ts = 0;
            if (!r.read_u8(act_raw) || !r.read_u64(target_id) || !r.read_u8(flag) || !r.read_i64(ts)) {
                return Status::CorruptWal;
            }
            switch (static_cast<EffectAction>(act_raw)) {
                case EffectAction::Dispatch:
                    return effect_barrier_.dispatch_effect(target_id, rec.epoch, ts);
                case EffectAction::Ack:
                    return effect_barrier_.ack_effect(target_id, rec.epoch, ts);
                case EffectAction::Timeout:
                    return effect_barrier_.mark_timeout_or_crash(target_id, ts);
                case EffectAction::Reconcile:
                    return effect_barrier_.reconcile_evidence(target_id, flag != 0u, ts);
                case EffectAction::CompensateBranch: {
                    (void)effect_barrier_.compensate_branch(target_id, ts);
                    auto bit = branches_.find(target_id);
                    if (bit != branches_.end() && bit->second.state != BranchState::Committed) {
                        bit->second.state = BranchState::Compensated;
                    }
                    return Status::Ok;
                }
            }
            return Status::CorruptWal;
        }
        case WalRecordType::BranchCommit: {
            ForkGroupId gid = 0u;
            BranchId winner = kInvalidBranchId;
            if (!r.read_u64(gid) || !r.read_u64(winner)) {
                return Status::CorruptWal;
            }
            return commit_branch(gid, winner, rec.epoch);
        }
        case WalRecordType::BranchAbort: {
            BranchId bid = kInvalidBranchId;
            if (!r.read_u64(bid)) {
                return Status::CorruptWal;
            }
            return abort_branch(bid, rec.epoch, nullptr);
        }
        case WalRecordType::CapDelegate: {
            wire::CapDelegateReq dreq;
            if (!wire::decode(rec.payload, dreq)) {
                return Status::CorruptWal;
            }
            CapabilityToken child;
            return delegate_cap(dreq.parent_cap_id,
                                dreq.child_branch,
                                dreq.perms,
                                dreq.max_sink_taint,
                                dreq.budget,
                                dreq.expires_at_ns,
                                dreq.path_prefix,
                                dreq.sink_prefix,
                                dreq.fence_epoch,
                                child);
        }
        case WalRecordType::CapRevoke: {
            CapId cid = 0u;
            if (!r.read_u64(cid)) {
                return Status::CorruptWal;
            }
            return revoke_cap(cid);
        }
        case WalRecordType::Checkpoint:
            return Status::Ok;
    }
    return Status::CorruptWal;
}

RecoveryReport VeriForkKernel::recover_from_wal() {
    RecoveryReport report = wal_.recover(RecoveryMode::WorkerFullHistory);
    if (report.status != Status::Ok) {
        return report;
    }

    init_root_state();
    replaying_wal_ = true;
    for (const WalRecord& rec : report.valid_records) {
        Status s = replay_record(rec);
        if (s != Status::Ok) {
            replaying_wal_ = false;
            report.status = s;
            return report;
        }
    }
    replaying_wal_ = false;
    return report;
}

wire::StatsResp VeriForkKernel::stats() const {
    wire::StatsResp s;
    s.status = Status::Ok;
    for (const auto& kv : branches_) {
        switch (kv.second.state) {
            case BranchState::Active: ++s.active_branches; break;
            case BranchState::Committed: ++s.committed_branches; break;
            case BranchState::Aborted:
            case BranchState::Compensated: ++s.aborted_branches; break;
        }
    }
    for (const auto& kv : effect_barrier_.effects()) {
        if (kv.second.state == EffectState::Staged) {
            ++s.staged_effects;
        } else if (kv.second.state == EffectState::Committed) {
            ++s.committed_effects;
        }
    }
    s.blocked_duplicates = blocked_duplicates_;
    s.taint_violations = taint_violations_;
    s.wal_lsn = wal_.next_lsn() > 1u ? (wal_.next_lsn() - 1u) : 0u;
    s.state_hash = state_hash();
    return s;
}

uint64_t VeriForkKernel::state_hash() const {
    uint64_t h = 14695981039346656037ULL;
    h = hash_u64(h, committed_branch_id_);
    h = hash_u64(h, committed_epoch_);
    h = hash_u64(h, static_cast<uint64_t>(branches_.size()));
    for (const auto& kv : branches_) {
        const BranchSlot& b = kv.second;
        h = hash_u64(h, b.branch_id);
        h = hash_u64(h, b.parent_branch);
        h = hash_u64(h, b.fork_group_id);
        h = hash_u8(h, static_cast<uint8_t>(b.state));
        h = hash_u64(h, b.kv.state_hash());
        h = hash_u64(h, b.vfs.state_hash());
    }
    h = hash_u64(h, effect_barrier_.state_hash());
    h = hash_u64(h, ifc_cap_.state_hash());
    return h;
}

Status VeriForkKernel::handle_wire_frame(const wire::DecodedFrame& req,
                                         std::vector<uint8_t>& out_resp_payload,
                                         uint16_t& out_resp_flags) {
    out_resp_payload.clear();
    out_resp_flags = kWireFlagNone;

    const auto op = static_cast<WireOpcode>(req.header.opcode);
    auto reply_status_hash = [&](Status s, uint64_t detail = 0u) -> Status {
        wire::StatusHashResp resp;
        resp.status = s;
        resp.state_hash = state_hash();
        resp.detail_u64 = detail;
        wire::encode(resp, out_resp_payload);
        out_resp_flags = flags_for_status(s);
        return s;
    };

    switch (op) {
        case WireOpcode::Ping: {
            out_resp_payload = req.payload;
            out_resp_flags = kWireFlagNone;
            return Status::Ok;
        }
        case WireOpcode::Pong: {
            return reply_status_hash(Status::Ok, 0u);
        }
        case WireOpcode::BranchFork: {
            wire::BranchForkReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            BranchId new_bid = kInvalidBranchId;
            Status s = fork_branch(m.parent_branch, m.fork_group_id, m.fence_epoch, new_bid);
            wire::BranchForkResp resp{s, new_bid, state_hash()};
            wire::encode(resp, out_resp_payload);
            out_resp_flags = flags_for_status(s);
            return s;
        }
        case WireOpcode::BranchCommit: {
            wire::BranchCommitReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = commit_branch(m.fork_group_id, m.winning_branch, m.fence_epoch);
            return reply_status_hash(s, m.winning_branch);
        }
        case WireOpcode::BranchAbort: {
            wire::BranchAbortReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            std::vector<EffectId> comp;
            Status s = abort_branch(m.branch_id, m.fence_epoch, &comp);
            return reply_status_hash(s, static_cast<uint64_t>(comp.size()));
        }
        case WireOpcode::BranchMerge: {
            wire::ByteReader r(req.payload);
            BranchId base_b = 0u, left_b = 0u, right_b = 0u;
            Epoch ep = 0u;
            if (!r.read_u64(base_b) || !r.read_u64(left_b) || !r.read_u64(right_b) || !r.read_u64(ep) || !r.eof()) {
                return reply_status_hash(Status::InvalidArgument);
            }
            BranchId merged_id = kInvalidBranchId;
            std::vector<std::string> conflicts;
            Status s = merge_branches(base_b, left_b, right_b, ep, merged_id, &conflicts);
            return reply_status_hash(s, s == Status::Ok ? merged_id : static_cast<uint64_t>(conflicts.size()));
        }
        case WireOpcode::BranchDiff: {
            wire::ByteReader r(req.payload);
            BranchId base_b = 0u, target_b = 0u;
            if (!r.read_u64(base_b) || !r.read_u64(target_b) || !r.eof()) {
                return reply_status_hash(Status::InvalidArgument);
            }
            std::vector<CowHamt::DiffEntry> kv_d;
            std::vector<VfsDiff> vfs_d;
            Status s = diff_branches(base_b, target_b, kv_d, vfs_d);
            return reply_status_hash(s, static_cast<uint64_t>(kv_d.size() + vfs_d.size()));
        }
        case WireOpcode::KvPut: {
            wire::KvPutReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = kv_put(m.branch_id, m.cap_id, m.fence_epoch, m.control_taint, m.value_taint, m.key, m.value);
            return reply_status_hash(s);
        }
        case WireOpcode::KvGet: {
            wire::KvGetReq m;
            if (!wire::decode(req.payload, m)) {
                wire::KvGetResp resp{Status::InvalidArgument, false, kTaintClean, {}};
                wire::encode(resp, out_resp_payload);
                out_resp_flags = flags_for_status(Status::InvalidArgument);
                return Status::InvalidArgument;
            }
            std::optional<KvValue> val;
            Status s = kv_get(m.branch_id, m.cap_id, m.fence_epoch, m.key, val);
            wire::KvGetResp resp;
            resp.status = s;
            if (s == Status::Ok && val.has_value()) {
                resp.found = true;
                resp.taint = val->taint;
                resp.value = val->data;
            }
            wire::encode(resp, out_resp_payload);
            out_resp_flags = flags_for_status(s);
            return s;
        }
        case WireOpcode::KvDelete: {
            wire::KvGetReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            bool removed = false;
            Status s = kv_delete(m.branch_id, m.cap_id, m.fence_epoch, m.key, &removed);
            return reply_status_hash(s, removed ? 1u : 0u);
        }
        case WireOpcode::VfsWrite: {
            wire::VfsWriteReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = vfs_write(m.branch_id, m.cap_id, m.fence_epoch, m.control_taint, m.content_taint, m.path, m.content);
            return reply_status_hash(s);
        }
        case WireOpcode::VfsRead: {
            wire::VfsReadReq m;
            if (!wire::decode(req.payload, m)) {
                wire::VfsReadResp resp{Status::InvalidArgument, kTaintClean, {}};
                wire::encode(resp, out_resp_payload);
                out_resp_flags = flags_for_status(Status::InvalidArgument);
                return Status::InvalidArgument;
            }
            VfsFile f;
            Status s = vfs_read(m.branch_id, m.cap_id, m.fence_epoch, m.path, f);
            wire::VfsReadResp resp;
            resp.status = s;
            if (s == Status::Ok) {
                resp.taint = f.taint;
                resp.content = f.content;
            }
            wire::encode(resp, out_resp_payload);
            out_resp_flags = flags_for_status(s);
            return s;
        }
        case WireOpcode::EffectStage: {
            wire::EffectStageReq m;
            if (!wire::decode(req.payload, m)) {
                wire::EffectStageResp resp{Status::InvalidArgument, 0u, EffectState::Aborted};
                wire::encode(resp, out_resp_payload);
                out_resp_flags = flags_for_status(Status::InvalidArgument);
                return Status::InvalidArgument;
            }
            EffectId eid = 0u;
            EffectState est = EffectState::Staged;
            Status s = stage_effect(m.workflow_id, m.branch_id, m.step_seq, m.fence_epoch,
                                    m.cap_id, m.effect_class, m.control_taint, m.payload_taint,
                                    m.cost_micro_units, m.sink_name, m.payload, m.comp_payload,
                                    eid, &est);
            wire::EffectStageResp resp{s, eid, est};
            wire::encode(resp, out_resp_payload);
            out_resp_flags = flags_for_status(s);
            return s;
        }
        case WireOpcode::EffectDispatch: {
            wire::EffectOpReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = dispatch_effect(m.effect_id, m.fence_epoch);
            return reply_status_hash(s, m.effect_id);
        }
        case WireOpcode::EffectAck: {
            wire::EffectOpReq m;
            if (!wire::decode(req.payload, m)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            const EffectRecord* rec = effect_barrier_.get_effect(m.effect_id);
            Status s = Status::Ok;
            if (rec != nullptr && rec->state == EffectState::AmbiguousNeedsEvidence) {
                s = reconcile_effect(m.effect_id, m.sink_observed);
            } else {
                s = ack_effect(m.effect_id, m.fence_epoch);
            }
            return reply_status_hash(s, m.effect_id);
        }
        case WireOpcode::EffectCompensate: {
            wire::BranchAbortReq b_req;
            if (wire::decode(req.payload, b_req)) {
                std::vector<EffectId> comp = compensate_branch(b_req.branch_id);
                return reply_status_hash(Status::Ok, static_cast<uint64_t>(comp.size()));
            }
            wire::EffectOpReq e_req;
            if (wire::decode(req.payload, e_req)) {
                Status s = reconcile_effect(e_req.effect_id, e_req.sink_observed);
                return reply_status_hash(s, e_req.effect_id);
            }
            return reply_status_hash(Status::InvalidArgument);
        }
        case WireOpcode::CapDelegate: {
            wire::CapDelegateReq m;
            if (!wire::decode(req.payload, m)) {
                wire::CapDelegateResp resp{Status::InvalidArgument, 0u, 0u};
                wire::encode(resp, out_resp_payload);
                out_resp_flags = flags_for_status(Status::InvalidArgument);
                return Status::InvalidArgument;
            }
            CapabilityToken child;
            Status s = delegate_cap(m.parent_cap_id, m.child_branch, m.perms, m.max_sink_taint,
                                    m.budget, m.expires_at_ns, m.path_prefix, m.sink_prefix,
                                    m.fence_epoch, child);
            wire::CapDelegateResp resp{s, s == Status::Ok ? child.cap_id : 0u, s == Status::Ok ? child.mac_tag : 0u};
            wire::encode(resp, out_resp_payload);
            out_resp_flags = flags_for_status(s);
            return s;
        }
        case WireOpcode::CapRevoke: {
            wire::ByteReader r(req.payload);
            CapId cid = 0u;
            if (!r.read_u64(cid) || !r.eof()) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = revoke_cap(cid);
            return reply_status_hash(s, cid);
        }
        case WireOpcode::IfcCheck: {
            wire::ByteReader r(req.payload);
            CapId cid = 0u;
            uint32_t perm = 0u;
            TaintMask ctrl = 0u;
            TaintMask pay = 0u;
            uint64_t cost = 0u;
            Epoch ep = 0u;
            std::string target;
            if (!r.read_u64(cid) || !r.read_u32(perm) || !r.read_u32(ctrl) ||
                !r.read_u32(pay) || !r.read_u64(cost) || !r.read_u64(ep) ||
                !r.read_string(target) || !r.eof()) {
                return reply_status_hash(Status::InvalidArgument);
            }
            Status s = check_ifc(cid, perm, target, ctrl, pay, cost, ep);
            return reply_status_hash(s, cid);
        }
        case WireOpcode::SnapshotState: {
            const uint64_t lsn = wal_.next_lsn() > 1u ? (wal_.next_lsn() - 1u) : 0u;
            return reply_status_hash(Status::Ok, lsn);
        }
        case WireOpcode::WalFlush: {
            Status s = wal_flush();
            const uint64_t lsn = wal_.next_lsn() > 1u ? (wal_.next_lsn() - 1u) : 0u;
            return reply_status_hash(s, lsn);
        }
        case WireOpcode::Batch: {
            wire::BatchReq breq;
            if (!wire::decode(req.payload, breq)) {
                return reply_status_hash(Status::InvalidArgument);
            }
            wire::BatchResp bresp;
            bresp.status = Status::Ok;
            bresp.sub_responses.reserve(breq.sub_requests.size());
            bool any_err = false;
            for (const auto& sub : breq.sub_requests) {
                wire::DecodedFrame sub_frame;
                sub_frame.header = req.header;
                sub_frame.header.opcode = static_cast<uint16_t>(sub.first);
                sub_frame.header.payload_len = static_cast<uint32_t>(sub.second.size());
                sub_frame.payload = sub.second;
                std::vector<uint8_t> sub_out;
                uint16_t sub_flags = kWireFlagNone;
                Status sub_s = handle_wire_frame(sub_frame, sub_out, sub_flags);
                if (sub_s != Status::Ok && !any_err) {
                    any_err = true;
                    bresp.status = sub_s;
                }
                bresp.sub_responses.push_back(std::move(sub_out));
            }
            wire::encode(bresp, out_resp_payload);
            out_resp_flags = static_cast<uint16_t>(kWireFlagIsBatch | flags_for_status(bresp.status));
            return bresp.status;
        }
        case WireOpcode::InjectFault: {
            // Optional fault injection hook: kind=1 marks an in-flight effect as timed out.
            wire::ByteReader r(req.payload);
            uint8_t kind = 0u;
            uint64_t arg = 0u;
            if (r.read_u8(kind) && kind == 1u && r.read_u64(arg)) {
                Status s = mark_effect_timeout(arg);
                return reply_status_hash(s, arg);
            }
            return reply_status_hash(Status::Ok, 0u);
        }
        case WireOpcode::StatsQuery: {
            wire::StatsResp st = stats();
            wire::encode(st, out_resp_payload);
            out_resp_flags = kWireFlagNone;
            return Status::Ok;
        }
        case WireOpcode::Shutdown: {
            const Status flushed = wal_flush();
            shutdown_requested_ = true;
            const uint64_t lsn = wal_.next_lsn() > 1u ? (wal_.next_lsn() - 1u) : 0u;
            return reply_status_hash(flushed, lsn);
        }
    }

    return reply_status_hash(Status::InvalidArgument);
}

} // namespace verifork
