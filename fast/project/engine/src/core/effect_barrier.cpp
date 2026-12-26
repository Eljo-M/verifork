#include "verifork/effect_barrier.hpp"

#include <algorithm>
#include <set>

namespace verifork {

EffectBarrier::EffectBarrier(ISimRuntime* runtime) noexcept : runtime_(runtime) {}

Status EffectBarrier::check_and_advance_epoch(WorkflowId workflow_id, Epoch fence_epoch) {
    if (workflow_id == 0 || fence_epoch == 0) {
        return Status::InvalidArgument;
    }
    auto it = highest_fence_epoch_.find(workflow_id);
    if (it != highest_fence_epoch_.end()) {
        if (fence_epoch < it->second) {
            return Status::FencedStaleEpoch;
        }
        if (fence_epoch > it->second) {
            it->second = fence_epoch;
        }
    } else {
        highest_fence_epoch_.emplace(workflow_id, fence_epoch);
    }
    return Status::Ok;
}

void EffectBarrier::emit_trace_event(BranchId branch_id,
                                     const char* kind,
                                     const std::string& detail,
                                     TimestampNs now_ns) {
    if (!runtime_) {
        return;
    }
    TraceEvent ev;
    ev.tick = now_ns >= 0 ? static_cast<Tick>(now_ns) : 0u;
    ev.seq = ++trace_seq_;
    ev.node_id = 0;
    ev.branch_id = branch_id;
    ev.kind = kind;
    ev.detail = detail;
    ev.state_hash = state_hash();
    runtime_->emit_trace(ev);
}

Status EffectBarrier::register_fork_group(ForkGroupId group_id,
                                          WorkflowId workflow_id,
                                          const std::vector<BranchId>& branches,
                                          Epoch fence_epoch) {
    if (group_id == 0 || workflow_id == 0 || branches.empty()) {
        return Status::InvalidArgument;
    }
    if (fork_groups_.find(group_id) != fork_groups_.end()) {
        return Status::AlreadyExists;
    }
    if (fence_epoch != 0) {
        auto it = highest_fence_epoch_.find(workflow_id);
        if (it != highest_fence_epoch_.end() && fence_epoch < it->second) {
            return Status::FencedStaleEpoch;
        }
    }

    std::set<BranchId> unique_branches;
    for (BranchId b : branches) {
        if (b == kInvalidBranchId) {
            return Status::InvalidArgument;
        }
        if (!unique_branches.insert(b).second) {
            return Status::InvalidArgument;
        }
        if (branch_to_group_.find(b) != branch_to_group_.end()) {
            return Status::BranchConflict;
        }
        auto state_it = branch_states_.find(b);
        if (state_it != branch_states_.end() && state_it->second != BranchState::Active) {
            return Status::BranchConflict;
        }
    }

    if (fence_epoch != 0) {
        Status s = check_and_advance_epoch(workflow_id, fence_epoch);
        if (s != Status::Ok) {
            return s;
        }
    }

    ForkGroup group;
    group.group_id = group_id;
    group.workflow_id = workflow_id;
    group.branches.assign(unique_branches.begin(), unique_branches.end());
    group.winning_branch = kInvalidBranchId;
    group.commit_epoch = 0;

    fork_groups_.emplace(group_id, std::move(group));
    for (BranchId b : unique_branches) {
        branch_to_group_[b] = group_id;
        branch_states_[b] = BranchState::Active;
    }

    emit_trace_event(kRootBranchId, "fork_group_register",
                     "group=" + std::to_string(group_id),
                     runtime_ ? runtime_->now_ns() : 0);
    return Status::Ok;
}

Status EffectBarrier::commit_fork_winner(ForkGroupId group_id,
                                         BranchId winning_branch,
                                         Epoch fence_epoch) {
    if (group_id == 0 || winning_branch == kInvalidBranchId || fence_epoch == 0) {
        return Status::InvalidArgument;
    }

    auto git = fork_groups_.find(group_id);
    if (git == fork_groups_.end()) {
        return Status::NotFound;
    }
    ForkGroup& group = git->second;

    auto epoch_it = highest_fence_epoch_.find(group.workflow_id);
    if (epoch_it != highest_fence_epoch_.end() && fence_epoch < epoch_it->second) {
        return Status::FencedStaleEpoch;
    }

    if (group.winning_branch != kInvalidBranchId) {
        return Status::BranchConflict;
    }

    bool found_winner = false;
    for (BranchId b : group.branches) {
        if (b == winning_branch) {
            found_winner = true;
            break;
        }
    }
    if (!found_winner) {
        return Status::NotFound;
    }

    auto winner_state_it = branch_states_.find(winning_branch);
    if (winner_state_it != branch_states_.end() &&
        (winner_state_it->second == BranchState::Aborted ||
         winner_state_it->second == BranchState::Compensated)) {
        return Status::BranchNotActive;
    }

    Status epoch_status = check_and_advance_epoch(group.workflow_id, fence_epoch);
    if (epoch_status != Status::Ok) {
        return epoch_status;
    }

    group.winning_branch = winning_branch;
    group.commit_epoch = fence_epoch;
    branch_states_[winning_branch] = BranchState::Committed;

    for (BranchId sibling : group.branches) {
        if (sibling == winning_branch) {
            continue;
        }
        branch_states_[sibling] = BranchState::Aborted;
        auto be_it = branch_effects_.find(sibling);
        if (be_it != branch_effects_.end()) {
            for (EffectId eid : be_it->second) {
                auto eit = effects_.find(eid);
                if (eit != effects_.end() && eit->second.state == EffectState::Staged) {
                    eit->second.state = EffectState::Aborted;
                }
            }
        }
    }

    emit_trace_event(winning_branch, "fork_winner_commit",
                     "group=" + std::to_string(group_id) +
                         " winner=" + std::to_string(winning_branch) +
                         " epoch=" + std::to_string(fence_epoch),
                     runtime_ ? runtime_->now_ns() : 0);
    return Status::Ok;
}

Status EffectBarrier::abort_branch(BranchId branch_id, WorkflowId workflow_id, Epoch fence_epoch) {
    if (branch_id == kInvalidBranchId || workflow_id == 0 || fence_epoch == 0) {
        return Status::InvalidArgument;
    }
    Status epoch_status = check_and_advance_epoch(workflow_id, fence_epoch);
    if (epoch_status != Status::Ok) {
        return epoch_status;
    }

    auto st_it = branch_states_.find(branch_id);
    if (st_it != branch_states_.end() && st_it->second == BranchState::Committed) {
        return Status::BranchConflict;
    }
    branch_states_[branch_id] = BranchState::Aborted;

    auto be_it = branch_effects_.find(branch_id);
    if (be_it != branch_effects_.end()) {
        for (EffectId eid : be_it->second) {
            auto eit = effects_.find(eid);
            if (eit != effects_.end() && eit->second.state == EffectState::Staged) {
                eit->second.state = EffectState::Aborted;
            }
        }
    }

    emit_trace_event(branch_id, "branch_abort",
                     "branch=" + std::to_string(branch_id),
                     runtime_ ? runtime_->now_ns() : 0);
    return Status::Ok;
}

Status EffectBarrier::advance_fence_epoch(WorkflowId workflow_id, Epoch new_epoch) {
    return check_and_advance_epoch(workflow_id, new_epoch);
}

Status EffectBarrier::stage_effect(const StageEffectRequest& req,
                                   TimestampNs now_ns,
                                   EffectId* out_effect_id) {
    if (out_effect_id == nullptr ||
        req.key.workflow_id == 0 ||
        req.key.branch_id == kInvalidBranchId ||
        req.key.fence_epoch == 0 ||
        req.sink_name.empty() ||
        req.visibility_window_ns < 0) {
        return Status::InvalidArgument;
    }

    auto epoch_it = highest_fence_epoch_.find(req.key.workflow_id);
    if (epoch_it != highest_fence_epoch_.end() && req.key.fence_epoch < epoch_it->second) {
        return Status::FencedStaleEpoch;
    }

    auto st_it = branch_states_.find(req.key.branch_id);
    if (st_it != branch_states_.end() &&
        (st_it->second == BranchState::Aborted || st_it->second == BranchState::Compensated)) {
        return Status::BranchNotActive;
    }

    if (key_to_effect_.find(req.key) != key_to_effect_.end()) {
        return Status::EffectDuplicateBlocked;
    }

    Status epoch_status = check_and_advance_epoch(req.key.workflow_id, req.key.fence_epoch);
    if (epoch_status != Status::Ok) {
        return epoch_status;
    }

    const EffectId id = next_effect_id_++;
    EffectRecord rec;
    rec.effect_id = id;
    rec.key = req.key;
    rec.effect_class = req.effect_class;
    rec.state = EffectState::Staged;
    rec.sink_name = req.sink_name;
    rec.payload = req.payload;
    rec.compensation_payload = req.compensation_payload;
    rec.payload_taint = req.payload_taint;
    rec.staged_at_ns = now_ns;
    rec.dispatched_at_ns = 0;
    rec.visibility_window_ns = req.visibility_window_ns;
    rec.attempts = 0;

    effects_.emplace(id, std::move(rec));
    key_to_effect_.emplace(req.key, id);
    branch_effects_[req.key.branch_id].push_back(id);
    *out_effect_id = id;

    emit_trace_event(req.key.branch_id, "effect_stage",
                     "id=" + std::to_string(id) + " sink=" + req.sink_name,
                     now_ns);
    return Status::Ok;
}

Status EffectBarrier::dispatch_effect(EffectId effect_id, Epoch fence_epoch, TimestampNs now_ns) {
    if (effect_id == 0 || fence_epoch == 0) {
        return Status::InvalidArgument;
    }

    auto it = effects_.find(effect_id);
    if (it == effects_.end()) {
        return Status::NotFound;
    }
    EffectRecord& rec = it->second;

    auto epoch_it = highest_fence_epoch_.find(rec.key.workflow_id);
    if (epoch_it != highest_fence_epoch_.end() && fence_epoch < epoch_it->second) {
        return Status::FencedStaleEpoch;
    }

    const BranchState bstate = branch_state(rec.key.branch_id);
    if (bstate == BranchState::Aborted || bstate == BranchState::Compensated ||
        rec.state == EffectState::Aborted || rec.state == EffectState::Compensated) {
        return Status::BranchNotActive;
    }

    // Speculative Quarantine: Irreversible effects on an uncommitted speculative branch
    // remain strictly in Staged until commit_fork_winner() atomically commits the branch.
    if (rec.effect_class == EffectClass::Irreversible && is_branch_speculative(rec.key.branch_id)) {
        return Status::EffectQuarantined;
    }

    // Verify-Wait-Key Admissibility Barrier.
    if (rec.state == EffectState::AmbiguousNeedsEvidence) {
        return Status::EffectNeedsEvidence;
    }
    if (rec.state == EffectState::Committed || rec.state == EffectState::InFlight) {
        return Status::EffectDuplicateBlocked;
    }

    Status epoch_status = check_and_advance_epoch(rec.key.workflow_id, fence_epoch);
    if (epoch_status != Status::Ok) {
        return epoch_status;
    }

    rec.state = EffectState::InFlight;
    rec.dispatched_at_ns = now_ns;
    ++rec.attempts;

    emit_trace_event(rec.key.branch_id, "effect_dispatch",
                     "id=" + std::to_string(effect_id) +
                         " epoch=" + std::to_string(fence_epoch) +
                         " attempt=" + std::to_string(rec.attempts),
                     now_ns);
    return Status::Ok;
}

Status EffectBarrier::ack_effect(EffectId effect_id, Epoch fence_epoch, TimestampNs now_ns) {
    if (effect_id == 0 || fence_epoch == 0) {
        return Status::InvalidArgument;
    }

    auto it = effects_.find(effect_id);
    if (it == effects_.end()) {
        return Status::NotFound;
    }
    EffectRecord& rec = it->second;

    auto epoch_it = highest_fence_epoch_.find(rec.key.workflow_id);
    if (epoch_it != highest_fence_epoch_.end() && fence_epoch < epoch_it->second) {
        return Status::FencedStaleEpoch;
    }

    if (rec.state == EffectState::Committed) {
        return Status::EffectDuplicateBlocked;
    }
    if (rec.state == EffectState::AmbiguousNeedsEvidence) {
        return Status::EffectNeedsEvidence;
    }
    if (rec.state != EffectState::InFlight) {
        return Status::InvalidArgument;
    }

    Status epoch_status = check_and_advance_epoch(rec.key.workflow_id, fence_epoch);
    if (epoch_status != Status::Ok) {
        return epoch_status;
    }

    rec.state = EffectState::Committed;

    emit_trace_event(rec.key.branch_id, "effect_ack",
                     "id=" + std::to_string(effect_id) +
                         " epoch=" + std::to_string(fence_epoch),
                     now_ns);
    return Status::Ok;
}

Status EffectBarrier::mark_timeout_or_crash(EffectId effect_id, TimestampNs now_ns) {
    if (effect_id == 0) {
        return Status::InvalidArgument;
    }

    auto it = effects_.find(effect_id);
    if (it == effects_.end()) {
        return Status::NotFound;
    }
    EffectRecord& rec = it->second;

    if (rec.state != EffectState::InFlight) {
        return Status::InvalidArgument;
    }

    if (rec.effect_class == EffectClass::Irreversible ||
        rec.effect_class == EffectClass::Compensatable) {
        rec.state = EffectState::AmbiguousNeedsEvidence;
    } else {
        // Pure and Idempotent effects can safely return to Staged for retry.
        rec.state = EffectState::Staged;
    }

    emit_trace_event(rec.key.branch_id, "effect_timeout_crash",
                     "id=" + std::to_string(effect_id) +
                         " state=" + std::to_string(static_cast<uint32_t>(rec.state)),
                     now_ns);
    return Status::Ok;
}

Status EffectBarrier::reconcile_evidence(EffectId effect_id,
                                         bool sink_observed_commit,
                                         TimestampNs now_ns) {
    if (effect_id == 0) {
        return Status::InvalidArgument;
    }

    auto it = effects_.find(effect_id);
    if (it == effects_.end()) {
        return Status::NotFound;
    }
    EffectRecord& rec = it->second;

    if (rec.state != EffectState::AmbiguousNeedsEvidence) {
        return Status::InvalidArgument;
    }

    if (sink_observed_commit) {
        rec.state = EffectState::Committed;
    } else {
        const BranchState bstate = branch_state(rec.key.branch_id);
        if (bstate == BranchState::Aborted || bstate == BranchState::Compensated) {
            rec.state = EffectState::Aborted;
        } else {
            rec.state = EffectState::Staged;
        }
    }

    emit_trace_event(rec.key.branch_id, "effect_reconcile",
                     "id=" + std::to_string(effect_id) +
                         " observed=" + (sink_observed_commit ? "true" : "false"),
                     now_ns);
    return Status::Ok;
}

std::vector<EffectId> EffectBarrier::compensate_branch(BranchId branch_id, TimestampNs now_ns) {
    std::vector<EffectId> compensated;
    if (branch_id == kInvalidBranchId) {
        return compensated;
    }

    branch_states_[branch_id] = BranchState::Compensated;

    auto be_it = branch_effects_.find(branch_id);
    if (be_it == branch_effects_.end()) {
        return compensated;
    }

    const std::vector<EffectId>& ids = be_it->second;
    for (auto rit = ids.rbegin(); rit != ids.rend(); ++rit) {
        auto eit = effects_.find(*rit);
        if (eit == effects_.end()) {
            continue;
        }
        EffectRecord& rec = eit->second;
        if (rec.effect_class == EffectClass::Compensatable) {
            if (rec.state == EffectState::Committed ||
                rec.state == EffectState::InFlight ||
                rec.state == EffectState::AmbiguousNeedsEvidence) {
                rec.state = EffectState::Compensated;
                compensated.push_back(rec.effect_id);
            } else if (rec.state == EffectState::Staged) {
                rec.state = EffectState::Aborted;
            }
        } else if (rec.state == EffectState::Staged) {
            rec.state = EffectState::Aborted;
        }
    }

    emit_trace_event(branch_id, "branch_compensate",
                     "branch=" + std::to_string(branch_id) +
                         " count=" + std::to_string(compensated.size()),
                     now_ns);
    return compensated;
}

const EffectRecord* EffectBarrier::get_effect(EffectId effect_id) const noexcept {
    auto it = effects_.find(effect_id);
    return it != effects_.end() ? &it->second : nullptr;
}

const EffectRecord* EffectBarrier::find_by_key(const IdempotencyKey& key) const noexcept {
    auto it = key_to_effect_.find(key);
    if (it == key_to_effect_.end()) {
        return nullptr;
    }
    return get_effect(it->second);
}

const ForkGroup* EffectBarrier::get_fork_group(ForkGroupId group_id) const noexcept {
    auto it = fork_groups_.find(group_id);
    return it != fork_groups_.end() ? &it->second : nullptr;
}

BranchState EffectBarrier::branch_state(BranchId branch_id) const noexcept {
    auto it = branch_states_.find(branch_id);
    if (it != branch_states_.end()) {
        return it->second;
    }
    return BranchState::Active;
}

bool EffectBarrier::is_branch_speculative(BranchId branch_id) const noexcept {
    auto git = branch_to_group_.find(branch_id);
    if (git == branch_to_group_.end()) {
        return false;
    }
    auto fg_it = fork_groups_.find(git->second);
    if (fg_it == fork_groups_.end()) {
        return false;
    }
    return fg_it->second.winning_branch != branch_id;
}

bool EffectBarrier::is_visibility_window_expired(EffectId effect_id, TimestampNs now_ns) const noexcept {
    const EffectRecord* rec = get_effect(effect_id);
    if (!rec || rec->dispatched_at_ns == 0 || rec->visibility_window_ns <= 0) {
        return false;
    }
    return now_ns >= (rec->dispatched_at_ns + rec->visibility_window_ns);
}

Epoch EffectBarrier::highest_fence_epoch(WorkflowId workflow_id) const noexcept {
    auto it = highest_fence_epoch_.find(workflow_id);
    return it != highest_fence_epoch_.end() ? it->second : 0;
}

size_t EffectBarrier::effect_count() const noexcept {
    return effects_.size();
}

const std::map<EffectId, EffectRecord>& EffectBarrier::effects() const noexcept {
    return effects_;
}

const std::map<ForkGroupId, ForkGroup>& EffectBarrier::fork_groups() const noexcept {
    return fork_groups_;
}

uint64_t EffectBarrier::state_hash() const {
    uint64_t h = 14695981039346656037ULL;
    uint8_t buf[8];

    auto hash_u8 = [&](uint8_t v) {
        h = fnv1a_64(&v, 1, h);
    };
    auto hash_u32 = [&](uint32_t v) {
        write_le32(buf, v);
        h = fnv1a_64(buf, 4, h);
    };
    auto hash_u64 = [&](uint64_t v) {
        write_le64(buf, v);
        h = fnv1a_64(buf, 8, h);
    };
    auto hash_i64 = [&](int64_t v) {
        write_le64(buf, static_cast<uint64_t>(v));
        h = fnv1a_64(buf, 8, h);
    };
    auto hash_str = [&](const std::string& s) {
        hash_u64(static_cast<uint64_t>(s.size()));
        if (!s.empty()) {
            h = fnv1a_64(s.data(), s.size(), h);
        }
    };

    hash_u64(next_effect_id_);

    hash_u64(static_cast<uint64_t>(highest_fence_epoch_.size()));
    for (const auto& kv : highest_fence_epoch_) {
        hash_u64(kv.first);
        hash_u64(kv.second);
    }

    hash_u64(static_cast<uint64_t>(fork_groups_.size()));
    for (const auto& kv : fork_groups_) {
        const ForkGroup& g = kv.second;
        hash_u64(g.group_id);
        hash_u64(g.workflow_id);
        hash_u64(g.winning_branch);
        hash_u64(g.commit_epoch);
        hash_u64(static_cast<uint64_t>(g.branches.size()));
        for (BranchId b : g.branches) {
            hash_u64(b);
        }
    }

    hash_u64(static_cast<uint64_t>(branch_states_.size()));
    for (const auto& kv : branch_states_) {
        hash_u64(kv.first);
        hash_u8(static_cast<uint8_t>(kv.second));
    }

    hash_u64(static_cast<uint64_t>(effects_.size()));
    for (const auto& kv : effects_) {
        const EffectRecord& r = kv.second;
        hash_u64(r.effect_id);
        hash_u64(r.key.workflow_id);
        hash_u64(r.key.branch_id);
        hash_u64(r.key.step_seq);
        hash_u64(r.key.fence_epoch);
        hash_u8(static_cast<uint8_t>(r.effect_class));
        hash_u8(static_cast<uint8_t>(r.state));
        hash_str(r.sink_name);
        hash_str(r.payload);
        hash_str(r.compensation_payload);
        hash_u32(r.payload_taint);
        hash_i64(r.staged_at_ns);
        hash_i64(r.dispatched_at_ns);
        hash_i64(r.visibility_window_ns);
        hash_u32(r.attempts);
    }

    return h;
}

} // namespace verifork
