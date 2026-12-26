#pragma once

#include "verifork/types.hpp"

#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace verifork {

struct TraceEvent {
    Tick tick = 0;
    uint64_t seq = 0;
    NodeId node_id = 0;
    BranchId branch_id = kRootBranchId;
    std::string kind;
    std::string detail;
    uint64_t state_hash = 0;
};

// Strict deterministic runtime seam (FoundationDB / TigerBeetle pattern).
// All production and DST storage, scheduling, clock, and randomness calls pass through ISimRuntime.
class ISimRuntime {
public:
    virtual ~ISimRuntime() = default;

    // Virtual or monotonic clock in nanoseconds.
    virtual TimestampNs now_ns() const noexcept = 0;

    // Deterministic PRNG stream.
    virtual uint64_t next_u64() noexcept = 0;
    virtual uint64_t next_bounded(uint64_t bound) noexcept = 0;

    // Block/file storage abstraction supporting volatile page cache vs durable sectors.
    virtual Status disk_write(const std::string& path, uint64_t offset, const uint8_t* data, size_t len) = 0;
    virtual Status disk_append(const std::string& path, const uint8_t* data, size_t len, uint64_t* out_offset) = 0;
    virtual Status disk_fsync(const std::string& path) = 0;
    virtual Status disk_read_all(const std::string& path, std::vector<uint8_t>& out_data) const = 0;
    virtual Status disk_truncate(const std::string& path, uint64_t size) = 0;
    virtual bool disk_exists(const std::string& path) const = 0;

    // Deterministic trace sink for Time-Travel Observatory & double-check hashing.
    virtual void emit_trace(const TraceEvent& ev) = 0;
};

// Lightweight in-memory deterministic runtime for unit tests and embedded usage.
class MemorySimRuntime : public ISimRuntime {
public:
    explicit MemorySimRuntime(uint64_t seed = 0x56464B31ULL) noexcept : rng_(seed) {}

    TimestampNs now_ns() const noexcept override { return now_ns_; }
    void set_now_ns(TimestampNs t) noexcept { now_ns_ = t; }
    void advance_ns(TimestampNs delta) noexcept { now_ns_ += delta; }

    uint64_t next_u64() noexcept override { return rng_.next_u64(); }
    uint64_t next_bounded(uint64_t bound) noexcept override { return rng_.next_bounded(bound); }

    Status disk_write(const std::string& path, uint64_t offset, const uint8_t* data, size_t len) override {
        auto& f = files_[path];
        if (offset + len > f.volatile_buf.size()) {
            f.volatile_buf.resize(static_cast<size_t>(offset + len), 0u);
        }
        if (len > 0) {
            std::memcpy(f.volatile_buf.data() + offset, data, len);
        }
        if (offset < f.dirty_from) f.dirty_from = static_cast<size_t>(offset);
        return Status::Ok;
    }

    Status disk_append(const std::string& path, const uint8_t* data, size_t len, uint64_t* out_offset) override {
        auto& f = files_[path];
        uint64_t off = static_cast<uint64_t>(f.volatile_buf.size());
        if (out_offset) *out_offset = off;
        if (len > 0) {
            f.volatile_buf.insert(f.volatile_buf.end(), data, data + len);
        }
        if (off < f.dirty_from) f.dirty_from = static_cast<size_t>(off);
        return Status::Ok;
    }

    Status disk_fsync(const std::string& path) override {
        auto it = files_.find(path);
        if (it == files_.end()) return Status::NotFound;
        auto& f = it->second;
        if (f.durable_buf.size() != f.volatile_buf.size()) {
            f.durable_buf.resize(f.volatile_buf.size());
        }
        if (f.dirty_from < f.volatile_buf.size()) {
            std::memcpy(f.durable_buf.data() + f.dirty_from,
                        f.volatile_buf.data() + f.dirty_from,
                        f.volatile_buf.size() - f.dirty_from);
        }
        f.dirty_from = f.volatile_buf.size();
        return Status::Ok;
    }

    Status disk_read_all(const std::string& path, std::vector<uint8_t>& out_data) const override {
        auto it = files_.find(path);
        if (it == files_.end()) return Status::NotFound;
        out_data = it->second.volatile_buf;
        return Status::Ok;
    }

    Status disk_truncate(const std::string& path, uint64_t size) override {
        auto& f = files_[path];
        f.volatile_buf.resize(static_cast<size_t>(size), 0u);
        return Status::Ok;
    }

    bool disk_exists(const std::string& path) const override {
        return files_.find(path) != files_.end();
    }

    void emit_trace(const TraceEvent& ev) override {
        trace_.push_back(ev);
    }

    // Power-loss simulation: drops unflushed volatile cache and optionally tears last sector.
    void simulate_power_loss(bool tear_last_sector = false, size_t torn_bytes = 128) {
        for (auto& kv : files_) {
            kv.second.volatile_buf = kv.second.durable_buf;
            if (tear_last_sector && !kv.second.volatile_buf.empty()) {
                size_t cut = torn_bytes < kv.second.volatile_buf.size() ? torn_bytes : kv.second.volatile_buf.size() / 2;
                if (cut > 0) {
                    size_t start = kv.second.volatile_buf.size() - cut;
                    for (size_t i = start; i < kv.second.volatile_buf.size(); ++i) {
                        kv.second.volatile_buf[i] ^= 0xA5u;
                    }
                    kv.second.durable_buf = kv.second.volatile_buf;
                }
            }
        }
    }

    const std::vector<TraceEvent>& trace() const noexcept { return trace_; }
    void clear_trace() noexcept { trace_.clear(); }

private:
    struct FileState {
        std::vector<uint8_t> durable_buf;
        std::vector<uint8_t> volatile_buf;
        size_t dirty_from = 0;
    };
    TimestampNs now_ns_ = 1000000000LL;
    DeterministicRng rng_;
    std::vector<TraceEvent> trace_;
    // Ordered std::map to guarantee zero unordered_map iteration nondeterminism.
    std::map<std::string, FileState> files_;
};

} // namespace verifork
