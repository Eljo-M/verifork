#pragma once

#include "verifork/sim_runtime.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

namespace verifork {

// Production POSIX implementation of ISimRuntime.
// All filesystem I/O is strictly confined to data_dir and uses direct POSIX
// syscalls (open/pwrite/write/fsync/ftruncate/pread) with parent-directory
// fsync on new file creation.
class PosixRuntime : public ISimRuntime {
public:
    static constexpr size_t kDefaultTraceCapacity = 65536u;

    explicit PosixRuntime(std::string data_dir,
                          uint64_t seed = 0x56464B3120261211ULL,
                          size_t trace_capacity = kDefaultTraceCapacity);

    ~PosixRuntime() override = default;

    PosixRuntime(const PosixRuntime&) = delete;
    PosixRuntime& operator=(const PosixRuntime&) = delete;
    PosixRuntime(PosixRuntime&&) = delete;
    PosixRuntime& operator=(PosixRuntime&&) = delete;

    // Monotonic wall clock via CLOCK_MONOTONIC.
    TimestampNs now_ns() const noexcept override;

    // Deterministic PRNG stream backed by DeterministicRng.
    uint64_t next_u64() noexcept override;
    uint64_t next_bounded(uint64_t bound) noexcept override;

    // POSIX file I/O confined to data_dir.
    Status disk_write(const std::string& path,
                      uint64_t offset,
                      const uint8_t* data,
                      size_t len) override;
    Status disk_append(const std::string& path,
                       const uint8_t* data,
                       size_t len,
                       uint64_t* out_offset) override;
    Status disk_fsync(const std::string& path) override;
    Status disk_read_all(const std::string& path,
                         std::vector<uint8_t>& out_data) const override;
    Status disk_truncate(const std::string& path, uint64_t size) override;
    bool disk_exists(const std::string& path) const override;

    // Bounded ring buffer trace sink for live diagnostics.
    void emit_trace(const TraceEvent& ev) override;

    // Inspection and diagnostics helpers.
    const std::string& data_dir() const noexcept { return root_dir_str_; }
    Status init_status() const noexcept { return init_status_; }
    Status fsync_dir(const std::string& rel_dir = "") const;

    size_t trace_capacity() const noexcept { return trace_capacity_; }
    size_t trace_size() const noexcept;
    uint64_t trace_dropped() const noexcept;
    std::vector<TraceEvent> trace_snapshot() const;
    void clear_trace();

private:
    Status resolve_confined_path(const std::string& rel_path,
                                 std::filesystem::path& out_full,
                                 bool allow_root_dir = false) const;
    Status ensure_parent_dirs(const std::filesystem::path& full_file_path) const;
    static Status fsync_directory_path(const std::filesystem::path& dir_path) noexcept;
    static Status errno_to_status(int err) noexcept;

    std::filesystem::path root_dir_;
    std::string root_dir_str_;
    Status init_status_ = Status::Ok;

    mutable std::mutex rng_mu_;
    DeterministicRng rng_;

    mutable std::mutex trace_mu_;
    size_t trace_capacity_ = kDefaultTraceCapacity;
    std::vector<TraceEvent> trace_ring_;
    size_t trace_head_ = 0;
    size_t trace_count_ = 0;
    uint64_t trace_dropped_ = 0;
};

} // namespace verifork
