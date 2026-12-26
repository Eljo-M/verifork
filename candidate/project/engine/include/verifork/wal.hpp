#pragma once

#include "verifork/sim_runtime.hpp"
#include "verifork/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace verifork {

constexpr uint16_t kWalVersion = 1u;
constexpr uint32_t kSuperblockVersion = 1u;
constexpr size_t kWalHeaderSize = 36u;
constexpr size_t kWalTrailerSize = 4u;
constexpr size_t kSuperblockSlotSize = kWalSectorSize;
constexpr uint64_t kSuperblockSlotAOffset = 0u;
constexpr uint64_t kSuperblockSlotBOffset = kWalSectorSize;

enum class WalRecordType : uint16_t {
    BranchFork = 1,
    KvPut = 2,
    KvDelete = 3,
    VfsWrite = 4,
    VfsDelete = 5,
    EffectStage = 6,
    EffectStateTransition = 7,
    BranchCommit = 8,
    BranchAbort = 9,
    CapDelegate = 10,
    CapRevoke = 11,
    Checkpoint = 12
};

struct WalRecord {
    WalRecordType type = WalRecordType::BranchFork;
    uint64_t lsn = 0;
    BranchId branch_id = kInvalidBranchId;
    Epoch epoch = 0;
    std::vector<uint8_t> payload;
};

struct Superblock {
    uint32_t magic = kSuperblockMagic;
    uint32_t version = kSuperblockVersion;
    uint64_t generation = 0;
    uint64_t durable_lsn = 0;
    BranchId committed_branch_id = kInvalidBranchId;
    Epoch committed_epoch = 0;
    uint64_t state_hash = 0;
    uint64_t wal_valid_bytes = 0;
    uint32_t crc32c = 0;
};

struct RecoveryReport {
    Status status = Status::Ok;
    Superblock active_sb{};
    std::vector<WalRecord> valid_records;
    uint64_t truncated_bytes = 0;
    uint64_t corrupt_records_discarded = 0;
    bool superblock_fallback_used = false;
};

// Snapshot compaction may leave only a suffix. The standalone worker has no
// snapshot loader, so it must require the entire acknowledged history.
enum class RecoveryMode { CompactionCompatible, WorkerFullHistory };

class BranchWal {
public:
    explicit BranchWal(ISimRuntime& rt,
                       std::string wal_path = "verifork.wal",
                       std::string sb_path = "verifork.sb");

    Status append(WalRecordType type,
                  BranchId branch_id,
                  Epoch epoch,
                  const std::vector<uint8_t>& payload,
                  uint64_t* out_lsn = nullptr);

    Status flush();

    Status write_superblock(uint64_t durable_lsn,
                            BranchId committed_branch,
                            Epoch committed_epoch,
                            uint64_t state_hash);

    RecoveryReport recover(RecoveryMode mode = RecoveryMode::CompactionCompatible);

    uint64_t next_lsn() const noexcept { return next_lsn_; }
    bool storage_failed() const noexcept { return storage_failed_; }
    uint64_t wal_valid_bytes() const noexcept { return wal_valid_bytes_; }
    const Superblock& active_superblock() const noexcept { return active_sb_; }
    const std::string& wal_path() const noexcept { return wal_path_; }
    const std::string& superblock_path() const noexcept { return sb_path_; }

    static bool is_valid_record_type(uint16_t raw) noexcept;
    static const char* record_type_name(WalRecordType type) noexcept;

private:
    ISimRuntime& rt_;
    std::string wal_path_;
    std::string sb_path_;
    uint64_t next_lsn_ = 1u;
    uint64_t wal_valid_bytes_ = 0u;
    uint64_t sb_generation_ = 0u;
    Superblock active_sb_{};
    bool storage_failed_ = false;
};

} // namespace verifork
