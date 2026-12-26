#include "verifork/wal.hpp"

#include <array>
#include <cstring>
#include <utility>

namespace verifork {

namespace {

enum class SlotStatus : uint8_t {
    Empty = 0,
    Valid = 1,
    Corrupt = 2
};

bool is_all_zero(const uint8_t* data, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        if (data[i] != 0u) {
            return false;
        }
    }
    return true;
}

std::array<uint8_t, kSuperblockSlotSize> encode_superblock(Superblock& sb) noexcept {
    std::array<uint8_t, kSuperblockSlotSize> sector{};
    write_le32(sector.data() + 0u, sb.magic);
    write_le32(sector.data() + 4u, sb.version);
    write_le64(sector.data() + 8u, sb.generation);
    write_le64(sector.data() + 16u, sb.durable_lsn);
    write_le64(sector.data() + 24u, sb.committed_branch_id);
    write_le64(sector.data() + 32u, sb.committed_epoch);
    write_le64(sector.data() + 40u, sb.state_hash);
    write_le64(sector.data() + 48u, sb.wal_valid_bytes);
    const uint32_t checksum = crc32c(sector.data(), kSuperblockSlotSize - 4u);
    sb.crc32c = checksum;
    write_le32(sector.data() + (kSuperblockSlotSize - 4u), checksum);
    return sector;
}

SlotStatus decode_superblock_slot(const std::vector<uint8_t>& file_data,
                                  size_t offset,
                                  Superblock& out_sb) noexcept {
    if (file_data.size() <= offset) {
        return SlotStatus::Empty;
    }
    const size_t available = file_data.size() - offset;
    if (available < kSuperblockSlotSize) {
        return is_all_zero(file_data.data() + offset, available)
                   ? SlotStatus::Empty
                   : SlotStatus::Corrupt;
    }

    const uint8_t* slot = file_data.data() + offset;
    if (is_all_zero(slot, kSuperblockSlotSize)) {
        return SlotStatus::Empty;
    }

    const uint32_t magic = read_le32(slot + 0u);
    const uint32_t version = read_le32(slot + 4u);
    const uint64_t generation = read_le64(slot + 8u);
    const uint32_t stored_crc = read_le32(slot + (kSuperblockSlotSize - 4u));
    const uint32_t computed_crc = crc32c(slot, kSuperblockSlotSize - 4u);

    if (magic != kSuperblockMagic ||
        version != kSuperblockVersion ||
        generation == 0u ||
        stored_crc != computed_crc) {
        return SlotStatus::Corrupt;
    }

    out_sb.magic = magic;
    out_sb.version = version;
    out_sb.generation = generation;
    out_sb.durable_lsn = read_le64(slot + 16u);
    out_sb.committed_branch_id = read_le64(slot + 24u);
    out_sb.committed_epoch = read_le64(slot + 32u);
    out_sb.state_hash = read_le64(slot + 40u);
    out_sb.wal_valid_bytes = read_le64(slot + 48u);
    out_sb.crc32c = stored_crc;
    return SlotStatus::Valid;
}

} // namespace

BranchWal::BranchWal(ISimRuntime& rt, std::string wal_path, std::string sb_path)
    : rt_(rt), wal_path_(std::move(wal_path)), sb_path_(std::move(sb_path)) {}

bool BranchWal::is_valid_record_type(uint16_t raw) noexcept {
    return raw >= static_cast<uint16_t>(WalRecordType::BranchFork) &&
           raw <= static_cast<uint16_t>(WalRecordType::Checkpoint);
}

const char* BranchWal::record_type_name(WalRecordType type) noexcept {
    switch (type) {
        case WalRecordType::BranchFork: return "BRANCH_FORK";
        case WalRecordType::KvPut: return "KV_PUT";
        case WalRecordType::KvDelete: return "KV_DELETE";
        case WalRecordType::VfsWrite: return "VFS_WRITE";
        case WalRecordType::VfsDelete: return "VFS_DELETE";
        case WalRecordType::EffectStage: return "EFFECT_STAGE";
        case WalRecordType::EffectStateTransition: return "EFFECT_STATE_TRANSITION";
        case WalRecordType::BranchCommit: return "BRANCH_COMMIT";
        case WalRecordType::BranchAbort: return "BRANCH_ABORT";
        case WalRecordType::CapDelegate: return "CAP_DELEGATE";
        case WalRecordType::CapRevoke: return "CAP_REVOKE";
        case WalRecordType::Checkpoint: return "CHECKPOINT";
    }
    return "UNKNOWN";
}

Status BranchWal::append(WalRecordType type,
                         BranchId branch_id,
                         Epoch epoch,
                         const std::vector<uint8_t>& payload,
                         uint64_t* out_lsn) {
    if (storage_failed_) return Status::IoError;
    if (next_lsn_ == UINT64_MAX) return Status::QuotaExceeded;
    const auto raw_type = static_cast<uint16_t>(type);
    if (!is_valid_record_type(raw_type)) {
        return Status::InvalidArgument;
    }
    if (payload.size() > kMaxFramePayloadBytes) {
        return Status::InvalidArgument;
    }

    const uint64_t lsn = next_lsn_;
    const auto payload_len = static_cast<uint32_t>(payload.size());
    const size_t total_len = kWalHeaderSize + payload.size() + kWalTrailerSize;

    std::vector<uint8_t> record_buf(total_len);
    write_le32(record_buf.data() + 0u, kWalMagic);
    write_le16(record_buf.data() + 4u, kWalVersion);
    write_le16(record_buf.data() + 6u, raw_type);
    write_le64(record_buf.data() + 8u, lsn);
    write_le64(record_buf.data() + 16u, branch_id);
    write_le64(record_buf.data() + 24u, epoch);
    write_le32(record_buf.data() + 32u, payload_len);

    if (!payload.empty()) {
        std::memcpy(record_buf.data() + kWalHeaderSize, payload.data(), payload.size());
    }

    const uint32_t checksum = crc32c(record_buf.data(), kWalHeaderSize + payload.size());
    write_le32(record_buf.data() + kWalHeaderSize + payload.size(), checksum);

    uint64_t write_offset = 0u;
    const Status st = rt_.disk_append(wal_path_, record_buf.data(), record_buf.size(), &write_offset);
    if (st != Status::Ok) {
        storage_failed_ = true;
        return st;
    }

    next_lsn_ = lsn + 1u;
    wal_valid_bytes_ = write_offset + static_cast<uint64_t>(record_buf.size());
    if (out_lsn != nullptr) {
        *out_lsn = lsn;
    }
    return Status::Ok;
}

Status BranchWal::flush() {
    if (storage_failed_) return Status::IoError;
    if (!rt_.disk_exists(wal_path_)) {
        if (wal_valid_bytes_ != 0u) {
            storage_failed_ = true;
            return Status::CorruptWal;
        }
        return Status::Ok;
    }
    const Status result = rt_.disk_fsync(wal_path_);
    if (result != Status::Ok) storage_failed_ = true;
    return result;
}

Status BranchWal::write_superblock(uint64_t durable_lsn,
                                   BranchId committed_branch,
                                   Epoch committed_epoch,
                                   uint64_t state_hash) {
    if (sb_generation_ == UINT64_MAX) return Status::QuotaExceeded;
    const Status wal_sync = flush();
    if (wal_sync != Status::Ok) return wal_sync;

    const uint64_t next_gen = sb_generation_ + 1u;
    Superblock sb{};
    sb.magic = kSuperblockMagic;
    sb.version = kSuperblockVersion;
    sb.generation = next_gen;
    sb.durable_lsn = durable_lsn;
    sb.committed_branch_id = committed_branch;
    sb.committed_epoch = committed_epoch;
    sb.state_hash = state_hash;
    sb.wal_valid_bytes = wal_valid_bytes_;

    const auto sector = encode_superblock(sb);
    // Slot A (offset 0) stores even generations; Slot B (offset 512) stores odd generations.
    const uint64_t slot_offset = (next_gen % 2u == 0u)
                                     ? kSuperblockSlotAOffset
                                     : kSuperblockSlotBOffset;

    const Status wr = rt_.disk_write(sb_path_, slot_offset, sector.data(), sector.size());
    if (wr != Status::Ok) {
        storage_failed_ = true;
        return wr;
    }

    const Status sync = rt_.disk_fsync(sb_path_);
    if (sync != Status::Ok) {
        storage_failed_ = true;
        return sync;
    }

    sb_generation_ = next_gen;
    active_sb_ = sb;
    return Status::Ok;
}

RecoveryReport BranchWal::recover(RecoveryMode mode) {
    RecoveryReport report{};
    // A failed scan is not a writable state. Clear this only after the complete
    // prefix (and any trailing repair) has been validated successfully.
    storage_failed_ = true;
    const bool worker = mode == RecoveryMode::WorkerFullHistory;

    // 1. Validate dual-superblock slots and select highest valid generation.
    if (rt_.disk_exists(sb_path_)) {
        std::vector<uint8_t> sb_data;
        const Status rd = rt_.disk_read_all(sb_path_, sb_data);
        if (rd != Status::Ok) {
            report.status = rd;
            return report;
        }

        Superblock sb_a{};
        Superblock sb_b{};
        const SlotStatus st_a = decode_superblock_slot(sb_data, static_cast<size_t>(kSuperblockSlotAOffset), sb_a);
        const SlotStatus st_b = decode_superblock_slot(sb_data, static_cast<size_t>(kSuperblockSlotBOffset), sb_b);

        if (st_a == SlotStatus::Valid && st_b == SlotStatus::Valid) {
            report.active_sb = (sb_a.generation >= sb_b.generation) ? sb_a : sb_b;
            report.superblock_fallback_used = false;
        } else if (st_a == SlotStatus::Valid) {
            report.active_sb = sb_a;
            report.superblock_fallback_used = (st_b == SlotStatus::Corrupt);
        } else if (st_b == SlotStatus::Valid) {
            report.active_sb = sb_b;
            report.superblock_fallback_used = (st_a == SlotStatus::Corrupt);
        } else if (worker || st_a == SlotStatus::Corrupt || st_b == SlotStatus::Corrupt) {
            report.status = Status::CorruptWal;
            return report;
        }
    }

    const auto& selected = report.active_sb;
    if (worker && ((selected.durable_lsn == 0u) != (selected.wal_valid_bytes == 0u) ||
                   selected.generation == UINT64_MAX ||
                   (selected.durable_lsn != 0u && !rt_.disk_exists(wal_path_)))) {
        report.status = Status::CorruptWal;
        return report;
    }

    // 2. Sequentially scan WAL records, stopping at the first truncated or CRC-invalid record.
    size_t valid_offset = 0u;
    if (rt_.disk_exists(wal_path_)) {
        std::vector<uint8_t> wal_data;
        const Status rd = rt_.disk_read_all(wal_path_, wal_data);
        if (rd != Status::Ok) {
            report.status = rd;
            return report;
        }

        if (worker && wal_data.size() < selected.wal_valid_bytes) {
            report.status = Status::CorruptWal;
            return report;
        }

        while (valid_offset < wal_data.size()) {
            const size_t remaining = wal_data.size() - valid_offset;
            if (remaining < kWalHeaderSize + kWalTrailerSize) {
                report.corrupt_records_discarded += 1u;
                break;
            }

            const uint8_t* ptr = wal_data.data() + valid_offset;
            const uint32_t magic = read_le32(ptr + 0u);
            const uint16_t version = read_le16(ptr + 4u);
            const uint16_t raw_type = read_le16(ptr + 6u);
            const uint64_t lsn = read_le64(ptr + 8u);
            const uint64_t branch_id = read_le64(ptr + 16u);
            const uint64_t epoch = read_le64(ptr + 24u);
            const uint32_t payload_len = read_le32(ptr + 32u);

            if (magic != kWalMagic ||
                version != kWalVersion ||
                !is_valid_record_type(raw_type) ||
                payload_len > kMaxFramePayloadBytes) {
                if (worker) {
                    report.status = Status::CorruptWal;
                    return report;
                }
                report.corrupt_records_discarded += 1u;
                break;
            }

            if (worker && lsn != report.valid_records.size() + 1u) {
                report.status = Status::CorruptWal;
                return report;
            }

            const uint64_t total_rec_len =
                static_cast<uint64_t>(kWalHeaderSize) +
                static_cast<uint64_t>(payload_len) +
                static_cast<uint64_t>(kWalTrailerSize);

            if (total_rec_len > static_cast<uint64_t>(remaining)) {
                report.corrupt_records_discarded += 1u;
                break;
            }

            const size_t crc_offset = kWalHeaderSize + static_cast<size_t>(payload_len);
            const uint32_t computed_crc = crc32c(ptr, crc_offset);
            const uint32_t stored_crc = read_le32(ptr + crc_offset);
            if (computed_crc != stored_crc) {
                if (worker) {
                    report.status = Status::CorruptWal;
                    return report;
                }
                report.corrupt_records_discarded += 1u;
                break;
            }

            WalRecord rec{};
            rec.type = static_cast<WalRecordType>(raw_type);
            rec.lsn = lsn;
            rec.branch_id = branch_id;
            rec.epoch = epoch;
            if (payload_len > 0u) {
                rec.payload.assign(ptr + kWalHeaderSize, ptr + crc_offset);
            }
            report.valid_records.push_back(std::move(rec));
            valid_offset += static_cast<size_t>(total_rec_len);
            if (worker && lsn == selected.durable_lsn && valid_offset != selected.wal_valid_bytes) {
                report.status = Status::CorruptWal;
                return report;
            }
        }

        // A worker may repair a short trailing write only after validating the
        // complete sealed prefix. Never truncate bytes promised by a superblock.
        if (worker && (report.valid_records.size() < selected.durable_lsn ||
                       valid_offset < selected.wal_valid_bytes)) {
            report.status = Status::CorruptWal;
            return report;
        }
        if (valid_offset < wal_data.size()) {
            report.truncated_bytes = static_cast<uint64_t>(wal_data.size() - valid_offset);
            const Status tr = rt_.disk_truncate(wal_path_, static_cast<uint64_t>(valid_offset));
            if (tr != Status::Ok) {
                report.status = tr;
                return report;
            }
            const Status sync = rt_.disk_fsync(wal_path_);
            if (sync != Status::Ok) {
                report.status = sync;
                return report;
            }
        }
    }

    active_sb_ = selected;
    sb_generation_ = selected.generation;
    wal_valid_bytes_ = static_cast<uint64_t>(valid_offset);

    uint64_t max_lsn = report.active_sb.durable_lsn;
    for (const auto& rec : report.valid_records) {
        if (rec.lsn > max_lsn) {
            max_lsn = rec.lsn;
        }
    }
    next_lsn_ = max_lsn + 1u;

    storage_failed_ = false;
    report.status = Status::Ok;
    return report;
}

} // namespace verifork
