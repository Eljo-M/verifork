#pragma once

#include "verifork/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace verifork::wire {

constexpr size_t kFrameHeaderSize = sizeof(FrameHeader); // 24 bytes
constexpr size_t kFrameTrailerSize = 4u;                 // 4-byte CRC32C
constexpr size_t kMinFrameSize = kFrameHeaderSize + kFrameTrailerSize;

class ByteWriter {
public:
    explicit ByteWriter(size_t reserve_bytes = 64u);

    void write_u8(uint8_t v);
    void write_bool(bool v);
    void write_u16(uint16_t v);
    void write_u32(uint32_t v);
    void write_u64(uint64_t v);
    void write_i64(int64_t v);

    bool write_raw(const uint8_t* data, size_t len);
    bool write_bytes(const uint8_t* data, size_t len);
    bool write_bytes(const std::vector<uint8_t>& data);
    bool write_string(const std::string& s);

    const std::vector<uint8_t>& bytes() const noexcept { return buf_; }
    std::vector<uint8_t> take() noexcept { return std::move(buf_); }
    size_t size() const noexcept { return buf_.size(); }
    void clear() noexcept { buf_.clear(); }

private:
    std::vector<uint8_t> buf_;
};

class ByteReader {
public:
    ByteReader(const uint8_t* data, size_t len) noexcept;
    explicit ByteReader(const std::vector<uint8_t>& buf) noexcept;

    size_t remaining() const noexcept { return len_ - pos_; }
    size_t offset() const noexcept { return pos_; }
    bool eof() const noexcept { return pos_ == len_; }

    bool read_u8(uint8_t& out) noexcept;
    bool read_bool(bool& out) noexcept;
    bool read_u16(uint16_t& out) noexcept;
    bool read_u32(uint32_t& out) noexcept;
    bool read_u64(uint64_t& out) noexcept;
    bool read_i64(int64_t& out) noexcept;

    bool read_raw(uint8_t* dst, size_t len) noexcept;
    bool read_bytes(std::vector<uint8_t>& out);
    bool read_string(std::string& out);

private:
    const uint8_t* data_ = nullptr;
    size_t len_ = 0u;
    size_t pos_ = 0u;
};

struct DecodedFrame {
    FrameHeader header{};
    std::vector<uint8_t> payload;
    uint32_t crc32c = 0u;
};

Status encode_frame(WireOpcode opcode,
                    uint16_t flags,
                    uint64_t request_id,
                    const std::vector<uint8_t>& payload,
                    std::vector<uint8_t>& out_raw);

Status decode_frame(const uint8_t* raw, size_t len, DecodedFrame& out);

Status write_frame_fd(int fd,
                      WireOpcode opcode,
                      uint16_t flags,
                      uint64_t request_id,
                      const std::vector<uint8_t>& payload);

Status read_frame_fd(int fd,
                     DecodedFrame& out,
                     std::vector<uint8_t>* out_raw = nullptr);

// Typed binary payload structs (exact little-endian wire layout).

struct BranchForkReq {
    BranchId parent_branch = kInvalidBranchId;
    uint64_t fork_group_id = 0u;
    Epoch fence_epoch = 0u;
};

struct BranchForkResp {
    Status status = Status::Ok;
    BranchId new_branch = kInvalidBranchId;
    uint64_t state_hash = 0u;
};

struct BranchCommitReq {
    uint64_t fork_group_id = 0u;
    BranchId winning_branch = kInvalidBranchId;
    Epoch fence_epoch = 0u;
};

struct StatusHashResp {
    Status status = Status::Ok;
    uint64_t state_hash = 0u;
    uint64_t detail_u64 = 0u;
};

struct BranchAbortReq {
    BranchId branch_id = kInvalidBranchId;
    Epoch fence_epoch = 0u;
};

struct KvPutReq {
    BranchId branch_id = kInvalidBranchId;
    CapId cap_id = 0u;
    Epoch fence_epoch = 0u;
    TaintMask control_taint = kTaintClean;
    TaintMask value_taint = kTaintClean;
    std::string key;
    std::string value;
};

struct KvGetReq {
    BranchId branch_id = kInvalidBranchId;
    CapId cap_id = 0u;
    Epoch fence_epoch = 0u;
    std::string key;
};

struct KvGetResp {
    Status status = Status::Ok;
    bool found = false;
    TaintMask taint = kTaintClean;
    std::string value;
};

struct VfsWriteReq {
    BranchId branch_id = kInvalidBranchId;
    CapId cap_id = 0u;
    Epoch fence_epoch = 0u;
    TaintMask control_taint = kTaintClean;
    TaintMask content_taint = kTaintClean;
    std::string path;
    std::string content;
};

struct VfsReadReq {
    BranchId branch_id = kInvalidBranchId;
    CapId cap_id = 0u;
    Epoch fence_epoch = 0u;
    std::string path;
};

struct VfsReadResp {
    Status status = Status::Ok;
    TaintMask taint = kTaintClean;
    std::string content;
};

struct EffectStageReq {
    WorkflowId workflow_id = 0u;
    BranchId branch_id = kInvalidBranchId;
    uint64_t step_seq = 0u;
    Epoch fence_epoch = 0u;
    CapId cap_id = 0u;
    EffectClass effect_class = EffectClass::Pure;
    TaintMask control_taint = kTaintClean;
    TaintMask payload_taint = kTaintClean;
    uint64_t cost_micro_units = 0u;
    std::string sink_name;
    std::string payload;
    std::string comp_payload;
};

struct EffectStageResp {
    Status status = Status::Ok;
    EffectId effect_id = 0u;
    EffectState effect_state = EffectState::Staged;
};

struct EffectOpReq {
    EffectId effect_id = 0u;
    Epoch fence_epoch = 0u;
    bool sink_observed = false;
};

struct CapDelegateReq {
    CapId parent_cap_id = 0u;
    BranchId child_branch = kInvalidBranchId;
    uint32_t perms = kPermNone;
    TaintMask max_sink_taint = kTaintClean;
    uint64_t budget = 0u;
    TimestampNs expires_at_ns = 0;
    Epoch fence_epoch = 0u;
    std::string path_prefix;
    std::string sink_prefix;
};

struct CapDelegateResp {
    Status status = Status::Ok;
    CapId child_cap_id = 0u;
    uint64_t mac_tag = 0u;
};

struct StatsResp {
    Status status = Status::Ok;
    uint64_t active_branches = 0u;
    uint64_t committed_branches = 0u;
    uint64_t aborted_branches = 0u;
    uint64_t staged_effects = 0u;
    uint64_t committed_effects = 0u;
    uint64_t blocked_duplicates = 0u;
    uint64_t taint_violations = 0u;
    uint64_t wal_lsn = 0u;
    uint64_t state_hash = 0u;
};

struct BatchReq {
    std::vector<std::pair<WireOpcode, std::vector<uint8_t>>> sub_requests;
};

struct BatchResp {
    Status status = Status::Ok;
    std::vector<std::vector<uint8_t>> sub_responses;
};

// Typed payload encode/decode functions (return false on bounds/validation error).

bool encode(const BranchForkReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BranchForkReq& out);
bool decode(const std::vector<uint8_t>& data, BranchForkReq& out);

bool encode(const BranchForkResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BranchForkResp& out);
bool decode(const std::vector<uint8_t>& data, BranchForkResp& out);

bool encode(const BranchCommitReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BranchCommitReq& out);
bool decode(const std::vector<uint8_t>& data, BranchCommitReq& out);

bool encode(const StatusHashResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, StatusHashResp& out);
bool decode(const std::vector<uint8_t>& data, StatusHashResp& out);

bool encode(const BranchAbortReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BranchAbortReq& out);
bool decode(const std::vector<uint8_t>& data, BranchAbortReq& out);

bool encode(const KvPutReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, KvPutReq& out);
bool decode(const std::vector<uint8_t>& data, KvPutReq& out);

bool encode(const KvGetReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, KvGetReq& out);
bool decode(const std::vector<uint8_t>& data, KvGetReq& out);

bool encode(const KvGetResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, KvGetResp& out);
bool decode(const std::vector<uint8_t>& data, KvGetResp& out);

bool encode(const VfsWriteReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, VfsWriteReq& out);
bool decode(const std::vector<uint8_t>& data, VfsWriteReq& out);

bool encode(const VfsReadReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, VfsReadReq& out);
bool decode(const std::vector<uint8_t>& data, VfsReadReq& out);

bool encode(const VfsReadResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, VfsReadResp& out);
bool decode(const std::vector<uint8_t>& data, VfsReadResp& out);

bool encode(const EffectStageReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, EffectStageReq& out);
bool decode(const std::vector<uint8_t>& data, EffectStageReq& out);

bool encode(const EffectStageResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, EffectStageResp& out);
bool decode(const std::vector<uint8_t>& data, EffectStageResp& out);

bool encode(const EffectOpReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, EffectOpReq& out);
bool decode(const std::vector<uint8_t>& data, EffectOpReq& out);

bool encode(const CapDelegateReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, CapDelegateReq& out);
bool decode(const std::vector<uint8_t>& data, CapDelegateReq& out);

bool encode(const CapDelegateResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, CapDelegateResp& out);
bool decode(const std::vector<uint8_t>& data, CapDelegateResp& out);

bool encode(const StatsResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, StatsResp& out);
bool decode(const std::vector<uint8_t>& data, StatsResp& out);

bool encode(const BatchReq& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BatchReq& out);
bool decode(const std::vector<uint8_t>& data, BatchReq& out);

bool encode(const BatchResp& msg, std::vector<uint8_t>& out);
bool decode(const uint8_t* data, size_t len, BatchResp& out);
bool decode(const std::vector<uint8_t>& data, BatchResp& out);

} // namespace verifork::wire
