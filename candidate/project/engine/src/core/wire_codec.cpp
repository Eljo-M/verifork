#include "verifork/wire_codec.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <sys/uio.h>
#include <unistd.h>

namespace verifork::wire {

namespace {

constexpr uint16_t kMaxStatusValue = static_cast<uint16_t>(Status::Revoked);
constexpr uint8_t kMaxEffectClassValue = static_cast<uint8_t>(EffectClass::Irreversible);
constexpr uint8_t kMaxEffectStateValue = static_cast<uint8_t>(EffectState::Aborted);

inline bool decode_status(ByteReader& r, Status& out) noexcept {
    uint16_t raw = 0u;
    if (!r.read_u16(raw) || raw > kMaxStatusValue) {
        return false;
    }
    out = static_cast<Status>(raw);
    return true;
}

inline void serialize_header(uint8_t* dst,
                             WireOpcode opcode,
                             uint16_t flags,
                             uint64_t request_id,
                             uint32_t payload_len) noexcept {
    write_le32(dst + 0, kWireMagic);
    write_le16(dst + 4, kWireVersion);
    write_le16(dst + 6, flags);
    write_le16(dst + 8, static_cast<uint16_t>(opcode));
    write_le16(dst + 10, 0u);
    write_le32(dst + 12, payload_len);
    write_le64(dst + 16, request_id);
}

inline FrameHeader parse_header(const uint8_t* src) noexcept {
    FrameHeader h{};
    h.magic = read_le32(src + 0);
    h.version = read_le16(src + 4);
    h.flags = read_le16(src + 6);
    h.opcode = read_le16(src + 8);
    h.reserved = read_le16(src + 10);
    h.payload_len = read_le32(src + 12);
    h.request_id = read_le64(src + 16);
    return h;
}

Status read_exact_fd(int fd, uint8_t* dst, size_t len) noexcept {
    size_t offset = 0u;
    while (offset < len) {
        const ssize_t n = ::read(fd, dst + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Status::IoError;
        }
        if (n == 0) {
            return Status::IoError;
        }
        offset += static_cast<size_t>(n);
    }
    return Status::Ok;
}

} // namespace

// ---------------------------------------------------------------------------
// ByteWriter
// ---------------------------------------------------------------------------

ByteWriter::ByteWriter(size_t reserve_bytes) {
    if (reserve_bytes > 0u) {
        buf_.reserve(reserve_bytes);
    }
}

void ByteWriter::write_u8(uint8_t v) {
    buf_.push_back(v);
}

void ByteWriter::write_bool(bool v) {
    buf_.push_back(v ? uint8_t{1u} : uint8_t{0u});
}

void ByteWriter::write_u16(uint16_t v) {
    const size_t pos = buf_.size();
    buf_.resize(pos + 2u);
    write_le16(buf_.data() + pos, v);
}

void ByteWriter::write_u32(uint32_t v) {
    const size_t pos = buf_.size();
    buf_.resize(pos + 4u);
    write_le32(buf_.data() + pos, v);
}

void ByteWriter::write_u64(uint64_t v) {
    const size_t pos = buf_.size();
    buf_.resize(pos + 8u);
    write_le64(buf_.data() + pos, v);
}

void ByteWriter::write_i64(int64_t v) {
    write_u64(static_cast<uint64_t>(v));
}

bool ByteWriter::write_raw(const uint8_t* data, size_t len) {
    if (len == 0u) {
        return true;
    }
    if (data == nullptr) {
        return false;
    }
    if (len > kMaxFramePayloadBytes || buf_.size() > kMaxFramePayloadBytes - len) {
        return false;
    }
    const size_t pos = buf_.size();
    buf_.resize(pos + len);
    std::memcpy(buf_.data() + pos, data, len);
    return true;
}

bool ByteWriter::write_bytes(const uint8_t* data, size_t len) {
    if (len > kMaxFramePayloadBytes || (len > 0u && data == nullptr)) {
        return false;
    }
    if (buf_.size() > kMaxFramePayloadBytes - 4u - len) {
        return false;
    }
    write_u32(static_cast<uint32_t>(len));
    return write_raw(data, len);
}

bool ByteWriter::write_bytes(const std::vector<uint8_t>& data) {
    return write_bytes(data.data(), data.size());
}

bool ByteWriter::write_string(const std::string& s) {
    return write_bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

// ---------------------------------------------------------------------------
// ByteReader
// ---------------------------------------------------------------------------

ByteReader::ByteReader(const uint8_t* data, size_t len) noexcept
    : data_(data), len_(data != nullptr ? len : 0u), pos_(0u) {}

ByteReader::ByteReader(const std::vector<uint8_t>& buf) noexcept
    : data_(buf.data()), len_(buf.size()), pos_(0u) {}

bool ByteReader::read_u8(uint8_t& out) noexcept {
    if (remaining() < 1u) {
        return false;
    }
    out = data_[pos_];
    pos_ += 1u;
    return true;
}

bool ByteReader::read_bool(bool& out) noexcept {
    uint8_t v = 0u;
    if (!read_u8(v) || v > 1u) {
        return false;
    }
    out = (v == 1u);
    return true;
}

bool ByteReader::read_u16(uint16_t& out) noexcept {
    if (remaining() < 2u) {
        return false;
    }
    out = read_le16(data_ + pos_);
    pos_ += 2u;
    return true;
}

bool ByteReader::read_u32(uint32_t& out) noexcept {
    if (remaining() < 4u) {
        return false;
    }
    out = read_le32(data_ + pos_);
    pos_ += 4u;
    return true;
}

bool ByteReader::read_u64(uint64_t& out) noexcept {
    if (remaining() < 8u) {
        return false;
    }
    out = read_le64(data_ + pos_);
    pos_ += 8u;
    return true;
}

bool ByteReader::read_i64(int64_t& out) noexcept {
    uint64_t v = 0u;
    if (!read_u64(v)) {
        return false;
    }
    out = static_cast<int64_t>(v);
    return true;
}

bool ByteReader::read_raw(uint8_t* dst, size_t len) noexcept {
    if (len > remaining()) {
        return false;
    }
    if (len > 0u) {
        if (dst == nullptr) {
            return false;
        }
        std::memcpy(dst, data_ + pos_, len);
        pos_ += len;
    }
    return true;
}

bool ByteReader::read_bytes(std::vector<uint8_t>& out) {
    uint32_t n = 0u;
    if (!read_u32(n)) {
        return false;
    }
    if (n > kMaxFramePayloadBytes || static_cast<size_t>(n) > remaining()) {
        return false;
    }
    out.resize(n);
    if (n > 0u) {
        std::memcpy(out.data(), data_ + pos_, n);
        pos_ += n;
    }
    return true;
}

bool ByteReader::read_string(std::string& out) {
    uint32_t n = 0u;
    if (!read_u32(n)) {
        return false;
    }
    if (n > kMaxFramePayloadBytes || static_cast<size_t>(n) > remaining()) {
        return false;
    }
    out.assign(reinterpret_cast<const char*>(data_ + pos_), n);
    pos_ += n;
    return true;
}

// ---------------------------------------------------------------------------
// Frame Encoding, Decoding & POSIX fd Transport
// ---------------------------------------------------------------------------

Status encode_frame(WireOpcode opcode,
                    uint16_t flags,
                    uint64_t request_id,
                    const std::vector<uint8_t>& payload,
                    std::vector<uint8_t>& out_raw) {
    if (payload.size() > kMaxFramePayloadBytes) {
        return Status::InvalidArgument;
    }
    const size_t total = kFrameHeaderSize + payload.size() + kFrameTrailerSize;
    out_raw.resize(total);
    serialize_header(out_raw.data(), opcode, flags, request_id,
                     static_cast<uint32_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(out_raw.data() + kFrameHeaderSize, payload.data(), payload.size());
    }
    const uint32_t checksum = crc32c(out_raw.data(), kFrameHeaderSize + payload.size());
    write_le32(out_raw.data() + kFrameHeaderSize + payload.size(), checksum);
    return Status::Ok;
}

Status decode_frame(const uint8_t* raw, size_t len, DecodedFrame& out) {
    if (raw == nullptr || len < kMinFrameSize) {
        return Status::InvalidArgument;
    }
    const FrameHeader h = parse_header(raw);
    if (h.magic != kWireMagic) {
        return Status::InvalidArgument;
    }
    if (h.version != kWireVersion) {
        return Status::InvalidArgument;
    }
    if (h.payload_len > kMaxFramePayloadBytes) {
        return Status::InvalidArgument;
    }
    const size_t expected_len =
        kFrameHeaderSize + static_cast<size_t>(h.payload_len) + kFrameTrailerSize;
    if (len != expected_len) {
        return Status::InvalidArgument;
    }

    const size_t body_end = kFrameHeaderSize + static_cast<size_t>(h.payload_len);
    const uint32_t got_crc = read_le32(raw + body_end);
    const uint32_t want_crc = crc32c(raw, body_end);
    if (got_crc != want_crc) {
        return Status::ChecksumMismatch;
    }

    out.header = h;
    out.payload.resize(h.payload_len);
    if (h.payload_len > 0u) {
        std::memcpy(out.payload.data(), raw + kFrameHeaderSize, h.payload_len);
    }
    out.crc32c = got_crc;
    return Status::Ok;
}

Status write_frame_fd(int fd,
                      WireOpcode opcode,
                      uint16_t flags,
                      uint64_t request_id,
                      const std::vector<uint8_t>& payload) {
    if (fd < 0 || payload.size() > kMaxFramePayloadBytes) {
        return Status::InvalidArgument;
    }

    std::array<uint8_t, kFrameHeaderSize> hdr_buf{};
    serialize_header(hdr_buf.data(), opcode, flags, request_id,
                     static_cast<uint32_t>(payload.size()));

    uint32_t checksum = crc32c_update(0u, hdr_buf.data(), hdr_buf.size());
    if (!payload.empty()) {
        checksum = crc32c_update(checksum, payload.data(), payload.size());
    }
    std::array<uint8_t, kFrameTrailerSize> crc_buf{};
    write_le32(crc_buf.data(), checksum);

    struct iovec iov[3]{};
    iov[0].iov_base = hdr_buf.data();
    iov[0].iov_len = hdr_buf.size();
    iov[1].iov_base = payload.empty()
                          ? nullptr
                          : const_cast<uint8_t*>(payload.data());
    iov[1].iov_len = payload.size();
    iov[2].iov_base = crc_buf.data();
    iov[2].iov_len = crc_buf.size();

    int idx = 0;
    constexpr int kIovCount = 3;
    while (idx < kIovCount) {
        while (idx < kIovCount && iov[idx].iov_len == 0u) {
            ++idx;
        }
        if (idx >= kIovCount) {
            break;
        }
        const ssize_t n = ::writev(fd, &iov[idx], kIovCount - idx);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Status::IoError;
        }
        if (n == 0) {
            return Status::IoError;
        }
        size_t written = static_cast<size_t>(n);
        while (written > 0u && idx < kIovCount) {
            if (written >= iov[idx].iov_len) {
                written -= iov[idx].iov_len;
                iov[idx].iov_len = 0u;
                ++idx;
            } else {
                iov[idx].iov_base = static_cast<uint8_t*>(iov[idx].iov_base) + written;
                iov[idx].iov_len -= written;
                written = 0u;
            }
        }
    }
    return Status::Ok;
}

Status read_frame_fd(int fd, DecodedFrame& out, std::vector<uint8_t>* out_raw) {
    if (fd < 0) {
        return Status::InvalidArgument;
    }

    std::array<uint8_t, kFrameHeaderSize> hdr_buf{};
    const Status hdr_st = read_exact_fd(fd, hdr_buf.data(), hdr_buf.size());
    if (hdr_st != Status::Ok) {
        return hdr_st;
    }

    const FrameHeader h = parse_header(hdr_buf.data());
    if (h.magic != kWireMagic || h.version != kWireVersion ||
        h.payload_len > kMaxFramePayloadBytes) {
        return Status::InvalidArgument;
    }

    const size_t remaining_bytes =
        static_cast<size_t>(h.payload_len) + kFrameTrailerSize;
    std::vector<uint8_t> raw(kFrameHeaderSize + remaining_bytes);
    std::memcpy(raw.data(), hdr_buf.data(), kFrameHeaderSize);

    const Status body_st = read_exact_fd(fd, raw.data() + kFrameHeaderSize, remaining_bytes);
    if (body_st != Status::Ok) {
        return body_st;
    }

    const Status dec_st = decode_frame(raw.data(), raw.size(), out);
    if (out_raw != nullptr) {
        *out_raw = std::move(raw);
    }
    return dec_st;
}

// ---------------------------------------------------------------------------
// Typed Payload Codecs
// ---------------------------------------------------------------------------

bool encode(const BranchForkReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(24u);
    w.write_u64(msg.parent_branch);
    w.write_u64(msg.fork_group_id);
    w.write_u64(msg.fence_epoch);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BranchForkReq& out) {
    ByteReader r(data, len);
    BranchForkReq tmp{};
    if (!r.read_u64(tmp.parent_branch) ||
        !r.read_u64(tmp.fork_group_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, BranchForkReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const BranchForkResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(18u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u64(msg.new_branch);
    w.write_u64(msg.state_hash);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BranchForkResp& out) {
    ByteReader r(data, len);
    BranchForkResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_u64(tmp.new_branch) ||
        !r.read_u64(tmp.state_hash) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, BranchForkResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const BranchCommitReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(24u);
    w.write_u64(msg.fork_group_id);
    w.write_u64(msg.winning_branch);
    w.write_u64(msg.fence_epoch);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BranchCommitReq& out) {
    ByteReader r(data, len);
    BranchCommitReq tmp{};
    if (!r.read_u64(tmp.fork_group_id) ||
        !r.read_u64(tmp.winning_branch) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, BranchCommitReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const StatusHashResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(18u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u64(msg.state_hash);
    w.write_u64(msg.detail_u64);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, StatusHashResp& out) {
    ByteReader r(data, len);
    StatusHashResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_u64(tmp.state_hash) ||
        !r.read_u64(tmp.detail_u64) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, StatusHashResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const BranchAbortReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(16u);
    w.write_u64(msg.branch_id);
    w.write_u64(msg.fence_epoch);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BranchAbortReq& out) {
    ByteReader r(data, len);
    BranchAbortReq tmp{};
    if (!r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, BranchAbortReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const KvPutReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(40u + msg.key.size() + msg.value.size());
    w.write_u64(msg.branch_id);
    w.write_u64(msg.cap_id);
    w.write_u64(msg.fence_epoch);
    w.write_u32(msg.control_taint);
    w.write_u32(msg.value_taint);
    if (!w.write_string(msg.key) || !w.write_string(msg.value)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, KvPutReq& out) {
    ByteReader r(data, len);
    KvPutReq tmp{};
    if (!r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.cap_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_u32(tmp.control_taint) ||
        !r.read_u32(tmp.value_taint) ||
        !r.read_string(tmp.key) ||
        !r.read_string(tmp.value) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, KvPutReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const KvGetReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(28u + msg.key.size());
    w.write_u64(msg.branch_id);
    w.write_u64(msg.cap_id);
    w.write_u64(msg.fence_epoch);
    if (!w.write_string(msg.key)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, KvGetReq& out) {
    ByteReader r(data, len);
    KvGetReq tmp{};
    if (!r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.cap_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_string(tmp.key) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, KvGetReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const KvGetResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(11u + msg.value.size());
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_bool(msg.found);
    w.write_u32(msg.taint);
    if (!w.write_string(msg.value)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, KvGetResp& out) {
    ByteReader r(data, len);
    KvGetResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_bool(tmp.found) ||
        !r.read_u32(tmp.taint) ||
        !r.read_string(tmp.value) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, KvGetResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const VfsWriteReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(40u + msg.path.size() + msg.content.size());
    w.write_u64(msg.branch_id);
    w.write_u64(msg.cap_id);
    w.write_u64(msg.fence_epoch);
    w.write_u32(msg.control_taint);
    w.write_u32(msg.content_taint);
    if (!w.write_string(msg.path) || !w.write_string(msg.content)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, VfsWriteReq& out) {
    ByteReader r(data, len);
    VfsWriteReq tmp{};
    if (!r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.cap_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_u32(tmp.control_taint) ||
        !r.read_u32(tmp.content_taint) ||
        !r.read_string(tmp.path) ||
        !r.read_string(tmp.content) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, VfsWriteReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const VfsReadReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(28u + msg.path.size());
    w.write_u64(msg.branch_id);
    w.write_u64(msg.cap_id);
    w.write_u64(msg.fence_epoch);
    if (!w.write_string(msg.path)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, VfsReadReq& out) {
    ByteReader r(data, len);
    VfsReadReq tmp{};
    if (!r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.cap_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_string(tmp.path) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, VfsReadReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const VfsReadResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(10u + msg.content.size());
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u32(msg.taint);
    if (!w.write_string(msg.content)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, VfsReadResp& out) {
    ByteReader r(data, len);
    VfsReadResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_u32(tmp.taint) ||
        !r.read_string(tmp.content) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, VfsReadResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const EffectStageReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(69u + msg.sink_name.size() + msg.payload.size() + msg.comp_payload.size());
    w.write_u64(msg.workflow_id);
    w.write_u64(msg.branch_id);
    w.write_u64(msg.step_seq);
    w.write_u64(msg.fence_epoch);
    w.write_u64(msg.cap_id);
    w.write_u8(static_cast<uint8_t>(msg.effect_class));
    w.write_u32(msg.control_taint);
    w.write_u32(msg.payload_taint);
    w.write_u64(msg.cost_micro_units);
    if (!w.write_string(msg.sink_name) ||
        !w.write_string(msg.payload) ||
        !w.write_string(msg.comp_payload)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, EffectStageReq& out) {
    ByteReader r(data, len);
    EffectStageReq tmp{};
    uint8_t eff_class = 0u;
    if (!r.read_u64(tmp.workflow_id) ||
        !r.read_u64(tmp.branch_id) ||
        !r.read_u64(tmp.step_seq) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_u64(tmp.cap_id) ||
        !r.read_u8(eff_class) ||
        eff_class > kMaxEffectClassValue ||
        !r.read_u32(tmp.control_taint) ||
        !r.read_u32(tmp.payload_taint) ||
        !r.read_u64(tmp.cost_micro_units) ||
        !r.read_string(tmp.sink_name) ||
        !r.read_string(tmp.payload) ||
        !r.read_string(tmp.comp_payload) ||
        !r.eof()) {
        return false;
    }
    tmp.effect_class = static_cast<EffectClass>(eff_class);
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, EffectStageReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const EffectStageResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(11u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u64(msg.effect_id);
    w.write_u8(static_cast<uint8_t>(msg.effect_state));
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, EffectStageResp& out) {
    ByteReader r(data, len);
    EffectStageResp tmp{};
    uint8_t eff_state = 0u;
    if (!decode_status(r, tmp.status) ||
        !r.read_u64(tmp.effect_id) ||
        !r.read_u8(eff_state) ||
        eff_state > kMaxEffectStateValue ||
        !r.eof()) {
        return false;
    }
    tmp.effect_state = static_cast<EffectState>(eff_state);
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, EffectStageResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const EffectOpReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(17u);
    w.write_u64(msg.effect_id);
    w.write_u64(msg.fence_epoch);
    w.write_bool(msg.sink_observed);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, EffectOpReq& out) {
    ByteReader r(data, len);
    EffectOpReq tmp{};
    if (!r.read_u64(tmp.effect_id) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_bool(tmp.sink_observed) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, EffectOpReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const CapDelegateReq& msg, std::vector<uint8_t>& out) {
    ByteWriter w(56u + msg.path_prefix.size() + msg.sink_prefix.size());
    w.write_u64(msg.parent_cap_id);
    w.write_u64(msg.child_branch);
    w.write_u32(msg.perms);
    w.write_u32(msg.max_sink_taint);
    w.write_u64(msg.budget);
    w.write_i64(msg.expires_at_ns);
    w.write_u64(msg.fence_epoch);
    if (!w.write_string(msg.path_prefix) || !w.write_string(msg.sink_prefix)) {
        return false;
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, CapDelegateReq& out) {
    ByteReader r(data, len);
    CapDelegateReq tmp{};
    if (!r.read_u64(tmp.parent_cap_id) ||
        !r.read_u64(tmp.child_branch) ||
        !r.read_u32(tmp.perms) ||
        !r.read_u32(tmp.max_sink_taint) ||
        !r.read_u64(tmp.budget) ||
        !r.read_i64(tmp.expires_at_ns) ||
        !r.read_u64(tmp.fence_epoch) ||
        !r.read_string(tmp.path_prefix) ||
        !r.read_string(tmp.sink_prefix) ||
        !r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, CapDelegateReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const CapDelegateResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(18u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u64(msg.child_cap_id);
    w.write_u64(msg.mac_tag);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, CapDelegateResp& out) {
    ByteReader r(data, len);
    CapDelegateResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_u64(tmp.child_cap_id) ||
        !r.read_u64(tmp.mac_tag) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, CapDelegateResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const StatsResp& msg, std::vector<uint8_t>& out) {
    ByteWriter w(74u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u64(msg.active_branches);
    w.write_u64(msg.committed_branches);
    w.write_u64(msg.aborted_branches);
    w.write_u64(msg.staged_effects);
    w.write_u64(msg.committed_effects);
    w.write_u64(msg.blocked_duplicates);
    w.write_u64(msg.taint_violations);
    w.write_u64(msg.wal_lsn);
    w.write_u64(msg.state_hash);
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, StatsResp& out) {
    ByteReader r(data, len);
    StatsResp tmp{};
    if (!decode_status(r, tmp.status) ||
        !r.read_u64(tmp.active_branches) ||
        !r.read_u64(tmp.committed_branches) ||
        !r.read_u64(tmp.aborted_branches) ||
        !r.read_u64(tmp.staged_effects) ||
        !r.read_u64(tmp.committed_effects) ||
        !r.read_u64(tmp.blocked_duplicates) ||
        !r.read_u64(tmp.taint_violations) ||
        !r.read_u64(tmp.wal_lsn) ||
        !r.read_u64(tmp.state_hash) ||
        !r.eof()) {
        return false;
    }
    out = tmp;
    return true;
}

bool decode(const std::vector<uint8_t>& data, StatsResp& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const BatchReq& msg, std::vector<uint8_t>& out) {
    if (msg.sub_requests.size() > std::numeric_limits<uint32_t>::max()) {
        return false;
    }
    ByteWriter w(64u);
    w.write_u32(static_cast<uint32_t>(msg.sub_requests.size()));
    for (const auto& entry : msg.sub_requests) {
        if (w.size() + 2u > kMaxFramePayloadBytes) {
            return false;
        }
        w.write_u16(static_cast<uint16_t>(entry.first));
        if (!w.write_bytes(entry.second)) {
            return false;
        }
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BatchReq& out) {
    ByteReader r(data, len);
    uint32_t count = 0u;
    if (!r.read_u32(count)) {
        return false;
    }
    // Each sub-request consumes at least 6 bytes (u16 opcode + u32 len).
    if (static_cast<size_t>(count) > r.remaining() / 6u) {
        return false;
    }
    BatchReq tmp{};
    tmp.sub_requests.reserve(count);
    for (uint32_t i = 0u; i < count; ++i) {
        uint16_t raw_op = 0u;
        std::vector<uint8_t> sub_payload;
        if (!r.read_u16(raw_op) || !r.read_bytes(sub_payload)) {
            return false;
        }
        tmp.sub_requests.emplace_back(static_cast<WireOpcode>(raw_op),
                                      std::move(sub_payload));
    }
    if (!r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, BatchReq& out) {
    return decode(data.data(), data.size(), out);
}

bool encode(const BatchResp& msg, std::vector<uint8_t>& out) {
    if (msg.sub_responses.size() > std::numeric_limits<uint32_t>::max()) {
        return false;
    }
    ByteWriter w(64u);
    w.write_u16(static_cast<uint16_t>(msg.status));
    w.write_u32(static_cast<uint32_t>(msg.sub_responses.size()));
    for (const auto& sub : msg.sub_responses) {
        if (!w.write_bytes(sub)) {
            return false;
        }
    }
    out = w.take();
    return true;
}

bool decode(const uint8_t* data, size_t len, BatchResp& out) {
    ByteReader r(data, len);
    BatchResp tmp{};
    uint32_t count = 0u;
    if (!decode_status(r, tmp.status) || !r.read_u32(count)) {
        return false;
    }
    // Each sub-response consumes at least 4 bytes (u32 len).
    if (static_cast<size_t>(count) > r.remaining() / 4u) {
        return false;
    }
    tmp.sub_responses.reserve(count);
    for (uint32_t i = 0u; i < count; ++i) {
        std::vector<uint8_t> sub_payload;
        if (!r.read_bytes(sub_payload)) {
            return false;
        }
        tmp.sub_responses.push_back(std::move(sub_payload));
    }
    if (!r.eof()) {
        return false;
    }
    out = std::move(tmp);
    return true;
}

bool decode(const std::vector<uint8_t>& data, BatchResp& out) {
    return decode(data.data(), data.size(), out);
}

} // namespace verifork::wire
