#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace verifork {

using BranchId = uint64_t;
using WorkflowId = uint64_t;
using EffectId = uint64_t;
using Epoch = uint64_t;
using CapId = uint64_t;
using NodeId = uint32_t;
using Tick = uint64_t;
using TimestampNs = int64_t;

constexpr BranchId kInvalidBranchId = 0;
constexpr BranchId kRootBranchId = 1;
constexpr uint32_t kWireMagic = 0x56464B31u; // "VFK1"
constexpr uint16_t kWireVersion = 1u;
constexpr uint32_t kMaxFramePayloadBytes = 16u * 1024u * 1024u; // 16 MiB DoS guard
constexpr uint32_t kWalSectorSize = 512u;
constexpr uint32_t kWalMagic = 0x5646574Cu; // "VFWL"
constexpr uint32_t kSuperblockMagic = 0x56465342u; // "VFSB"

enum class Status : uint16_t {
    Ok = 0,
    InvalidArgument = 1,
    NotFound = 2,
    AlreadyExists = 3,
    BranchNotActive = 4,
    BranchConflict = 5,
    CapabilityDenied = 6,
    TaintViolation = 7,
    BudgetExceeded = 8,
    FencedStaleEpoch = 9,
    EffectDuplicateBlocked = 10,
    EffectNeedsEvidence = 11,
    EffectQuarantined = 12,
    ChecksumMismatch = 13,
    CorruptWal = 14,
    IoError = 15,
    InternalError = 16,
    QuotaExceeded = 17,
    Revoked = 18
};

inline const char* status_name(Status s) noexcept {
    switch (s) {
        case Status::Ok: return "OK";
        case Status::InvalidArgument: return "INVALID_ARGUMENT";
        case Status::NotFound: return "NOT_FOUND";
        case Status::AlreadyExists: return "ALREADY_EXISTS";
        case Status::BranchNotActive: return "BRANCH_NOT_ACTIVE";
        case Status::BranchConflict: return "BRANCH_CONFLICT";
        case Status::CapabilityDenied: return "CAPABILITY_DENIED";
        case Status::TaintViolation: return "TAINT_VIOLATION";
        case Status::BudgetExceeded: return "BUDGET_EXCEEDED";
        case Status::FencedStaleEpoch: return "FENCED_STALE_EPOCH";
        case Status::EffectDuplicateBlocked: return "EFFECT_DUPLICATE_BLOCKED";
        case Status::EffectNeedsEvidence: return "EFFECT_NEEDS_EVIDENCE";
        case Status::EffectQuarantined: return "EFFECT_QUARANTINED";
        case Status::ChecksumMismatch: return "CHECKSUM_MISMATCH";
        case Status::CorruptWal: return "CORRUPT_WAL";
        case Status::IoError: return "IO_ERROR";
        case Status::InternalError: return "INTERNAL_ERROR";
        case Status::QuotaExceeded: return "QUOTA_EXCEEDED";
        case Status::Revoked: return "REVOKED";
    }
    return "UNKNOWN";
}

enum class BranchState : uint8_t {
    Active = 0,
    Committed = 1,
    Aborted = 2,
    Compensated = 3
};

enum class EffectClass : uint8_t {
    Pure = 0,
    Idempotent = 1,
    Compensatable = 2,
    Irreversible = 3
};

enum class EffectState : uint8_t {
    Staged = 0,
    InFlight = 1,
    Committed = 2,
    AmbiguousNeedsEvidence = 3,
    Compensated = 4,
    Aborted = 5
};

// Dual-channel Information Flow Control (IFC) security lattice (L, <=, join).
// Join is bitwise OR; order a <= b iff (a & ~b) == 0.
enum TaintBits : uint32_t {
    kTaintClean = 0x00000000u,
    kTaintUntrustedTool = 0x00000001u,
    kTaintExternalWeb = 0x00000002u,
    kTaintUserPrompt = 0x00000004u,
    kTaintSecretPii = 0x00000008u,
    kTaintCredential = 0x00000010u,
    kTaintCrossAgent = 0x00000020u,
    kTaintSpeculative = 0x00000040u
};

using TaintMask = uint32_t;

inline constexpr TaintMask taint_join(TaintMask a, TaintMask b) noexcept {
    return a | b;
}

inline constexpr bool taint_leq(TaintMask a, TaintMask b) noexcept {
    return (a & ~b) == 0u;
}

// Capability permission bits.
enum CapPerms : uint32_t {
    kPermNone = 0x00u,
    kPermKvRead = 0x01u,
    kPermKvWrite = 0x02u,
    kPermVfsRead = 0x04u,
    kPermVfsWrite = 0x08u,
    kPermToolPure = 0x10u,
    kPermToolIdempotent = 0x20u,
    kPermToolCompensatable = 0x40u,
    kPermToolIrreversible = 0x80u,
    kPermFork = 0x100u,
    kPermDelegate = 0x200u,
    kPermDeclassify = 0x400u,
    kPermAll = 0x7FFu
};

struct CapabilityToken {
    CapId cap_id = 0;
    CapId parent_cap_id = 0;
    BranchId owner_branch = kRootBranchId;
    Epoch fence_epoch = 1;
    uint32_t perms = kPermNone;
    TaintMask max_sink_taint = kTaintClean;
    uint64_t budget_micro_units = 0;
    TimestampNs expires_at_ns = 0;
    std::string path_prefix;
    std::string sink_prefix;
    uint64_t mac_tag = 0;
    bool revoked = false;
};

struct IdempotencyKey {
    WorkflowId workflow_id = 0;
    BranchId branch_id = 0;
    uint64_t step_seq = 0;
    Epoch fence_epoch = 0;

    bool operator==(const IdempotencyKey& o) const noexcept {
        return workflow_id == o.workflow_id &&
               branch_id == o.branch_id &&
               step_seq == o.step_seq &&
               fence_epoch == o.fence_epoch;
    }
    bool operator<(const IdempotencyKey& o) const noexcept {
        if (workflow_id != o.workflow_id) return workflow_id < o.workflow_id;
        if (branch_id != o.branch_id) return branch_id < o.branch_id;
        if (step_seq != o.step_seq) return step_seq < o.step_seq;
        return fence_epoch < o.fence_epoch;
    }
};

enum WireFlags : uint16_t {
    kWireFlagNone = 0x0000u,
    kWireFlagIsBatch = 0x0001u,
    kWireFlagHasTraceCtx = 0x0002u,
    kWireFlagIsError = 0x0004u,
    kWireFlagFenced = 0x0008u
};

enum class WireOpcode : uint16_t {
    Ping = 1,
    Pong = 2,
    BranchFork = 3,
    BranchCommit = 4,
    BranchAbort = 5,
    BranchMerge = 6,
    BranchDiff = 7,
    KvPut = 8,
    KvGet = 9,
    KvDelete = 10,
    VfsWrite = 11,
    VfsRead = 12,
    EffectStage = 13,
    EffectDispatch = 14,
    EffectAck = 15,
    EffectCompensate = 16,
    CapDelegate = 17,
    CapRevoke = 18,
    IfcCheck = 19,
    SnapshotState = 20,
    WalFlush = 21,
    Batch = 22,
    InjectFault = 23,
    StatsQuery = 24,
    Shutdown = 25
};

struct alignas(8) FrameHeader {
    uint32_t magic;       // 0x56464B31 ("VFK1")
    uint16_t version;     // 1
    uint16_t flags;       // WireFlags bitmask
    uint16_t opcode;      // WireOpcode
    uint16_t reserved;    // 0
    uint32_t payload_len; // max 16 MiB
    uint64_t request_id;  // monotonic correlation ID
};

static_assert(sizeof(FrameHeader) == 24, "FrameHeader must be exactly 24 bytes");

// Castagnoli CRC32C (polynomial 0x82F63B78) for wire frames, WAL, and superblocks.
inline uint32_t crc32c_update(uint32_t crc, const void* data, size_t len) noexcept {
    static const auto table = []() {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int j = 0; j < 8; ++j) {
                c = (c & 1u) ? (0x82F63B78u ^ (c >> 1)) : (c >> 1);
            }
            t[i] = c;
        }
        return t;
    }();
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint32_t c = crc ^ 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        c = table[(c ^ bytes[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

inline uint32_t crc32c(const void* data, size_t len) noexcept {
    return crc32c_update(0u, data, len);
}

// Deterministic SplitMix64 + Xoshiro256** PRNG (bit-identical across compilers and OSes).
class DeterministicRng {
public:
    explicit DeterministicRng(uint64_t seed = 0x56464B3120261211ULL) noexcept {
        reseed(seed);
    }

    void reseed(uint64_t seed) noexcept {
        uint64_t z = seed;
        for (int i = 0; i < 4; ++i) {
            z += 0x9E3779B97F4A7C15ULL;
            uint64_t x = z;
            x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
            x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
            s_[i] = x ^ (x >> 31);
        }
    }

    static uint64_t splitmix64(uint64_t x) noexcept {
        x += 0x9E3779B97F4A7C15ULL;
        x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
        x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
        return x ^ (x >> 31);
    }

    static DeterministicRng derive(uint64_t master_seed, uint64_t subsystem_tag, uint64_t entity_id) noexcept {
        uint64_t h = splitmix64(master_seed ^ (subsystem_tag * 0xD6E8FEB86659FD93ULL));
        h = splitmix64(h ^ (entity_id * 0xA5A3564E27F8862DULL));
        return DeterministicRng(h);
    }

    uint64_t next_u64() noexcept {
        const uint64_t result = rotl(s_[1] * 5ULL, 7) * 9ULL;
        const uint64_t t = s_[1] << 17;
        s_[2] ^= s_[0];
        s_[3] ^= s_[1];
        s_[1] ^= s_[2];
        s_[0] ^= s_[3];
        s_[2] ^= t;
        s_[3] = rotl(s_[3], 45);
        return result;
    }

    // Unbiased Lemire range [0, bound)
    uint64_t next_bounded(uint64_t bound) noexcept {
        if (bound <= 1ULL) return 0ULL;
        __uint128_t m = static_cast<__uint128_t>(next_u64()) * static_cast<__uint128_t>(bound);
        uint64_t l = static_cast<uint64_t>(m);
        if (l < bound) {
            uint64_t t = (0ULL - bound) % bound;
            while (l < t) {
                m = static_cast<__uint128_t>(next_u64()) * static_cast<__uint128_t>(bound);
                l = static_cast<uint64_t>(m);
            }
        }
        return static_cast<uint64_t>(m >> 64);
    }

    bool next_chance_ppm(uint32_t parts_per_million) noexcept {
        if (parts_per_million == 0u) return false;
        if (parts_per_million >= 1000000u) return true;
        return next_bounded(1000000ULL) < parts_per_million;
    }

private:
    static constexpr uint64_t rotl(uint64_t x, int k) noexcept {
        return (x << k) | (x >> (64 - k));
    }
    std::array<uint64_t, 4> s_{};
};

// Deterministic FNV-1a 64-bit hash for canonical state fingerprinting.
inline uint64_t fnv1a_64(const void* data, size_t len, uint64_t seed = 14695981039346656037ULL) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint64_t h = seed;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(bytes[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

inline void write_le16(uint8_t* dst, uint16_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void write_le32(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void write_le64(uint8_t* dst, uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        dst[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFu);
    }
}

inline uint16_t read_le16(const uint8_t* src) noexcept {
    return static_cast<uint16_t>(src[0]) | (static_cast<uint16_t>(src[1]) << 8);
}

inline uint32_t read_le32(const uint8_t* src) noexcept {
    return static_cast<uint32_t>(src[0]) |
           (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) |
           (static_cast<uint32_t>(src[3]) << 24);
}

inline uint64_t read_le64(const uint8_t* src) noexcept {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= (static_cast<uint64_t>(src[i]) << (i * 8));
    }
    return v;
}

} // namespace verifork
