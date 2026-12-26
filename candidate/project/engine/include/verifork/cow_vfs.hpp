#pragma once

#include "verifork/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace verifork {

struct VfsFile {
    std::string content;
    TaintMask taint = kTaintClean;
    uint64_t version = 1;
    TimestampNs mtime_ns = 0;
};

struct VfsDiff {
    enum Kind { Created, Modified, Deleted } kind = Created;
    std::string path;
    TaintMask taint = kTaintClean;
    size_t bytes_before = 0;
    size_t bytes_after = 0;
};

struct VfsLayer;

class CowVfs {
public:
    struct VfsMergeResult;

    CowVfs() = default;
    CowVfs(const CowVfs& other);
    CowVfs& operator=(const CowVfs& other);
    CowVfs(CowVfs&& other) noexcept = default;
    CowVfs& operator=(CowVfs&& other) noexcept = default;
    ~CowVfs() = default;

    // Strict canonicalization and security validation.
    // Rejects empty paths, null bytes, backslashes, relative paths, and any '..' segment
    // with Status::CapabilityDenied. Collapses redundant '/' and '.' segments.
    static Status normalize_path(const std::string& raw, std::string& out_norm);

    // Creates an O(1) child overlay sharing immutable parent layers.
    CowVfs fork() const;

    Status write_file(const std::string& path,
                      std::string content,
                      TaintMask taint,
                      TimestampNs now_ns);

    Status read_file(const std::string& path, VfsFile& out_file) const;

    // Writes a whiteout tombstone so parent and sibling branches remain unaffected.
    Status delete_file(const std::string& path);

    bool exists(const std::string& path) const;

    // Deterministic sorted listing of live file paths under prefix, honoring whiteouts.
    std::vector<std::string> list_dir(const std::string& prefix) const;

    // Canonical deterministic FNV-1a 64-bit hash over live sorted (path, content, taint).
    uint64_t state_hash() const;

    static std::vector<VfsDiff> diff(const CowVfs& base, const CowVfs& target);

    static VfsMergeResult merge_three_way(const CowVfs& base,
                                          const CowVfs& left,
                                          const CowVfs& right);

    // Flattens overlay chains into a single clean layer preserving exact state_hash().
    CowVfs compact() const;

    // Inspection helpers.
    size_t file_count() const;
    bool empty() const;
    uint32_t layer_depth() const noexcept;
    uint64_t generation() const noexcept;

private:
    void seal() const;
    VfsLayer& ensure_writable();
    const VfsFile* lookup_live(const std::string& norm_path) const noexcept;
    bool exists_in_base(const std::string& norm_path) const noexcept;
    std::map<std::string, VfsFile> materialize() const;

    mutable std::shared_ptr<const VfsLayer> base_;
    mutable std::shared_ptr<VfsLayer> writable_;
};

struct CowVfs::VfsMergeResult {
    Status status = Status::Ok;
    CowVfs merged;
    std::vector<std::string> conflict_paths;
};

using VfsMergeResult = CowVfs::VfsMergeResult;

} // namespace verifork
