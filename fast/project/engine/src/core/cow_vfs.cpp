#include "verifork/cow_vfs.hpp"

#include <algorithm>
#include <set>
#include <utility>

namespace verifork {

struct VfsEntry {
    bool is_whiteout = false;
    VfsFile file;
};

struct VfsLayer {
    std::shared_ptr<const VfsLayer> parent;
    uint64_t generation = 0;
    uint32_t depth = 0;
    std::map<std::string, VfsEntry> entries;
};

namespace {

bool file_content_and_taint_equal(const VfsFile& a, const VfsFile& b) noexcept {
    return a.content == b.content && a.taint == b.taint;
}

void hash_u64_le(uint64_t& h, uint64_t value) noexcept {
    uint8_t buf[8];
    write_le64(buf, value);
    h = fnv1a_64(buf, sizeof(buf), h);
}

void hash_u32_le(uint64_t& h, uint32_t value) noexcept {
    uint8_t buf[4];
    write_le32(buf, value);
    h = fnv1a_64(buf, sizeof(buf), h);
}

bool path_matches_prefix(const std::string& path, const std::string& norm_prefix) noexcept {
    if (norm_prefix == "/") {
        return true;
    }
    if (path == norm_prefix) {
        return true;
    }
    return path.size() > norm_prefix.size() &&
           path.compare(0, norm_prefix.size(), norm_prefix) == 0 &&
           path[norm_prefix.size()] == '/';
}

} // namespace

CowVfs::CowVfs(const CowVfs& other) {
    other.seal();
    base_ = other.base_;
}

CowVfs& CowVfs::operator=(const CowVfs& other) {
    if (this != &other) {
        other.seal();
        base_ = other.base_;
        writable_.reset();
    }
    return *this;
}

Status CowVfs::normalize_path(const std::string& raw, std::string& out_norm) {
    out_norm.clear();

    if (raw.empty()) {
        return Status::CapabilityDenied;
    }

    for (char ch : raw) {
        if (ch == '\0' || ch == '\\') {
            return Status::CapabilityDenied;
        }
    }

    if (raw[0] != '/') {
        return Status::CapabilityDenied;
    }

    std::vector<std::string> segments;
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        while (i < n && raw[i] == '/') {
            ++i;
        }
        if (i >= n) {
            break;
        }
        size_t start = i;
        while (i < n && raw[i] != '/') {
            ++i;
        }
        const size_t len = i - start;
        if (len == 1 && raw[start] == '.') {
            continue;
        }
        if (len == 2 && raw[start] == '.' && raw[start + 1] == '.') {
            return Status::CapabilityDenied;
        }
        segments.emplace_back(raw, start, len);
    }

    if (segments.empty()) {
        out_norm.push_back('/');
        return Status::Ok;
    }

    size_t total_len = 0;
    for (const auto& seg : segments) {
        total_len += 1 + seg.size();
    }
    out_norm.reserve(total_len);
    for (const auto& seg : segments) {
        out_norm.push_back('/');
        out_norm.append(seg);
    }

    return Status::Ok;
}

void CowVfs::seal() const {
    if (writable_ != nullptr) {
        if (!writable_->entries.empty()) {
            base_ = std::move(writable_);
        } else {
            writable_.reset();
        }
    }
}

VfsLayer& CowVfs::ensure_writable() {
    if (writable_ == nullptr) {
        auto layer = std::make_shared<VfsLayer>();
        layer->parent = base_;
        layer->generation = base_ ? (base_->generation + 1ULL) : 1ULL;
        layer->depth = base_ ? (base_->depth + 1u) : 1u;
        writable_ = std::move(layer);
    }
    return *writable_;
}

const VfsFile* CowVfs::lookup_live(const std::string& norm_path) const noexcept {
    if (writable_ != nullptr) {
        auto it = writable_->entries.find(norm_path);
        if (it != writable_->entries.end()) {
            return it->second.is_whiteout ? nullptr : &it->second.file;
        }
    }
    for (const VfsLayer* cur = base_.get(); cur != nullptr; cur = cur->parent.get()) {
        auto it = cur->entries.find(norm_path);
        if (it != cur->entries.end()) {
            return it->second.is_whiteout ? nullptr : &it->second.file;
        }
    }
    return nullptr;
}

bool CowVfs::exists_in_base(const std::string& norm_path) const noexcept {
    for (const VfsLayer* cur = base_.get(); cur != nullptr; cur = cur->parent.get()) {
        auto it = cur->entries.find(norm_path);
        if (it != cur->entries.end()) {
            return !it->second.is_whiteout;
        }
    }
    return false;
}

std::map<std::string, VfsFile> CowVfs::materialize() const {
    std::map<std::string, VfsFile> live;
    std::set<std::string> whiteouts;

    auto absorb = [&](const VfsLayer* layer) {
        for (const auto& kv : layer->entries) {
            const std::string& path = kv.first;
            const VfsEntry& entry = kv.second;
            if (live.find(path) != live.end() || whiteouts.find(path) != whiteouts.end()) {
                continue;
            }
            if (entry.is_whiteout) {
                whiteouts.insert(path);
            } else {
                live.emplace(path, entry.file);
            }
        }
    };

    if (writable_ != nullptr) {
        absorb(writable_.get());
    }
    for (const VfsLayer* cur = base_.get(); cur != nullptr; cur = cur->parent.get()) {
        absorb(cur);
    }

    return live;
}

CowVfs CowVfs::fork() const {
    seal();
    CowVfs child;
    child.base_ = base_;
    return child;
}

Status CowVfs::write_file(const std::string& path,
                          std::string content,
                          TaintMask taint,
                          TimestampNs now_ns) {
    std::string norm;
    Status st = normalize_path(path, norm);
    if (st != Status::Ok) {
        return st;
    }
    if (norm == "/") {
        return Status::InvalidArgument;
    }

    uint64_t next_version = 1;
    if (const VfsFile* existing = lookup_live(norm); existing != nullptr) {
        next_version = existing->version + 1ULL;
    }

    VfsLayer& top = ensure_writable();
    VfsEntry entry;
    entry.is_whiteout = false;
    entry.file.content = std::move(content);
    entry.file.taint = taint;
    entry.file.version = next_version;
    entry.file.mtime_ns = now_ns;
    top.entries[norm] = std::move(entry);
    return Status::Ok;
}

Status CowVfs::read_file(const std::string& path, VfsFile& out_file) const {
    std::string norm;
    Status st = normalize_path(path, norm);
    if (st != Status::Ok) {
        return st;
    }
    if (norm == "/") {
        return Status::InvalidArgument;
    }

    const VfsFile* found = lookup_live(norm);
    if (found == nullptr) {
        return Status::NotFound;
    }
    out_file = *found;
    return Status::Ok;
}

Status CowVfs::delete_file(const std::string& path) {
    std::string norm;
    Status st = normalize_path(path, norm);
    if (st != Status::Ok) {
        return st;
    }
    if (norm == "/") {
        return Status::InvalidArgument;
    }

    if (lookup_live(norm) == nullptr) {
        return Status::NotFound;
    }

    if (exists_in_base(norm)) {
        VfsLayer& top = ensure_writable();
        VfsEntry tombstone;
        tombstone.is_whiteout = true;
        top.entries[norm] = std::move(tombstone);
    } else if (writable_ != nullptr) {
        writable_->entries.erase(norm);
    }

    return Status::Ok;
}

bool CowVfs::exists(const std::string& path) const {
    std::string norm;
    if (normalize_path(path, norm) != Status::Ok || norm == "/") {
        return false;
    }
    return lookup_live(norm) != nullptr;
}

std::vector<std::string> CowVfs::list_dir(const std::string& prefix) const {
    std::string norm_prefix;
    if (normalize_path(prefix, norm_prefix) != Status::Ok) {
        return {};
    }

    std::map<std::string, VfsFile> live = materialize();
    std::vector<std::string> out;
    out.reserve(live.size());
    for (const auto& kv : live) {
        if (path_matches_prefix(kv.first, norm_prefix)) {
            out.push_back(kv.first);
        }
    }
    return out;
}

uint64_t CowVfs::state_hash() const {
    std::map<std::string, VfsFile> live = materialize();
    uint64_t h = 14695981039346656037ULL;
    hash_u64_le(h, static_cast<uint64_t>(live.size()));

    for (const auto& kv : live) {
        const std::string& path = kv.first;
        const VfsFile& file = kv.second;

        hash_u64_le(h, static_cast<uint64_t>(path.size()));
        if (!path.empty()) {
            h = fnv1a_64(path.data(), path.size(), h);
        }

        hash_u64_le(h, static_cast<uint64_t>(file.content.size()));
        if (!file.content.empty()) {
            h = fnv1a_64(file.content.data(), file.content.size(), h);
        }

        hash_u32_le(h, file.taint);
    }
    return h;
}

std::vector<VfsDiff> CowVfs::diff(const CowVfs& base, const CowVfs& target) {
    const std::map<std::string, VfsFile> base_map = base.materialize();
    const std::map<std::string, VfsFile> target_map = target.materialize();

    std::vector<VfsDiff> diffs;
    auto bit = base_map.begin();
    auto tit = target_map.begin();

    while (bit != base_map.end() || tit != target_map.end()) {
        if (tit == target_map.end() || (bit != base_map.end() && bit->first < tit->first)) {
            VfsDiff d;
            d.kind = VfsDiff::Deleted;
            d.path = bit->first;
            d.taint = bit->second.taint;
            d.bytes_before = bit->second.content.size();
            d.bytes_after = 0;
            diffs.push_back(std::move(d));
            ++bit;
        } else if (bit == base_map.end() || tit->first < bit->first) {
            VfsDiff d;
            d.kind = VfsDiff::Created;
            d.path = tit->first;
            d.taint = tit->second.taint;
            d.bytes_before = 0;
            d.bytes_after = tit->second.content.size();
            diffs.push_back(std::move(d));
            ++tit;
        } else {
            if (!file_content_and_taint_equal(bit->second, tit->second)) {
                VfsDiff d;
                d.kind = VfsDiff::Modified;
                d.path = tit->first;
                d.taint = tit->second.taint;
                d.bytes_before = bit->second.content.size();
                d.bytes_after = tit->second.content.size();
                diffs.push_back(std::move(d));
            }
            ++bit;
            ++tit;
        }
    }

    return diffs;
}

CowVfs::VfsMergeResult CowVfs::merge_three_way(const CowVfs& base,
                                               const CowVfs& left,
                                               const CowVfs& right) {
    const std::map<std::string, VfsFile> base_map = base.materialize();
    const std::map<std::string, VfsFile> left_map = left.materialize();
    const std::map<std::string, VfsFile> right_map = right.materialize();

    std::set<std::string> all_paths;
    for (const auto& kv : base_map) all_paths.insert(kv.first);
    for (const auto& kv : left_map) all_paths.insert(kv.first);
    for (const auto& kv : right_map) all_paths.insert(kv.first);

    VfsMergeResult result;
    auto merged_layer = std::make_shared<VfsLayer>();
    merged_layer->generation = std::max({base.generation(), left.generation(), right.generation()}) + 1ULL;
    merged_layer->depth = 1u;

    for (const std::string& path : all_paths) {
        const auto bit = base_map.find(path);
        const auto lit = left_map.find(path);
        const auto rit = right_map.find(path);

        const bool in_base = (bit != base_map.end());
        const bool in_left = (lit != left_map.end());
        const bool in_right = (rit != right_map.end());

        const bool left_same_as_base =
            (in_left == in_base) && (!in_base || file_content_and_taint_equal(bit->second, lit->second));
        const bool right_same_as_base =
            (in_right == in_base) && (!in_base || file_content_and_taint_equal(bit->second, rit->second));

        if (left_same_as_base && right_same_as_base) {
            if (in_base) {
                merged_layer->entries.emplace(path, VfsEntry{false, bit->second});
            }
        } else if (left_same_as_base) {
            if (in_right) {
                merged_layer->entries.emplace(path, VfsEntry{false, rit->second});
            }
        } else if (right_same_as_base) {
            if (in_left) {
                merged_layer->entries.emplace(path, VfsEntry{false, lit->second});
            }
        } else {
            // Both left and right changed relative to base.
            if (!in_left && !in_right) {
                // Convergent delete: keep deleted.
                continue;
            }
            if (in_left && in_right && file_content_and_taint_equal(lit->second, rit->second)) {
                VfsFile chosen = lit->second;
                chosen.version = std::max(lit->second.version, rit->second.version);
                chosen.mtime_ns = std::max(lit->second.mtime_ns, rit->second.mtime_ns);
                merged_layer->entries.emplace(path, VfsEntry{false, std::move(chosen)});
            } else {
                result.conflict_paths.push_back(path);
                if (in_base) {
                    merged_layer->entries.emplace(path, VfsEntry{false, bit->second});
                }
            }
        }
    }

    if (!merged_layer->entries.empty()) {
        result.merged.base_ = std::move(merged_layer);
    }

    result.status = result.conflict_paths.empty() ? Status::Ok : Status::BranchConflict;
    return result;
}

CowVfs CowVfs::compact() const {
    std::map<std::string, VfsFile> live = materialize();
    CowVfs compacted;
    if (!live.empty()) {
        auto flat = std::make_shared<VfsLayer>();
        flat->parent = nullptr;
        flat->generation = generation();
        flat->depth = 1u;
        for (auto& kv : live) {
            flat->entries.emplace(kv.first, VfsEntry{false, std::move(kv.second)});
        }
        compacted.base_ = std::move(flat);
    }
    return compacted;
}

size_t CowVfs::file_count() const {
    return materialize().size();
}

bool CowVfs::empty() const {
    return materialize().empty();
}

uint32_t CowVfs::layer_depth() const noexcept {
    if (writable_ != nullptr && !writable_->entries.empty()) {
        return writable_->depth;
    }
    return base_ ? base_->depth : 0u;
}

uint64_t CowVfs::generation() const noexcept {
    if (writable_ != nullptr && !writable_->entries.empty()) {
        return writable_->generation;
    }
    return base_ ? base_->generation : 0ULL;
}

} // namespace verifork
