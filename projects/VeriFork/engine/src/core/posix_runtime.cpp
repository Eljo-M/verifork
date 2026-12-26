#include "verifork/posix_runtime.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace verifork {

namespace {

class ScopedFd {
public:
    explicit ScopedFd(int fd = -1) noexcept : fd_(fd) {}
    ~ScopedFd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    int get() const noexcept { return fd_; }
    bool valid() const noexcept { return fd_ >= 0; }

    int close_checked() noexcept {
        if (fd_ < 0) return 0;
        int rc = ::close(fd_);
        fd_ = -1;
        return rc;
    }

private:
    int fd_ = -1;
};

bool is_path_within_root(const std::filesystem::path& root,
                         const std::filesystem::path& candidate,
                         bool allow_equal) {
    auto r_it = root.begin();
    auto r_end = root.end();
    auto c_it = candidate.begin();
    auto c_end = candidate.end();

    while (r_it != r_end && c_it != c_end) {
        if (*r_it != *c_it) {
            return false;
        }
        ++r_it;
        ++c_it;
    }
    if (r_it != r_end) {
        return false;
    }
    if (c_it == c_end) {
        return allow_equal;
    }
    return true;
}

} // namespace

PosixRuntime::PosixRuntime(std::string data_dir,
                           uint64_t seed,
                           size_t trace_capacity)
    : rng_(seed),
      trace_capacity_(trace_capacity),
      trace_ring_(trace_capacity) {
    if (data_dir.empty()) {
        init_status_ = Status::InvalidArgument;
        return;
    }

    std::error_code ec;
    std::filesystem::path raw_root(data_dir);
    std::filesystem::create_directories(raw_root, ec);
    if (ec) {
        init_status_ = Status::IoError;
        return;
    }

    std::filesystem::path canon = std::filesystem::canonical(raw_root, ec);
    if (ec) {
        canon = std::filesystem::weakly_canonical(raw_root, ec);
    }
    if (ec) {
        init_status_ = Status::IoError;
        return;
    }

    root_dir_ = canon.lexically_normal();
    root_dir_str_ = root_dir_.string();
    init_status_ = Status::Ok;
}

TimestampNs PosixRuntime::now_ns() const noexcept {
    struct timespec ts {};
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return static_cast<TimestampNs>(ts.tv_sec) * 1000000000LL +
           static_cast<TimestampNs>(ts.tv_nsec);
}

uint64_t PosixRuntime::next_u64() noexcept {
    std::lock_guard<std::mutex> lock(rng_mu_);
    return rng_.next_u64();
}

uint64_t PosixRuntime::next_bounded(uint64_t bound) noexcept {
    std::lock_guard<std::mutex> lock(rng_mu_);
    return rng_.next_bounded(bound);
}

Status PosixRuntime::errno_to_status(int err) noexcept {
    switch (err) {
        case 0:
            return Status::Ok;
        case ENOENT:
            return Status::NotFound;
        case EEXIST:
            return Status::AlreadyExists;
        case EACCES:
        case EPERM:
            return Status::CapabilityDenied;
        case EINVAL:
        case ENAMETOOLONG:
            return Status::InvalidArgument;
        case ENOSPC:
        case EDQUOT:
            return Status::QuotaExceeded;
        default:
            return Status::IoError;
    }
}

Status PosixRuntime::fsync_directory_path(const std::filesystem::path& dir_path) noexcept {
    int fd = -1;
    do {
        fd = ::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        return errno_to_status(errno);
    }
    ScopedFd guard(fd);

    int rc = 0;
    do {
        rc = ::fsync(guard.get());
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        return errno_to_status(errno);
    }
    return Status::Ok;
}

Status PosixRuntime::resolve_confined_path(const std::string& rel_path,
                                           std::filesystem::path& out_full,
                                           bool allow_root_dir) const {
    if (init_status_ != Status::Ok) {
        return init_status_;
    }

    if (rel_path.find('\0') != std::string::npos) {
        return Status::InvalidArgument;
    }

    if (rel_path.empty()) {
        if (allow_root_dir) {
            out_full = root_dir_;
            return Status::Ok;
        }
        return Status::InvalidArgument;
    }

    // Reject absolute paths outright as escapes outside data_dir.
    if (rel_path[0] == '/') {
        return Status::CapabilityDenied;
    }

    std::filesystem::path rel(rel_path);
    if (rel.is_absolute()) {
        return Status::CapabilityDenied;
    }

    // Reject any ".." path traversal component before touching the filesystem.
    for (const auto& part : rel) {
        if (part == "..") {
            return Status::CapabilityDenied;
        }
    }

    std::filesystem::path combined = (root_dir_ / rel).lexically_normal();
    if (!is_path_within_root(root_dir_, combined, allow_root_dir)) {
        return Status::CapabilityDenied;
    }

    // Defense in depth against symlinks escaping data_dir.
    std::error_code ec;
    std::filesystem::path resolved = std::filesystem::weakly_canonical(combined, ec);
    if (!ec) {
        resolved = resolved.lexically_normal();
        if (!is_path_within_root(root_dir_, resolved, allow_root_dir)) {
            return Status::CapabilityDenied;
        }
        out_full = resolved;
        return Status::Ok;
    }

    out_full = combined;
    return Status::Ok;
}

Status PosixRuntime::ensure_parent_dirs(const std::filesystem::path& full_file_path) const {
    std::filesystem::path parent = full_file_path.parent_path();
    if (parent.empty() || parent == root_dir_) {
        return Status::Ok;
    }

    std::error_code ec;
    if (std::filesystem::exists(parent, ec)) {
        if (ec) return Status::IoError;
        if (!std::filesystem::is_directory(parent, ec)) {
            return Status::IoError;
        }
        return Status::Ok;
    }

    // Create missing directories component by component so each new directory's
    // parent is fsynced for crash durability.
    std::filesystem::path rel_parent = parent.lexically_relative(root_dir_);
    std::filesystem::path cur = root_dir_;
    for (const auto& part : rel_parent) {
        if (part == "." || part.empty()) continue;
        if (part == "..") return Status::CapabilityDenied;
        std::filesystem::path next = cur / part;
        bool created = std::filesystem::create_directory(next, ec);
        if (ec) {
            return Status::IoError;
        }
        if (created) {
            Status s = fsync_directory_path(cur);
            if (s != Status::Ok) {
                return s;
            }
        }
        cur = next;
    }
    return Status::Ok;
}

Status PosixRuntime::disk_write(const std::string& path,
                                uint64_t offset,
                                const uint8_t* data,
                                size_t len) {
    if (len > 0 && data == nullptr) {
        return Status::InvalidArgument;
    }
    if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) ||
        len > static_cast<uint64_t>(std::numeric_limits<off_t>::max()) - offset) {
        return Status::InvalidArgument;
    }

    std::filesystem::path full_path;
    Status st = resolve_confined_path(path, full_path, false);
    if (st != Status::Ok) {
        return st;
    }

    st = ensure_parent_dirs(full_path);
    if (st != Status::Ok) {
        return st;
    }

    bool created_new = false;
    int fd = -1;
    do {
        fd = ::open(full_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    } while (fd < 0 && errno == EINTR);

    if (fd >= 0) {
        created_new = true;
    } else if (errno == EEXIST) {
        do {
            fd = ::open(full_path.c_str(), O_RDWR | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            return errno_to_status(errno);
        }
    } else {
        return errno_to_status(errno);
    }

    ScopedFd guard(fd);

    size_t written = 0;
    while (written < len) {
        ssize_t n = ::pwrite(guard.get(),
                             data + written,
                             len - written,
                             static_cast<off_t>(offset + written));
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno_to_status(errno);
        }
        if (n == 0) {
            return Status::IoError;
        }
        written += static_cast<size_t>(n);
    }

    if (guard.close_checked() != 0) {
        return errno_to_status(errno);
    }

    if (created_new) {
        return fsync_directory_path(full_path.parent_path());
    }
    return Status::Ok;
}

Status PosixRuntime::disk_append(const std::string& path,
                                 const uint8_t* data,
                                 size_t len,
                                 uint64_t* out_offset) {
    if (len > 0 && data == nullptr) {
        return Status::InvalidArgument;
    }

    std::filesystem::path full_path;
    Status st = resolve_confined_path(path, full_path, false);
    if (st != Status::Ok) {
        return st;
    }

    st = ensure_parent_dirs(full_path);
    if (st != Status::Ok) {
        return st;
    }

    bool created_new = false;
    int fd = -1;
    do {
        fd = ::open(full_path.c_str(),
                    O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC,
                    0644);
    } while (fd < 0 && errno == EINTR);

    if (fd >= 0) {
        created_new = true;
    } else if (errno == EEXIST) {
        do {
            fd = ::open(full_path.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            return errno_to_status(errno);
        }
    } else {
        return errno_to_status(errno);
    }

    ScopedFd guard(fd);

    off_t end_off = ::lseek(guard.get(), 0, SEEK_END);
    if (end_off < 0) {
        return errno_to_status(errno);
    }
    if (out_offset != nullptr) {
        *out_offset = static_cast<uint64_t>(end_off);
    }

    size_t written = 0;
    while (written < len) {
        ssize_t n = ::write(guard.get(), data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno_to_status(errno);
        }
        if (n == 0) {
            return Status::IoError;
        }
        written += static_cast<size_t>(n);
    }

    if (guard.close_checked() != 0) {
        return errno_to_status(errno);
    }

    if (created_new) {
        return fsync_directory_path(full_path.parent_path());
    }
    return Status::Ok;
}

Status PosixRuntime::disk_fsync(const std::string& path) {
    std::filesystem::path full_path;
    Status st = resolve_confined_path(path, full_path, false);
    if (st != Status::Ok) {
        return st;
    }

    int fd = -1;
    do {
        fd = ::open(full_path.c_str(), O_RDWR | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0 && (errno == EACCES || errno == EROFS)) {
        do {
            fd = ::open(full_path.c_str(), O_RDONLY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
    }

    if (fd < 0) {
        return errno_to_status(errno);
    }

    ScopedFd guard(fd);

    int rc = 0;
    do {
        rc = ::fsync(guard.get());
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        return errno_to_status(errno);
    }

    if (guard.close_checked() != 0) {
        return errno_to_status(errno);
    }

    return fsync_directory_path(full_path.parent_path());
}

Status PosixRuntime::disk_read_all(const std::string& path,
                                   std::vector<uint8_t>& out_data) const {
    std::filesystem::path full_path;
    Status st = resolve_confined_path(path, full_path, false);
    if (st != Status::Ok) {
        return st;
    }

    int fd = -1;
    do {
        fd = ::open(full_path.c_str(), O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);

    if (fd < 0) {
        return errno_to_status(errno);
    }

    ScopedFd guard(fd);

    struct stat sb {};
    if (::fstat(guard.get(), &sb) != 0) {
        return errno_to_status(errno);
    }
    if (!S_ISREG(sb.st_mode)) {
        return Status::InvalidArgument;
    }

    const size_t file_size = static_cast<size_t>(sb.st_size);
    out_data.resize(file_size);

    size_t total_read = 0;
    while (total_read < file_size) {
        ssize_t n = ::pread(guard.get(),
                            out_data.data() + total_read,
                            file_size - total_read,
                            static_cast<off_t>(total_read));
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno_to_status(errno);
        }
        if (n == 0) {
            out_data.resize(total_read);
            break;
        }
        total_read += static_cast<size_t>(n);
    }

    return Status::Ok;
}

Status PosixRuntime::disk_truncate(const std::string& path, uint64_t size) {
    if (size > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
        return Status::InvalidArgument;
    }

    std::filesystem::path full_path;
    Status st = resolve_confined_path(path, full_path, false);
    if (st != Status::Ok) {
        return st;
    }

    st = ensure_parent_dirs(full_path);
    if (st != Status::Ok) {
        return st;
    }

    bool created_new = false;
    int fd = -1;
    do {
        fd = ::open(full_path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    } while (fd < 0 && errno == EINTR);

    if (fd >= 0) {
        created_new = true;
    } else if (errno == EEXIST) {
        do {
            fd = ::open(full_path.c_str(), O_RDWR | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            return errno_to_status(errno);
        }
    } else {
        return errno_to_status(errno);
    }

    ScopedFd guard(fd);

    int rc = 0;
    do {
        rc = ::ftruncate(guard.get(), static_cast<off_t>(size));
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        return errno_to_status(errno);
    }

    if (guard.close_checked() != 0) {
        return errno_to_status(errno);
    }

    if (created_new) {
        return fsync_directory_path(full_path.parent_path());
    }
    return Status::Ok;
}

bool PosixRuntime::disk_exists(const std::string& path) const {
    std::filesystem::path full_path;
    if (resolve_confined_path(path, full_path, false) != Status::Ok) {
        return false;
    }
    struct stat sb {};
    return ::stat(full_path.c_str(), &sb) == 0 && S_ISREG(sb.st_mode);
}

Status PosixRuntime::fsync_dir(const std::string& rel_dir) const {
    std::filesystem::path full_dir;
    Status st = resolve_confined_path(rel_dir, full_dir, true);
    if (st != Status::Ok) {
        return st;
    }
    return fsync_directory_path(full_dir);
}

void PosixRuntime::emit_trace(const TraceEvent& ev) {
    std::lock_guard<std::mutex> lock(trace_mu_);
    if (trace_capacity_ == 0) {
        ++trace_dropped_;
        return;
    }
    if (trace_count_ < trace_capacity_) {
        const size_t idx = (trace_head_ + trace_count_) % trace_capacity_;
        trace_ring_[idx] = ev;
        ++trace_count_;
    } else {
        trace_ring_[trace_head_] = ev;
        trace_head_ = (trace_head_ + 1) % trace_capacity_;
        ++trace_dropped_;
    }
}

size_t PosixRuntime::trace_size() const noexcept {
    std::lock_guard<std::mutex> lock(trace_mu_);
    return trace_count_;
}

uint64_t PosixRuntime::trace_dropped() const noexcept {
    std::lock_guard<std::mutex> lock(trace_mu_);
    return trace_dropped_;
}

std::vector<TraceEvent> PosixRuntime::trace_snapshot() const {
    std::lock_guard<std::mutex> lock(trace_mu_);
    std::vector<TraceEvent> out;
    out.reserve(trace_count_);
    for (size_t i = 0; i < trace_count_; ++i) {
        out.push_back(trace_ring_[(trace_head_ + i) % trace_capacity_]);
    }
    return out;
}

void PosixRuntime::clear_trace() {
    std::lock_guard<std::mutex> lock(trace_mu_);
    trace_head_ = 0;
    trace_count_ = 0;
    trace_dropped_ = 0;
}

} // namespace verifork
