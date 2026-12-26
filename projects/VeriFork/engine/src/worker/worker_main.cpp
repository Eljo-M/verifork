#include "verifork/kernel.hpp"
#include "verifork/posix_runtime.hpp"
#include "verifork/sim_runtime.hpp"
#include "verifork/wire_codec.hpp"

#include <csignal>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <string>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

namespace {

volatile std::sig_atomic_t g_stop_requested = 0;

// Local persistent workers must never interleave WAL appends or recover while
// another writer owns the directory. The process retains this fd until exit.
class DirectoryLease {
public:
    DirectoryLease() = default;
    DirectoryLease(const DirectoryLease&) = delete;
    DirectoryLease& operator=(const DirectoryLease&) = delete;
    ~DirectoryLease() { if (fd_ >= 0) ::close(fd_); }
    bool acquire(const std::string& path) {
        fd_ = ::open(path.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd_ < 0 || ::flock(fd_, LOCK_EX | LOCK_NB) != 0) return false;
        for (const auto* name : {"verifork.wal", "verifork.sb"}) {
            struct stat st {};
            if (::fstatat(fd_, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno != ENOENT) return false;
            } else if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
                return false;
            }
        }
        return true;
    }
private:
    int fd_ = -1;
};

void handle_signal(int /*sig*/) {
    g_stop_requested = 1;
}

void install_signals() {
    struct sigaction sa {};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Do NOT set SA_RESTART so blocking I/O returns EINTR on signal.
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    std::signal(SIGPIPE, SIG_IGN);
}

void print_usage(const char* prog) {
    std::fprintf(stderr,
                 "Usage: %s [--fd <int> | --stdio | --unix <path>] [--data-dir <path>] [--seed <u64>]\n",
                 prog);
}

int serve_fd_loop(verifork::VeriForkKernel& kernel, int read_fd, int write_fd) {
    while (!g_stop_requested && !kernel.shutdown_requested()) {
        verifork::wire::DecodedFrame req;
        verifork::Status rs = verifork::wire::read_frame_fd(read_fd, req);
        if (rs == verifork::Status::IoError) {
            // Peer closed connection or interrupted by signal.
            break;
        }
        if (rs != verifork::Status::Ok) {
            verifork::wire::StatusHashResp err{rs, kernel.state_hash(), 0u};
            std::vector<uint8_t> err_payload;
            verifork::wire::encode(err, err_payload);
            (void)verifork::wire::write_frame_fd(write_fd,
                                                 verifork::WireOpcode::StatsQuery,
                                                 verifork::kWireFlagIsError,
                                                 0u,
                                                 err_payload);
            continue;
        }

        std::vector<uint8_t> resp_payload;
        uint16_t resp_flags = verifork::kWireFlagNone;
        const auto status = kernel.handle_wire_frame(req, resp_payload, resp_flags);

        const auto req_op = static_cast<verifork::WireOpcode>(req.header.opcode);
        const auto resp_op = (req_op == verifork::WireOpcode::Ping)
                                 ? verifork::WireOpcode::Pong
                                 : req_op;

        verifork::Status ws = verifork::wire::write_frame_fd(
            write_fd, resp_op, resp_flags, req.header.request_id, resp_payload);
        if (kernel.storage_failed() || status == verifork::Status::IoError || status == verifork::Status::QuotaExceeded ||
            status == verifork::Status::CorruptWal) {
            return 1; // A write may be partial. Do not seal or append past it.
        }
        if (ws != verifork::Status::Ok) {
            break;
        }
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    enum class Transport { Fd, Stdio, Unix };
    Transport transport = Transport::Fd;
    int ipc_fd = 3;
    std::string unix_path;
    std::string data_dir;
    uint64_t seed = 0x56464B3120261211ULL;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--fd" && i + 1 < argc) {
            transport = Transport::Fd;
            ipc_fd = std::atoi(argv[++i]);
        } else if (arg == "--stdio") {
            transport = Transport::Stdio;
        } else if (arg == "--unix" && i + 1 < argc) {
            transport = Transport::Unix;
            unix_path = argv[++i];
        } else if (arg == "--data-dir" && i + 1 < argc) {
            data_dir = argv[++i];
        } else if (arg == "--seed" && i + 1 < argc) {
            seed = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::fprintf(stderr, "Unknown argument: %s\n", arg.c_str());
            print_usage(argv[0]);
            return 2;
        }
    }

    install_signals();

    DirectoryLease lease;
    std::unique_ptr<verifork::ISimRuntime> runtime;
    if (!data_dir.empty()) {
        auto posix_rt = std::make_unique<verifork::PosixRuntime>(data_dir, seed);
        if (posix_rt->init_status() != verifork::Status::Ok) {
            std::fprintf(stderr, "verifork_worker: failed to initialize PosixRuntime at %s (%s)\n",
                         data_dir.c_str(), verifork::status_name(posix_rt->init_status()));
            return 1;
        }
        if (!lease.acquire(data_dir)) {
            std::fprintf(stderr, "verifork_worker: storage directory busy or invalid\n");
            return 1;
        }
        runtime = std::move(posix_rt);
    } else {
        runtime = std::make_unique<verifork::MemorySimRuntime>(seed);
    }

    verifork::VeriForkKernel kernel(*runtime);
    if (!data_dir.empty()) {
        verifork::RecoveryReport rep = kernel.recover_from_wal();
        if (rep.status != verifork::Status::Ok) {
            std::fprintf(stderr, "verifork_worker: WAL recovery failed (%s)\n",
                         verifork::status_name(rep.status));
            return 1;
        }
    }

    int rc = 0;
    if (transport == Transport::Stdio) {
        rc = serve_fd_loop(kernel, STDIN_FILENO, STDOUT_FILENO);
    } else if (transport == Transport::Fd) {
        rc = serve_fd_loop(kernel, ipc_fd, ipc_fd);
    } else {
        int listen_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (listen_fd < 0) {
            std::perror("socket");
            return 1;
        }

        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        if (unix_path.size() >= sizeof(addr.sun_path)) {
            std::fprintf(stderr, "verifork_worker: unix socket path too long\n");
            ::close(listen_fd);
            return 1;
        }
        std::strncpy(addr.sun_path, unix_path.c_str(), sizeof(addr.sun_path) - 1u);
        ::unlink(unix_path.c_str());

        if (::bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
            std::perror("bind");
            ::close(listen_fd);
            return 1;
        }
        if (::listen(listen_fd, 16) < 0) {
            std::perror("listen");
            ::close(listen_fd);
            ::unlink(unix_path.c_str());
            return 1;
        }

        while (!g_stop_requested && !kernel.shutdown_requested()) {
            int client_fd = ::accept(listen_fd, nullptr, nullptr);
            if (client_fd < 0) {
                break;
            }
            rc = serve_fd_loop(kernel, client_fd, client_fd);
            ::close(client_fd);
            if (rc != 0) break;
        }

        ::close(listen_fd);
        ::unlink(unix_path.c_str());
    }

    if (rc == 0 && kernel.wal_flush() != verifork::Status::Ok) {
        std::fprintf(stderr, "verifork_worker: final WAL flush failed\n");
        return 1;
    }
    return rc;
}
