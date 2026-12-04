// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <fcntl.h>
#include <linux/capability.h>
#include <linux/fuse.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "test/util/eventfd_util.h"
#include "test/util/file_descriptor.h"
#include "test/util/linux_capability_util.h"
#include "test/util/posix_error.h"
#include "test/util/save_util.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

namespace gvisor {
namespace testing {

namespace {

using ::testing::Ge;

// 36-byte Linux kernel struct termios (for unencoded TCGETS/TCSETS*).
struct KernelTermios36 {
  uint32_t c_iflag;
  uint32_t c_oflag;
  uint32_t c_cflag;
  uint32_t c_lflag;
  uint8_t c_line;
  uint8_t c_cc[19];
};
static_assert(sizeof(KernelTermios36) == 36);

// 44-byte Linux kernel struct termios2 (for encoded TCGETS2/TCSETS2*).
struct KernelTermios2 {
  uint32_t c_iflag;
  uint32_t c_oflag;
  uint32_t c_cflag;
  uint32_t c_lflag;
  uint8_t c_line;
  uint8_t c_cc[19];
  uint32_t c_ispeed;
  uint32_t c_ospeed;
};
static_assert(sizeof(KernelTermios2) == 44);

constexpr unsigned long kTCGETS2 = 0x802c542a;
constexpr uint32_t kCuseMaxWrite = 65536;
constexpr size_t kCuseReadBufSize =
    sizeof(fuse_in_header) + sizeof(fuse_write_in) + kCuseMaxWrite;
static_assert(kCuseReadBufSize >= FUSE_MIN_READ_BUFFER);

std::optional<FileDescriptor> OpenCuseOrSkip() {
  int fd = open("/dev/cuse", O_RDWR);
  if (fd < 0) {
    int err = errno;
    if (!IsRunningOnGvisor() &&
        (err == ENOENT || err == ENODEV || err == EACCES || err == EPERM)) {
      return std::nullopt;
    }
    ADD_FAILURE() << "open(/dev/cuse) failed: " << strerror(err);
    return std::nullopt;
  }
  return FileDescriptor(fd);
}

// Writes a CUSE response. Returns true if the kernel accepted the reply, or
// false if the request was already abandoned (ENOENT, e.g. due to S/R stop).
bool CuseRespond(int fd, uint64_t unique, const void* payload = nullptr,
                 size_t size = 0, int error = 0) {
  fuse_out_header out_hdr = {
      .len = static_cast<uint32_t>(sizeof(out_hdr) + size),
      .error = error,
      .unique = unique,
  };
  struct iovec iov[] = {
      {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
      {.iov_base = const_cast<void*>(payload), .iov_len = size},
  };
  ssize_t n = writev(fd, iov, payload ? 2 : 1);
  if (n < 0 && errno == ENOENT) {
    return false;
  }
  EXPECT_EQ(n, static_cast<ssize_t>(out_hdr.len)) << "errno=" << errno;
  return n == static_cast<ssize_t>(out_hdr.len);
}

void CuseRespondIoctlRetry(int fd, uint64_t unique,
                           const std::vector<fuse_ioctl_iovec>& in_iovs,
                           const std::vector<fuse_ioctl_iovec>& out_iovs) {
  fuse_ioctl_out out = {
      .result = 0,
      .flags = FUSE_IOCTL_RETRY,
      .in_iovs = static_cast<uint32_t>(in_iovs.size()),
      .out_iovs = static_cast<uint32_t>(out_iovs.size()),
  };
  std::vector<char> buf(sizeof(out) + (in_iovs.size() + out_iovs.size()) *
                                          sizeof(fuse_ioctl_iovec));
  char* p = buf.data();
  std::memcpy(p, &out, sizeof(out));
  p += sizeof(out);
  for (const auto& iov : in_iovs) {
    std::memcpy(p, &iov, sizeof(iov));
    p += sizeof(iov);
  }
  for (const auto& iov : out_iovs) {
    std::memcpy(p, &iov, sizeof(iov));
    p += sizeof(iov);
  }
  CuseRespond(fd, unique, buf.data(), buf.size());
}

bool CuseRespondIoctlFinal(int fd, uint64_t unique, int32_t result,
                           const void* payload = nullptr, size_t size = 0) {
  fuse_ioctl_out out = {.result = result};
  std::vector<char> buf(sizeof(out) + size);
  std::memcpy(buf.data(), &out, sizeof(out));
  if (size > 0) {
    std::memcpy(buf.data() + sizeof(out), payload, size);
  }
  return CuseRespond(fd, unique, buf.data(), buf.size());
}

PosixError CuseInit(int fd, const std::string& dev_info, uint32_t flags,
                    uint32_t dev_major = 0) {
  std::vector<char> req_buf(kCuseReadBufSize);
  ssize_t n = RetryEINTR(read)(fd, req_buf.data(), req_buf.size());
  if (n < 0) return PosixError(errno, "read(CUSE_INIT)");
  if (static_cast<size_t>(n) < sizeof(fuse_in_header) + sizeof(cuse_init_in)) {
    return PosixError(EIO, "short CUSE_INIT");
  }
  const auto* hdr = reinterpret_cast<const fuse_in_header*>(req_buf.data());
  if (hdr->opcode != CUSE_INIT) {
    return PosixError(EIO, "unexpected init opcode");
  }

  cuse_init_out out = {};
  out.major = FUSE_KERNEL_VERSION;
  out.minor = FUSE_KERNEL_MINOR_VERSION;
  out.flags = flags;
  out.max_read = 65536;
  out.max_write = kCuseMaxWrite;
  out.dev_major = dev_major;

  fuse_out_header out_hdr = {
      .len = static_cast<uint32_t>(sizeof(out_hdr) + sizeof(out) +
                                   dev_info.size()),
      .error = 0,
      .unique = hdr->unique,
  };
  struct iovec iov[] = {
      {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
      {.iov_base = &out, .iov_len = sizeof(out)},
      {.iov_base = const_cast<char*>(dev_info.data()),
       .iov_len = dev_info.size()},
  };
  if (writev(fd, iov, dev_info.empty() ? 2 : 3) < 0) {
    return PosixError(errno, "writev(CUSE_INIT)");
  }
  return NoError();
}

void RunCuseServer(int device_fd, int stop_fd,
                   const std::function<bool(int, const fuse_in_header&,
                                            const char*, size_t)>& respond) {
  // Do not use SyscallSucceeds* inside the server loop: under _save tests,
  // SyscallSucceeds calls MaybeSave() right after poll/read, which stops the
  // client mid-request and causes ERESTARTSYS livelock before CuseRespond runs.
  ASSERT_GE(fcntl(device_fd, F_SETFL, O_NONBLOCK), 0) << "errno=" << errno;
  std::vector<char> req_buf(kCuseReadBufSize);
  while (!::testing::Test::HasFatalFailure()) {
    struct pollfd fds[] = {
        {.fd = device_fd, .events = POLLIN},
        {.fd = stop_fd, .events = POLLIN},
    };
    int pr = RetryEINTR(poll)(fds, 2, -1);
    ASSERT_GE(pr, 0) << "poll errno=" << errno;
    if (fds[1].revents & POLLIN) break;
    ssize_t res = RetryEINTR(read)(device_fd, req_buf.data(), req_buf.size());
    if (res < 0 && errno == EAGAIN) continue;
    if (res < 0 && errno == ENODEV) break;
    ASSERT_GE(res, static_cast<ssize_t>(sizeof(fuse_in_header)))
        << "read errno=" << errno;
    const auto& hdr = *reinterpret_cast<const fuse_in_header*>(req_buf.data());
    if (hdr.opcode == FUSE_INTERRUPT) continue;
    const char* body = req_buf.data() + sizeof(fuse_in_header);
    size_t body_len = static_cast<size_t>(res) - sizeof(fuse_in_header);
    if (!respond(device_fd, hdr, body, body_len)) break;
  }
}

TEST(CuseTest, UnrestrictedTTYIoctlsReadWriteAndPoll) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  auto cuse_fd = OpenCuseOrSkip();
  SKIP_IF(!cuse_fd.has_value());

  struct stat cuse_st = {};
  ASSERT_THAT(fstat(cuse_fd->get(), &cuse_st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(cuse_st.st_mode));
  EXPECT_EQ(major(cuse_st.st_rdev), 10);
  EXPECT_EQ(minor(cuse_st.st_rdev), 203);
  EXPECT_EQ(cuse_st.st_mode & 0777, 0600);

  const std::string dev_name = "cuse_syscall_tty0";
  const std::string dev_path = "/dev/" + dev_name;
  ASSERT_NO_ERRNO(CuseInit(cuse_fd->get(),
                           "DEVNAME=" + dev_name + std::string(1, '\0'),
                           CUSE_UNRESTRICTED_IOCTL));

  struct stat dev_st = {};
  ASSERT_THAT(stat(dev_path.c_str(), &dev_st), SyscallSucceeds());
  EXPECT_TRUE(S_ISCHR(dev_st.st_mode));

  std::mutex mu;
  KernelTermios36 termios = {};
  termios.c_iflag = ICRNL | IXON;
  termios.c_oflag = OPOST | ONLCR;
  termios.c_cflag = B38400 | CS8 | CREAD;
  termios.c_lflag = ISIG | ICANON | ECHO;
  termios.c_cc[VEOF] = 4;
  termios.c_cc[VINTR] = 3;
  std::string written;
  int tcgets_retries = 0;
  int tcsetsw_retries = 0;
  int winsz_retries = 0;
  int tcgets2_retries = 0;
  bool read_served = false;

  const FileDescriptor stop_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEventFD());
  ScopedThread server([&]() {
    RunCuseServer(
        cuse_fd->get(), stop_fd.get(),
        [&](int fd, const fuse_in_header& hdr, const char* body,
            size_t body_len) -> bool {
          switch (hdr.opcode) {
            case FUSE_OPEN: {
              fuse_open_out out = {
                  .fh = 0x42,
                  .open_flags = FOPEN_DIRECT_IO | FOPEN_NONSEEKABLE,
              };
              CuseRespond(fd, hdr.unique, &out, sizeof(out));
              return true;
            }
            case FUSE_IOCTL: {
              fuse_ioctl_in in = {};
              std::memcpy(&in, body, sizeof(in));
              const char* in_data = body + sizeof(in);
              size_t in_len = body_len - sizeof(in);
              std::lock_guard<std::mutex> lock(mu);
              if (in.cmd == TCGETS) {
                if (in.out_size < sizeof(termios)) {
                  tcgets_retries++;
                  CuseRespondIoctlRetry(
                      fd, hdr.unique, {},
                      {{.base = in.arg, .len = sizeof(termios)}});
                  return true;
                }
                CuseRespondIoctlFinal(fd, hdr.unique, 0, &termios,
                                      sizeof(termios));
                return true;
              }
              if (in.cmd == TCSETSW) {
                if (in_len < sizeof(termios)) {
                  tcsetsw_retries++;
                  CuseRespondIoctlRetry(
                      fd, hdr.unique,
                      {{.base = in.arg, .len = sizeof(termios)}}, {});
                  return true;
                }
                std::memcpy(&termios, in_data, sizeof(termios));
                CuseRespondIoctlFinal(fd, hdr.unique, 0);
                return true;
              }
              if (in.cmd == kTCGETS2) {
                if (in.out_size < sizeof(KernelTermios2)) {
                  tcgets2_retries++;
                  CuseRespondIoctlRetry(
                      fd, hdr.unique, {},
                      {{.base = in.arg, .len = sizeof(KernelTermios2)}});
                  return true;
                }
                KernelTermios2 t2 = {};
                t2.c_iflag = termios.c_iflag;
                t2.c_oflag = termios.c_oflag;
                t2.c_cflag = termios.c_cflag;
                t2.c_lflag = termios.c_lflag;
                t2.c_line = termios.c_line;
                std::memcpy(t2.c_cc, termios.c_cc, sizeof(t2.c_cc));
                t2.c_ispeed = 38400;
                t2.c_ospeed = 38400;
                CuseRespondIoctlFinal(fd, hdr.unique, 0, &t2, sizeof(t2));
                return true;
              }
              if (in.cmd == TIOCGWINSZ) {
                struct winsize ws = {.ws_row = 24, .ws_col = 80};
                if (in.out_size < sizeof(ws)) {
                  winsz_retries++;
                  CuseRespondIoctlRetry(fd, hdr.unique, {},
                                        {{.base = in.arg, .len = sizeof(ws)}});
                  return true;
                }
                CuseRespondIoctlFinal(fd, hdr.unique, 0, &ws, sizeof(ws));
                return true;
              }
              CuseRespond(fd, hdr.unique, nullptr, 0, -ENOSYS);
              return true;
            }
            case FUSE_READ: {
              const char msg[] = "hello from cuse\n";
              std::lock_guard<std::mutex> lock(mu);
              if (!read_served) {
                if (CuseRespond(fd, hdr.unique, msg, sizeof(msg) - 1)) {
                  read_served = true;
                }
              } else {
                CuseRespond(fd, hdr.unique);
              }
              return true;
            }
            case FUSE_WRITE: {
              fuse_write_in in = {};
              std::memcpy(&in, body, sizeof(in));
              const char* data = body + sizeof(in);
              fuse_write_out out = {.size = in.size};
              if (CuseRespond(fd, hdr.unique, &out, sizeof(out))) {
                std::lock_guard<std::mutex> lock(mu);
                written.append(data, in.size);
              }
              return true;
            }
            case FUSE_RELEASE:
              CuseRespond(fd, hdr.unique);
              return true;
            default:
              CuseRespond(fd, hdr.unique, nullptr, 0, -ENOSYS);
              return true;
          }
        });
  });

  {
    const FileDescriptor client =
        ASSERT_NO_ERRNO_AND_VALUE(Open(dev_path, O_RDWR));
    EXPECT_EQ(isatty(client.get()), 1);

    // Raw 36-byte TCGETS / TCSETSW (glibc 2.27 path) via FUSE_IOCTL_RETRY.
    KernelTermios36 t = {};
    ASSERT_THAT(ioctl(client.get(), TCGETS, &t), SyscallSucceeds());
    EXPECT_EQ(t.c_lflag, static_cast<uint32_t>(ISIG | ICANON | ECHO));
    EXPECT_EQ(t.c_cc[VEOF], 4);

    t.c_lflag &= ~static_cast<uint32_t>(ICANON | ECHO);
    t.c_cc[VEOF] = 0x1a;
    ASSERT_THAT(ioctl(client.get(), TCSETSW, &t), SyscallSucceeds());

    // Exercise live checkpoint/restore with active CUSE server and client FD.
    MaybeSave();

    struct termios libc_t = {};
    ASSERT_THAT(tcgetattr(client.get(), &libc_t), SyscallSucceeds());
    EXPECT_EQ(libc_t.c_cc[VEOF], 0x1a);

    KernelTermios36 t_after = {};
    ASSERT_THAT(ioctl(client.get(), TCGETS, &t_after), SyscallSucceeds());
    EXPECT_EQ(t_after.c_lflag, static_cast<uint32_t>(ISIG));
    EXPECT_EQ(t_after.c_cc[VEOF], 0x1a);

    KernelTermios2 t2_after = {};
    ASSERT_THAT(ioctl(client.get(), kTCGETS2, &t2_after), SyscallSucceeds());
    EXPECT_EQ(t2_after.c_lflag, static_cast<uint32_t>(ISIG));
    EXPECT_EQ(t2_after.c_cc[VEOF], 0x1a);
    EXPECT_EQ(t2_after.c_ispeed, 38400u);
    EXPECT_EQ(t2_after.c_ospeed, 38400u);

    struct winsize ws = {};
    ASSERT_THAT(ioctl(client.get(), TIOCGWINSZ, &ws), SyscallSucceeds());
    EXPECT_EQ(ws.ws_row, 24);
    EXPECT_EQ(ws.ws_col, 80);

    pid_t pgrp = 0;
    EXPECT_THAT(ioctl(client.get(), TIOCGPGRP, &pgrp),
                SyscallFailsWithErrno(ENOTTY));

    // Poll falls back to always readable/writable when FUSE_POLL is absent.
    struct pollfd pfd = {.fd = client.get(), .events = POLLIN | POLLOUT};
    ASSERT_THAT(RetryEINTR(poll)(&pfd, 1, 1000), SyscallSucceedsWithValue(1));
    EXPECT_NE(pfd.revents & POLLIN, 0);
    EXPECT_NE(pfd.revents & POLLOUT, 0);

    // Direct I/O read & write + FOPEN_NONSEEKABLE.
    char rbuf[64] = {};
    ASSERT_THAT(RetryEINTR(read)(client.get(), rbuf, sizeof(rbuf)),
                SyscallSucceedsWithValue(16));
    EXPECT_EQ(std::string(rbuf, 16), "hello from cuse\n");
    ASSERT_THAT(RetryEINTR(read)(client.get(), rbuf, sizeof(rbuf)),
                SyscallSucceedsWithValue(0));

    const char wmsg[] = "client-write";
    ASSERT_THAT(RetryEINTR(write)(client.get(), wmsg, sizeof(wmsg) - 1),
                SyscallSucceedsWithValue(sizeof(wmsg) - 1));
    // lseek on a CUSE device is a no-op that returns 0, even with
    // FOPEN_NONSEEKABLE.
    EXPECT_THAT(lseek(client.get(), 16, SEEK_SET), SyscallSucceedsWithValue(0));
  }

  uint64_t one = 1;
  ASSERT_THAT(write(stop_fd.get(), &one, sizeof(one)),
              SyscallSucceedsWithValue(sizeof(one)));
  server.Join();
  cuse_fd.reset();

  EXPECT_THAT(stat(dev_path.c_str(), &dev_st), SyscallFailsWithErrno(ENOENT));

  std::lock_guard<std::mutex> lock(mu);
  EXPECT_EQ(written, "client-write");
  EXPECT_GE(tcgets_retries, 2);
  EXPECT_GE(tcsetsw_retries, 1);
  EXPECT_GE(winsz_retries, 1);
  EXPECT_GE(tcgets2_retries, 1);
  if (!IsRunningWithSaveRestore()) {
    // 2 explicit TCGETS + 1 explicit TCGETS2 + isatty() + tcgetattr() = 5.
    EXPECT_EQ(tcgets_retries + tcgets2_retries, 5);
    EXPECT_EQ(tcsetsw_retries, 1);
    EXPECT_EQ(winsz_retries, 1);
  }
}

TEST(CuseTest, InvalidDevNamesRejected) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  auto probe = OpenCuseOrSkip();
  SKIP_IF(!probe.has_value());
  probe.reset();

  // 1. Short CUSE_INIT reply fails writev(2) directly with EINVAL.
  {
    auto fd = OpenCuseOrSkip();
    ASSERT_TRUE(fd.has_value());
    std::vector<char> req_buf(kCuseReadBufSize);
    ssize_t n = RetryEINTR(read)(fd->get(), req_buf.data(), req_buf.size());
    ASSERT_THAT(n, SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));
    const auto* hdr = reinterpret_cast<const fuse_in_header*>(req_buf.data());
    uint32_t short_payload = 0;
    fuse_out_header out_hdr = {
        .len = static_cast<uint32_t>(sizeof(out_hdr) + sizeof(short_payload)),
        .error = 0,
        .unique = hdr->unique,
    };
    struct iovec iov[] = {
        {.iov_base = &out_hdr, .iov_len = sizeof(out_hdr)},
        {.iov_base = &short_payload, .iov_len = sizeof(short_payload)},
    };
    EXPECT_THAT(writev(fd->get(), iov, 2), SyscallFailsWithErrno(EINVAL));
  }

  // 2. Semantic CUSE_INIT rejections consume the reply and abort the channel
  // so the next read(2) fails with ENODEV and no /dev node is created.
  std::vector<std::pair<std::string, std::string>> bad_cases = {
      {"FOO=bar" + std::string(1, '\0'), ""},
      {"DEVNAME=" + std::string(1, '\0'), ""},
  };
  if (IsRunningOnGvisor()) {
    // gVisor strictly rejects path traversal, absolute names, and collisions
    // with pre-existing /dev nodes; Linux accepts any non-empty DEVNAME.
    bad_cases.emplace_back("DEVNAME=../escape" + std::string(1, '\0'),
                           "/escape");
    bad_cases.emplace_back("DEVNAME=/abs" + std::string(1, '\0'), "/dev/abs");
    bad_cases.emplace_back("DEVNAME=cuse" + std::string(1, '\0'), "");
  }
  for (const auto& [info, forbidden_path] : bad_cases) {
    auto fd = OpenCuseOrSkip();
    ASSERT_TRUE(fd.has_value());
    ASSERT_NO_ERRNO(CuseInit(fd->get(), info, 0));
    std::vector<char> buf(kCuseReadBufSize);
    EXPECT_THAT(RetryEINTR(read)(fd->get(), buf.data(), buf.size()),
                SyscallFailsWithErrno(ENODEV));
    if (!forbidden_path.empty()) {
      struct stat st = {};
      EXPECT_THAT(stat(forbidden_path.c_str(), &st),
                  SyscallFailsWithErrno(ENOENT));
    }
  }

  if (IsRunningOnGvisor()) {
    // Explicit non-zero dev_major is rejected on gVisor.
    auto fd = OpenCuseOrSkip();
    ASSERT_TRUE(fd.has_value());
    ASSERT_NO_ERRNO(CuseInit(fd->get(),
                             "DEVNAME=cuse_fixed_maj" + std::string(1, '\0'), 0,
                             /*dev_major=*/60));
    std::vector<char> buf(kCuseReadBufSize);
    EXPECT_THAT(RetryEINTR(read)(fd->get(), buf.data(), buf.size()),
                SyscallFailsWithErrno(ENODEV));
    struct stat st = {};
    EXPECT_THAT(stat("/dev/cuse_fixed_maj", &st),
                SyscallFailsWithErrno(ENOENT));
  }

  struct stat st = {};
  EXPECT_THAT(stat("/dev/cuse", &st), SyscallSucceeds());
}

TEST(CuseTest, RestrictedModeRejectsIoctlRetry) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  auto cuse_fd = OpenCuseOrSkip();
  SKIP_IF(!cuse_fd.has_value());

  const std::string dev_name = "cuse_restricted0";
  const std::string dev_path = "/dev/" + dev_name;
  ASSERT_NO_ERRNO(CuseInit(cuse_fd->get(),
                           "DEVNAME=" + dev_name + std::string(1, '\0'),
                           0 /* no CUSE_UNRESTRICTED_IOCTL */));

  bool saw_ioctl = false;
  uint32_t seen_ioctl_flags = 0;
  const FileDescriptor stop_fd = ASSERT_NO_ERRNO_AND_VALUE(NewEventFD());
  ScopedThread server([&]() {
    RunCuseServer(cuse_fd->get(), stop_fd.get(),
                  [&](int fd, const fuse_in_header& hdr, const char* body,
                      size_t) -> bool {
                    switch (hdr.opcode) {
                      case FUSE_OPEN: {
                        fuse_open_out out = {.fh = 1};
                        CuseRespond(fd, hdr.unique, &out, sizeof(out));
                        return true;
                      }
                      case FUSE_IOCTL: {
                        fuse_ioctl_in in = {};
                        std::memcpy(&in, body, sizeof(in));
                        saw_ioctl = true;
                        seen_ioctl_flags = in.flags;
                        CuseRespondIoctlRetry(fd, hdr.unique, {},
                                              {{.base = in.arg, .len = 36}});
                        return true;
                      }
                      case FUSE_RELEASE:
                        CuseRespond(fd, hdr.unique);
                        return true;
                      default:
                        CuseRespond(fd, hdr.unique, nullptr, 0, -ENOSYS);
                        return true;
                    }
                  });
  });

  {
    const FileDescriptor client =
        ASSERT_NO_ERRNO_AND_VALUE(Open(dev_path, O_RDWR));
    KernelTermios36 t = {};
    EXPECT_THAT(ioctl(client.get(), TCGETS, &t), SyscallFailsWithErrno(EIO));
  }

  uint64_t one = 1;
  ASSERT_THAT(write(stop_fd.get(), &one, sizeof(one)),
              SyscallSucceedsWithValue(sizeof(one)));
  server.Join();
  EXPECT_TRUE(saw_ioctl);
  EXPECT_EQ(seen_ioctl_flags & FUSE_IOCTL_UNRESTRICTED, 0u);
}

TEST(CuseTest, ServerCloseAbortsBlockedRead) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  auto cuse_fd = OpenCuseOrSkip();
  SKIP_IF(!cuse_fd.has_value());

  const std::string dev_name = "cuse_abort0";
  const std::string dev_path = "/dev/" + dev_name;
  ASSERT_NO_ERRNO(CuseInit(cuse_fd->get(),
                           "DEVNAME=" + dev_name + std::string(1, '\0'), 0));

  // Disable cooperative saves while synchronizing the blocked read and server
  // close; otherwise an autosave stop abandons the FUSE_READ before close.
  DisableSave ds;
  ScopedThread server([&]() {
    std::vector<char> req_buf(kCuseReadBufSize);
    while (!::testing::Test::HasFatalFailure()) {
      ssize_t res =
          RetryEINTR(read)(cuse_fd->get(), req_buf.data(), req_buf.size());
      ASSERT_THAT(res, SyscallSucceedsWithValue(Ge(sizeof(fuse_in_header))));
      const auto& hdr =
          *reinterpret_cast<const fuse_in_header*>(req_buf.data());
      if (hdr.opcode == FUSE_INTERRUPT) continue;
      if (hdr.opcode == FUSE_OPEN) {
        fuse_open_out out = {.fh = 1};
        CuseRespond(cuse_fd->get(), hdr.unique, &out, sizeof(out));
      } else if (hdr.opcode == FUSE_READ) {
        // Close /dev/cuse without replying to abort the blocked client read.
        cuse_fd.reset();
        return;
      } else {
        CuseRespond(cuse_fd->get(), hdr.unique);
      }
    }
  });

  const FileDescriptor client =
      ASSERT_NO_ERRNO_AND_VALUE(Open(dev_path, O_RDONLY));
  char buf[32];
  ssize_t r = RetryEINTR(read)(client.get(), buf, sizeof(buf));
  int err = errno;
  EXPECT_EQ(r, -1);
  EXPECT_EQ(err, ECONNABORTED);
  server.Join();
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
