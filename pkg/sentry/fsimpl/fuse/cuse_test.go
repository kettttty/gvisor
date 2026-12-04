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

package fuse

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/dev"
	"gvisor.dev/gvisor/pkg/sentry/fsimpl/testutil"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/state"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func setupCUSE(t *testing.T) (*testutil.System, *kernel.Task, context.Context) {
	t.Helper()
	s := setup(t)
	k := kernel.KernelFromContext(s.Ctx)
	creds := auth.CredentialsFromContext(s.Ctx)

	k.VFS().MustRegisterFilesystemType(dev.Name, &dev.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{
		AllowUserMount: true,
	})
	if err := Register(k.VFS()); err != nil {
		t.Fatalf("fuse.Register failed: %v", err)
	}

	tc := k.NewThreadGroup(k.RootPIDNamespace(), kernel.NewSignalHandlers(), linux.SIGCHLD, k.GlobalInit().Limits())
	task, err := testutil.CreateTask(s.Ctx, "cuse-task", tc, s.MntNs, s.Root, s.Root)
	if err != nil {
		t.Fatalf("CreateTask failed: %v", err)
	}
	ctx := vfs.WithMountNamespace(context.WithValue(s.Ctx, kernel.CtxTask, task), s.MntNs)

	devPop := vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse("/dev"),
	}
	if err := s.VFS.MkdirAt(ctx, creds, &devPop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(/dev) failed: %v", err)
	}
	if _, err := s.VFS.MountAt(ctx, creds, "dev", &devPop, dev.Name, &vfs.MountOptions{}); err != nil {
		t.Fatalf("MountAt(/dev) failed: %v", err)
	}
	return s, task, ctx
}

func readCUSEInitReq(ctx context.Context, t *testing.T, cuseFD *vfs.FileDescription) linux.FUSEHeaderIn {
	t.Helper()
	inBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
	stop := make(chan struct{})
	n, _, err := readDevPacket(ctx, cuseFD, inBuf, stop)
	if err != nil {
		t.Fatalf("read CUSE_INIT failed: %v", err)
	}
	if n < int64(linux.SizeOfFUSEHeaderIn)+int64((*linux.CUSEInitIn)(nil).SizeBytes()) {
		t.Fatalf("short CUSE_INIT request: %d bytes", n)
	}
	var hdr linux.FUSEHeaderIn
	pos := hdr.UnmarshalUnsafe(inBuf[:n])
	if hdr.Opcode != linux.CUSE_INIT {
		t.Fatalf("first opcode = %d, want CUSE_INIT (%d)", hdr.Opcode, linux.CUSE_INIT)
	}
	var initIn linux.CUSEInitIn
	initIn.UnmarshalUnsafe(pos)
	if initIn.Major != linux.FUSE_KERNEL_VERSION {
		t.Errorf("CUSE_INIT major = %d, want %d", initIn.Major, linux.FUSE_KERNEL_VERSION)
	}
	if initIn.Flags&linux.CUSE_UNRESTRICTED_IOCTL == 0 {
		t.Errorf("CUSE_INIT flags = %#x, want CUSE_UNRESTRICTED_IOCTL set", initIn.Flags)
	}
	return hdr
}

func doCUSEInit(ctx context.Context, t *testing.T, cuseFD *vfs.FileDescription, out linux.CUSEInitOut, devInfo []byte) error {
	t.Helper()
	hdr := readCUSEInitReq(ctx, t, cuseFD)
	reply := make([]byte, out.SizeBytes()+len(devInfo))
	p := out.MarshalUnsafe(reply)
	copy(p, devInfo)
	return writeDevReply(ctx, cuseFD, hdr.Unique, 0, reply)
}

func TestCUSEUnrestrictedIoctlAndReadWrite(t *testing.T) {
	s, task, ctx := setupCUSE(t)
	defer s.Destroy()
	creds := task.Credentials()

	// Verify /dev/cuse exists with 10:203 and mode 0600.
	cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}
	st, err := s.VFS.StatAt(ctx, creds, &cusePop, &vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE})
	if err != nil {
		t.Fatalf("StatAt(/dev/cuse) failed: %v", err)
	}
	if st.RdevMajor != linux.MISC_MAJOR || st.RdevMinor != cuseDevMinor {
		t.Fatalf("/dev/cuse rdev = %d:%d, want %d:%d", st.RdevMajor, st.RdevMinor, linux.MISC_MAJOR, cuseDevMinor)
	}
	if wantMode := uint16(linux.S_IFCHR | 0600); st.Mode != wantMode {
		t.Fatalf("/dev/cuse mode = %#o, want %#o", st.Mode, wantMode)
	}

	cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(/dev/cuse) failed: %v", err)
	}

	initOut := linux.CUSEInitOut{
		Major:    linux.FUSE_KERNEL_VERSION,
		Minor:    linux.FUSE_KERNEL_MINOR_VERSION,
		Flags:    linux.CUSE_UNRESTRICTED_IOCTL,
		MaxRead:  0, // exercises MaxRead=0 clamp to fuseMinMaxRead (4096)
		MaxWrite: 65536,
		DevMajor: 0, // dynamic major allocation
		DevMinor: 0,
	}
	if err := doCUSEInit(ctx, t, cuseFD, initOut, []byte("DEVNAME=fake_tty0\x00")); err != nil {
		t.Fatalf("CUSE_INIT reply failed: %v", err)
	}
	if got := cuseFD.Impl().(*cuseChannelFD).cuse.conn.maxRead; got != fuseMinMaxRead {
		t.Errorf("conn.maxRead with MaxRead=0 = %d, want %d", got, fuseMinMaxRead)
	}

	// Verify /dev/fake_tty0 was created dynamically in the opener's /dev mount,
	// and is NOT auto-created in a subsequent fsimpl/dev mount.
	devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/fake_tty0")}
	devStat, err := s.VFS.StatAt(ctx, creds, &devPop, &vfs.StatOptions{Mask: linux.STATX_TYPE | linux.STATX_MODE})
	if err != nil {
		t.Fatalf("StatAt(/dev/fake_tty0) failed: %v", err)
	}
	if linux.FileMode(devStat.Mode).FileType() != linux.S_IFCHR {
		t.Fatalf("/dev/fake_tty0 mode = %#o, want char device", devStat.Mode)
	}
	if devStat.RdevMajor == 0 {
		t.Fatalf("/dev/fake_tty0 major = 0, want dynamically allocated major")
	}

	dev2Pop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev2")}
	if err := s.VFS.MkdirAt(ctx, creds, &dev2Pop, &vfs.MkdirOptions{Mode: 0755}); err != nil {
		t.Fatalf("MkdirAt(/dev2) failed: %v", err)
	}
	if _, err := s.VFS.MountAt(ctx, creds, "dev2", &dev2Pop, dev.Name, &vfs.MountOptions{}); err != nil {
		t.Fatalf("MountAt(/dev2) failed: %v", err)
	}
	if _, err := s.VFS.StatAt(ctx, creds, &vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev2/cuse")}, &vfs.StatOptions{}); err != nil {
		t.Errorf("StatAt(/dev2/cuse) failed: %v", err)
	}
	if _, err := s.VFS.StatAt(ctx, creds, &vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev2/fake_tty0")}, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("StatAt(/dev2/fake_tty0) = %v, want ENOENT (no stale CUSE node in new dev mount)", err)
	}

	// Start fake CUSE daemon serving open/read/write/ioctl/release.
	initialTermios := linux.Termios{
		InputFlags:   linux.ICRNL | linux.IXON,
		OutputFlags:  linux.OPOST | linux.ONLCR,
		ControlFlags: linux.B38400 | linux.CS8 | linux.CREAD,
		LocalFlags:   linux.ISIG | linux.ICANON | linux.ECHO,
	}
	initialTermios.ControlCharacters[linux.VEOF] = 4
	initialTermios.ControlCharacters[linux.VINTR] = 3
	winsize := linux.Winsize{Row: 40, Col: 120}

	var (
		mu             sync.Mutex
		storedTermios  = initialTermios
		tcgetsRetries  int
		tcsetsRetries  int
		winszRetries   int
		tcgets2Retries int
		readSizes      []uint32
		readOffsets    []uint64
		writeOffsets   []uint64
		writtenData    []byte
		gotRelease     bool
		releaseOnce    sync.Once
	)
	releaseSeen := make(chan struct{})
	const expectedFh = uint64(0x42)

	readChunks := [][]byte{[]byte("hello from cuse\n"), nil}
	readIdx := 0

	stopServer := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		inBuf := make([]byte, 128*1024)
		for {
			n, stopped, err := readDevPacket(ctx, cuseFD, inBuf, stopServer)
			if stopped {
				return
			}
			if err != nil {
				t.Errorf("server Read failed: %v", err)
				return
			}
			var hdr linux.FUSEHeaderIn
			body := hdr.UnmarshalUnsafe(inBuf[:n])

			switch hdr.Opcode {
			case linux.FUSE_OPEN:
				out := linux.FUSEOpenOut{
					Fh:       expectedFh,
					OpenFlag: linux.FOPEN_DIRECT_IO | linux.FOPEN_NONSEEKABLE,
				}
				buf := make([]byte, out.SizeBytes())
				out.MarshalUnsafe(buf)
				if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, buf); err != nil {
					t.Errorf("write FUSE_OPEN reply: %v", err)
					return
				}

			case linux.FUSE_IOCTL:
				var in linux.FUSEIoctlIn
				inPayload := in.UnmarshalUnsafe(body)
				if in.Fh != expectedFh {
					t.Errorf("FUSE_IOCTL fh = %#x, want %#x", in.Fh, expectedFh)
				}
				if in.Flags&linux.FUSE_IOCTL_UNRESTRICTED == 0 {
					t.Errorf("FUSE_IOCTL flags = %#x, want FUSE_IOCTL_UNRESTRICTED", in.Flags)
				}

				switch in.Cmd {
				case linux.TCGETS:
					termiosSize := uint32((*linux.Termios)(nil).SizeBytes())
					if in.OutSize < termiosSize {
						mu.Lock()
						tcgetsRetries++
						mu.Unlock()
						retry := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: uint64(termiosSize)}})
						if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, retry); err != nil {
							t.Errorf("write TCGETS retry: %v", err)
							return
						}
						continue
					}
					mu.Lock()
					cur := storedTermios
					mu.Unlock()
					raw := make([]byte, cur.SizeBytes())
					cur.MarshalUnsafe(raw)
					if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, marshalIoctlFinal(0, raw)); err != nil {
						t.Errorf("write TCGETS reply: %v", err)
						return
					}

				case linux.TCSETS:
					termiosSize := uint32((*linux.Termios)(nil).SizeBytes())
					if in.InSize < termiosSize {
						mu.Lock()
						tcsetsRetries++
						mu.Unlock()
						retry := marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: uint64(termiosSize)}}, nil)
						if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, retry); err != nil {
							t.Errorf("write TCSETS retry: %v", err)
							return
						}
						continue
					}
					var updated linux.Termios
					updated.UnmarshalUnsafe(inPayload[:termiosSize])
					mu.Lock()
					storedTermios = updated
					mu.Unlock()
					if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, marshalIoctlFinal(0, nil)); err != nil {
						t.Errorf("write TCSETS reply: %v", err)
						return
					}

				case linux.TIOCGWINSZ:
					wsSize := uint32((*linux.Winsize)(nil).SizeBytes())
					if in.OutSize < wsSize {
						mu.Lock()
						winszRetries++
						mu.Unlock()
						retry := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: uint64(wsSize)}})
						if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, retry); err != nil {
							t.Errorf("write TIOCGWINSZ retry: %v", err)
							return
						}
						continue
					}
					raw := make([]byte, winsize.SizeBytes())
					winsize.MarshalUnsafe(raw)
					if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, marshalIoctlFinal(0, raw)); err != nil {
						t.Errorf("write TIOCGWINSZ reply: %v", err)
						return
					}

				case linux.TCGETS2:
					ktSize := uint32((*linux.KernelTermios)(nil).SizeBytes())
					if in.OutSize < ktSize {
						mu.Lock()
						tcgets2Retries++
						mu.Unlock()
						retry := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: uint64(ktSize)}})
						_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, retry)
						continue
					}
					var kt linux.KernelTermios
					mu.Lock()
					kt.FromTermios(storedTermios)
					mu.Unlock()
					kt.InputSpeed = 38400
					kt.OutputSpeed = 38400
					raw := make([]byte, kt.SizeBytes())
					kt.MarshalUnsafe(raw)
					if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, marshalIoctlFinal(0, raw)); err != nil {
						t.Errorf("write TCGETS2 reply: %v", err)
						return
					}

				default:
					if err := writeDevReply(ctx, cuseFD, hdr.Unique, -int32(unix.ENOSYS), nil); err != nil {
						t.Errorf("write ENOSYS reply: %v", err)
						return
					}
				}

			case linux.FUSE_READ:
				var in linux.FUSEReadIn
				in.UnmarshalUnsafe(body)
				mu.Lock()
				readSizes = append(readSizes, in.Size)
				readOffsets = append(readOffsets, in.Offset)
				var chunk []byte
				if readIdx < len(readChunks) {
					chunk = readChunks[readIdx]
					readIdx++
				}
				mu.Unlock()
				if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, chunk); err != nil {
					t.Errorf("write FUSE_READ reply: %v", err)
					return
				}

			case linux.FUSE_WRITE:
				var in linux.FUSEWriteIn
				data := in.UnmarshalUnsafe(body)
				mu.Lock()
				writeOffsets = append(writeOffsets, in.Offset)
				writtenData = append(writtenData, data[:in.Size]...)
				mu.Unlock()
				out := linux.FUSEWriteOut{Size: in.Size}
				buf := make([]byte, out.SizeBytes())
				out.MarshalUnsafe(buf)
				if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, buf); err != nil {
					t.Errorf("write FUSE_WRITE reply: %v", err)
					return
				}

			case linux.FUSE_RELEASE:
				mu.Lock()
				gotRelease = true
				mu.Unlock()
				_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, nil)
				releaseOnce.Do(func() { close(releaseSeen) })

			default:
				t.Errorf("unexpected opcode %d", hdr.Opcode)
				_ = writeDevReply(ctx, cuseFD, hdr.Unique, -int32(unix.ENOSYS), nil)
			}
		}
	}()

	// Client opens /dev/fake_tty0.
	clientFD, err := s.VFS.OpenAt(ctx, creds, &devPop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(/dev/fake_tty0) failed: %v", err)
	}

	userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
	callIoctl := func(cmd uint32, addr uintptr) (uintptr, error) {
		var args arch.SyscallArguments
		args[1] = arch.SyscallArgument{Value: uintptr(cmd)}
		args[2] = arch.SyscallArgument{Value: addr}
		return clientFD.Ioctl(ctx, userMem, 0, args)
	}

	// 1. TCGETS (unencoded 0x5401) round-trips 36-byte Termios via FUSE_IOCTL_RETRY.
	const termiosAddr = 64
	if ret, err := callIoctl(linux.TCGETS, termiosAddr); err != nil || ret != 0 {
		t.Fatalf("ioctl(TCGETS) = (%d, %v), want (0, nil)", ret, err)
	}
	var gotTermios linux.Termios
	gotTermios.UnmarshalUnsafe(userMem.Bytes[termiosAddr : termiosAddr+gotTermios.SizeBytes()])
	if gotTermios != initialTermios {
		t.Errorf("TCGETS = %+v, want %+v", gotTermios, initialTermios)
	}

	// 2. TCSETS (unencoded 0x5402) copies 36-byte Termios in via FUSE_IOCTL_RETRY.
	wantUpdated := initialTermios
	wantUpdated.LocalFlags &^= linux.ICANON | linux.ECHO
	wantUpdated.ControlCharacters[linux.VEOF] = 0x1a
	wantUpdated.MarshalUnsafe(userMem.Bytes[termiosAddr : termiosAddr+wantUpdated.SizeBytes()])
	if ret, err := callIoctl(linux.TCSETS, termiosAddr); err != nil || ret != 0 {
		t.Fatalf("ioctl(TCSETS) = (%d, %v), want (0, nil)", ret, err)
	}

	// Re-read with TCGETS to verify persistence.
	clear(userMem.Bytes[termiosAddr : termiosAddr+gotTermios.SizeBytes()])
	if ret, err := callIoctl(linux.TCGETS, termiosAddr); err != nil || ret != 0 {
		t.Fatalf("second ioctl(TCGETS) = (%d, %v), want (0, nil)", ret, err)
	}
	gotTermios.UnmarshalUnsafe(userMem.Bytes[termiosAddr : termiosAddr+gotTermios.SizeBytes()])
	if gotTermios != wantUpdated {
		t.Errorf("second TCGETS = %+v, want %+v", gotTermios, wantUpdated)
	}

	// 3. TIOCGWINSZ (unencoded 0x5413) round-trips 8-byte Winsize via FUSE_IOCTL_RETRY.
	const wsAddr = 256
	if ret, err := callIoctl(linux.TIOCGWINSZ, wsAddr); err != nil || ret != 0 {
		t.Fatalf("ioctl(TIOCGWINSZ) = (%d, %v), want (0, nil)", ret, err)
	}
	var gotWS linux.Winsize
	gotWS.UnmarshalUnsafe(userMem.Bytes[wsAddr : wsAddr+gotWS.SizeBytes()])
	if gotWS != winsize {
		t.Errorf("TIOCGWINSZ = %+v, want %+v", gotWS, winsize)
	}

	// 4. TCGETS2 (encoded _IOR 44 bytes) also uses FUSE_IOCTL_RETRY in unrestricted mode.
	const ktAddr = 512
	if ret, err := callIoctl(linux.TCGETS2, ktAddr); err != nil || ret != 0 {
		t.Fatalf("ioctl(TCGETS2) = (%d, %v), want (0, nil)", ret, err)
	}
	var gotKT linux.KernelTermios
	gotKT.UnmarshalUnsafe(userMem.Bytes[ktAddr : ktAddr+gotKT.SizeBytes()])
	if gotKT.ToTermios() != wantUpdated || gotKT.InputSpeed != 38400 || gotKT.OutputSpeed != 38400 {
		t.Errorf("TCGETS2 = %+v, want termios %+v speeds 38400", gotKT, wantUpdated)
	}

	// 5. Unknown ioctl: ENOSYS from server maps to ENOTTY.
	if _, err := callIoctl(0x9999, 0); !linuxerr.Equals(linuxerr.ENOTTY, err) {
		t.Errorf("unknown ioctl error = %v, want ENOTTY", err)
	}

	// Verify retry counts: all unrestricted ioctls (including TCGETS2) used FUSE_IOCTL_RETRY.
	mu.Lock()
	if tcgetsRetries != 2 || tcsetsRetries != 1 || winszRetries != 1 || tcgets2Retries != 1 {
		t.Errorf("retry counts: tcgets=%d (want 2), tcsets=%d (want 1), winsz=%d (want 1), tcgets2=%d (want 1)",
			tcgetsRetries, tcsetsRetries, winszRetries, tcgets2Retries)
	}
	mu.Unlock()

	// 6. Direct-I/O Read: exact size (100 bytes, not page-rounded), offset 0, short read returns immediately, then EOF.
	readBuf := make([]byte, 100)
	n, err := clientFD.Read(ctx, usermem.BytesIOSequence(readBuf), vfs.ReadOptions{})
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if got := string(readBuf[:n]); got != "hello from cuse\n" {
		t.Errorf("Read = %q, want %q", got, "hello from cuse\n")
	}
	n, err = clientFD.PRead(ctx, usermem.BytesIOSequence(readBuf), 512, vfs.ReadOptions{})
	if n != 0 || err != io.EOF {
		t.Errorf("second PRead = (%d, %v), want (0, io.EOF)", n, err)
	}
	mu.Lock()
	if len(readSizes) != 2 || readSizes[0] != 100 || readSizes[1] != 100 {
		t.Errorf("FUSE_READ sizes = %v, want [100 100]", readSizes)
	}
	if len(readOffsets) != 2 || readOffsets[0] != 0 || readOffsets[1] != 0 {
		t.Errorf("FUSE_READ offsets = %v, want [0 0]", readOffsets)
	}
	readSizes = nil
	readOffsets = nil
	readChunks = [][]byte{
		bytes.Repeat([]byte("a"), fuseMinMaxRead),
		bytes.Repeat([]byte("b"), fuseMinMaxRead),
	}
	readIdx = 0
	mu.Unlock()

	// Multi-chunk single Read (8192 bytes with MaxRead=4096) starts at offset 0
	// and advances the per-chunk offset to 4096 within the syscall.
	multiReadBuf := make([]byte, 2*fuseMinMaxRead)
	n, err = clientFD.Read(ctx, usermem.BytesIOSequence(multiReadBuf), vfs.ReadOptions{})
	if err != nil || n != int64(len(multiReadBuf)) {
		t.Fatalf("multi-chunk Read = (%d, %v), want (%d, nil)", n, err, len(multiReadBuf))
	}
	if !bytes.Equal(multiReadBuf[:fuseMinMaxRead], bytes.Repeat([]byte("a"), fuseMinMaxRead)) ||
		!bytes.Equal(multiReadBuf[fuseMinMaxRead:], bytes.Repeat([]byte("b"), fuseMinMaxRead)) {
		t.Errorf("multi-chunk Read data mismatch")
	}
	mu.Lock()
	if len(readSizes) != 2 || readSizes[0] != fuseMinMaxRead || readSizes[1] != fuseMinMaxRead {
		t.Errorf("multi-chunk FUSE_READ sizes = %v, want [%d %d]", readSizes, fuseMinMaxRead, fuseMinMaxRead)
	}
	if len(readOffsets) != 2 || readOffsets[0] != 0 || readOffsets[1] != fuseMinMaxRead {
		t.Errorf("multi-chunk FUSE_READ offsets = %v, want [0 %d]", readOffsets, fuseMinMaxRead)
	}
	mu.Unlock()

	// 7. Write + PWrite start each syscall at offset 0.
	wantWrite := []byte("from client")
	wn, err := clientFD.Write(ctx, usermem.BytesIOSequence(wantWrite[:5]), vfs.WriteOptions{})
	if err != nil || wn != 5 {
		t.Fatalf("Write = (%d, %v), want (5, nil)", wn, err)
	}
	wn, err = clientFD.PWrite(ctx, usermem.BytesIOSequence(wantWrite[5:]), 256, vfs.WriteOptions{})
	if err != nil || wn != int64(len(wantWrite)-5) {
		t.Fatalf("PWrite = (%d, %v), want (%d, nil)", wn, err, len(wantWrite)-5)
	}
	mu.Lock()
	if !bytes.Equal(writtenData, wantWrite) {
		t.Errorf("FUSE_WRITE payload = %q, want %q", writtenData, wantWrite)
	}
	if len(writeOffsets) != 2 || writeOffsets[0] != 0 || writeOffsets[1] != 0 {
		t.Errorf("FUSE_WRITE offsets = %v, want [0 0]", writeOffsets)
	}
	mu.Unlock()

	// 8. Seek always returns offset 0.
	if off, err := clientFD.Seek(ctx, 123, linux.SEEK_SET); err != nil || off != 0 {
		t.Errorf("Seek on CUSE device = (%d, %v), want (0, nil)", off, err)
	}

	// 9. Poll / epoll fallback reports always readable & writable.
	wantEvents := waiter.ReadableEvents | waiter.WritableEvents
	if got := clientFD.Readiness(wantEvents); got != wantEvents {
		t.Errorf("Readiness = %#x, want %#x", got, wantEvents)
	}
	epfd, err := s.VFS.NewEpollInstanceFD(ctx)
	if err != nil {
		t.Fatalf("NewEpollInstanceFD failed: %v", err)
	}
	ep := epfd.Impl().(*vfs.EpollInstance)
	if err := ep.AddInterest(clientFD, 7, linux.EpollEvent{Events: linux.EPOLLIN | linux.EPOLLOUT}); err != nil {
		t.Fatalf("epoll AddInterest failed: %v", err)
	}
	events := ep.ReadEvents(nil, 4)
	if len(events) != 1 || events[0].Events != (linux.EPOLLIN|linux.EPOLLOUT) {
		t.Errorf("epoll events = %+v, want single EPOLLIN|EPOLLOUT", events)
	}
	epfd.DecRef(ctx)

	// 10. fchmod (SetStat) on an unlinked cuseFileFD updates the tmpfs dentry mode.
	if err := s.VFS.UnlinkAt(ctx, creds, &devPop); err != nil {
		t.Fatalf("UnlinkAt(/dev/fake_tty0): %v", err)
	}
	if err := clientFD.SetStat(ctx, vfs.SetStatOptions{
		Stat: linux.Statx{Mask: linux.STATX_MODE, Mode: 0444},
	}); err != nil {
		t.Fatalf("clientFD.SetStat(0444) after unlink failed: %v", err)
	}
	k := kernel.KernelFromContext(s.Ctx)
	unprivCreds := auth.NewUserCredentials(1000, 1000, nil, nil, k.RootUserNamespace())
	reopenPop := vfs.PathOperation{
		Root:  s.Root,
		Start: clientFD.VirtualDentry(),
	}
	reopenedRD, err := s.VFS.OpenAt(auth.ContextWithCredentials(ctx, unprivCreds), unprivCreds, &reopenPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
	if err != nil {
		t.Fatalf("unprivileged O_RDONLY reopen of fchmod(0444) unlinked CUSE fd failed: %v", err)
	}
	reopenedRD.DecRef(ctx)
	if wrFD, err := s.VFS.OpenAt(auth.ContextWithCredentials(ctx, unprivCreds), unprivCreds, &reopenPop, &vfs.OpenOptions{Flags: linux.O_WRONLY}); !linuxerr.Equals(linuxerr.EACCES, err) {
		if wrFD != nil {
			wrFD.DecRef(ctx)
		}
		t.Errorf("unprivileged O_WRONLY reopen of 0444 CUSE fd = %v, want EACCES", err)
	}

	// 11. Close clientFD -> OnClose sends NO FUSE_FLUSH; DecRef queues FUSE_RELEASE.
	if err := clientFD.OnClose(ctx); err != nil {
		t.Errorf("clientFD.OnClose failed: %v", err)
	}
	clientFD.DecRef(ctx)

	select {
	case <-releaseSeen:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for FUSE_RELEASE")
	}

	// Shut down server and close /dev/cuse -> unregisters device.
	close(stopServer)
	<-serverDone
	cuseFD.DecRef(ctx)

	mu.Lock()
	if !gotRelease {
		t.Errorf("expected FUSE_RELEASE on client close")
	}
	mu.Unlock()

	if _, err := s.VFS.StatAt(ctx, creds, &devPop, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("StatAt(/dev/fake_tty0) after server close = %v, want ENOENT", err)
	}
	if s.VFS.IsDeviceRegistered(vfs.CharDevice, devStat.RdevMajor, devStat.RdevMinor) {
		t.Errorf("char device (%d:%d) still registered after server close", devStat.RdevMajor, devStat.RdevMinor)
	}
}

func TestCUSEDynamicDevicesUseDistinctMajors(t *testing.T) {
	s, task, ctx := setupCUSE(t)
	defer s.Destroy()
	creds := task.Credentials()
	cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}
	initOut := linux.CUSEInitOut{
		Major: linux.FUSE_KERNEL_VERSION,
		Minor: linux.FUSE_KERNEL_MINOR_VERSION,
	}

	// As in Linux, each DevMajor=0, DevMinor=0 device gets its own dynamic
	// major with minor 0.
	const count = 3
	fds := make([]*vfs.FileDescription, 0, count)
	majors := make(map[uint32]struct{})
	var firstMajor uint32
	for i := 0; i < count; i++ {
		fd, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("iter %d: OpenAt(/dev/cuse): %v", i, err)
		}
		fds = append(fds, fd)
		name := fmt.Sprintf("many_cuse_%d", i)
		if err := doCUSEInit(ctx, t, fd, initOut, []byte("DEVNAME="+name+"\x00")); err != nil {
			t.Fatalf("iter %d: doCUSEInit: %v", i, err)
		}
		st, err := s.VFS.StatAt(ctx, creds, &vfs.PathOperation{
			Root:  s.Root,
			Start: s.Root,
			Path:  fspath.Parse("/dev/" + name),
		}, &vfs.StatOptions{})
		if err != nil {
			t.Fatalf("iter %d: StatAt(/dev/%s): %v", i, name, err)
		}
		if _, ok := majors[st.RdevMajor]; ok {
			t.Fatalf("iter %d: RdevMajor %d reused", i, st.RdevMajor)
		}
		if st.RdevMinor != 0 {
			t.Fatalf("iter %d: RdevMinor = %d, want 0", i, st.RdevMinor)
		}
		majors[st.RdevMajor] = struct{}{}
		if i == 0 {
			firstMajor = st.RdevMajor
		}
	}

	linkPop := vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse(fmt.Sprintf("/dev/char/%d:0", firstMajor)),
	}
	target, err := s.VFS.ReadlinkAt(ctx, creds, &linkPop)
	if err != nil || target != "../many_cuse_0" {
		t.Fatalf("ReadlinkAt(/dev/char/%d:0) = (%q, %v), want (\"../many_cuse_0\", nil)", firstMajor, target, err)
	}

	// When dynamic majors are exhausted, CUSE_INIT aborts the connection.
	var held []uint32
	for {
		major, err := s.VFS.GetDynamicCharDevMajor()
		if err != nil {
			break
		}
		held = append(held, major)
	}
	fd, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
	if err != nil {
		t.Fatalf("OpenAt(/dev/cuse) with majors exhausted: %v", err)
	}
	if err := doCUSEInit(ctx, t, fd, initOut, []byte("DEVNAME=many_cuse_exhausted\x00")); err != nil {
		t.Errorf("doCUSEInit with majors exhausted = %v, want nil", err)
	}
	readBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
	if _, err := fd.Read(ctx, usermem.BytesIOSequence(readBuf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ENODEV, err) {
		t.Errorf("channel Read with majors exhausted = %v, want ENODEV", err)
	}
	fd.DecRef(ctx)
	for _, major := range held {
		s.VFS.PutDynamicCharDevMajor(major)
	}

	// Verify early userspace unlink of /dev/<name> still cleans up /dev/char/<M>:<m>
	// cleanly when /dev/cuse closes.
	if err := s.VFS.UnlinkAt(ctx, creds, &vfs.PathOperation{
		Root:  s.Root,
		Start: s.Root,
		Path:  fspath.Parse("/dev/many_cuse_0"),
	}); err != nil {
		t.Fatalf("UnlinkAt(/dev/many_cuse_0): %v", err)
	}

	for _, fd := range fds {
		fd.DecRef(ctx)
	}
	if _, err := s.VFS.StatAt(ctx, creds, &linkPop, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
		t.Errorf("StatAt(/dev/char/%d:0) after teardown = %v, want ENOENT", firstMajor, err)
	}
	// Closing /dev/cuse releases each device's major.
	for major := range majors {
		if s.VFS.IsDeviceRegistered(vfs.CharDevice, major, 0) {
			t.Errorf("device (%d:0) still registered after teardown", major)
		}
	}
	for range majors {
		major, err := s.VFS.GetDynamicCharDevMajor()
		if err != nil {
			t.Fatalf("GetDynamicCharDevMajor after teardown: %v", err)
		}
		if _, ok := majors[major]; !ok {
			t.Errorf("GetDynamicCharDevMajor after teardown = %d, want one of the released majors %v", major, majors)
		}
	}
}

func TestCUSEInitValidationAndBlockedReadAbort(t *testing.T) {
	t.Run("InitFailureModes", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		goodVer := linux.CUSEInitOut{
			Major: linux.FUSE_KERNEL_VERSION,
			Minor: linux.FUSE_KERNEL_MINOR_VERSION,
		}
		cases := []struct {
			name         string
			hdrErr       int32
			rawPayload   []byte
			useRaw       bool
			out          linux.CUSEInitOut
			devInfo      []byte
			wantWriteErr error
			checkMajor   uint32
			checkMinor   uint32
		}{
			{
				name:         "ShortInitReply",
				rawPayload:   make([]byte, 4),
				useRaw:       true,
				wantWriteErr: linuxerr.EINVAL,
			},
			{
				name:         "OversizeDevInfo",
				out:          goodVer,
				devInfo:      append(bytes.Repeat([]byte("A"), linux.CUSE_INIT_INFO_MAX), 0),
				wantWriteErr: linuxerr.EINVAL,
			},
			{
				name:    "DaemonErrorReply",
				hdrErr:  -int32(unix.EIO),
				useRaw:  true,
				devInfo: nil,
			},
			{
				name:    "BadMajorVersion",
				out:     linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION - 1, Minor: linux.FUSE_KERNEL_MINOR_VERSION},
				devInfo: []byte("DEVNAME=bad_ver\x00"),
			},
			{
				name:    "BadMinorVersion",
				out:     linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: cuseMinMinorVersion - 1},
				devInfo: []byte("DEVNAME=bad_min\x00"),
			},
			{
				name:       "FixedMajorRejectedAccel",
				out:        linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: linux.FUSE_KERNEL_MINOR_VERSION, DevMajor: linux.ACCEL_MAJOR, DevMinor: 0},
				devInfo:    []byte("DEVNAME=fixed_accel\x00"),
				checkMajor: linux.ACCEL_MAJOR,
			},
			{
				name:       "FixedMajorRejectedMiscVfio",
				out:        linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: linux.FUSE_KERNEL_MINOR_VERSION, DevMajor: linux.MISC_MAJOR, DevMinor: 196},
				devInfo:    []byte("DEVNAME=fixed_vfio\x00"),
				checkMajor: linux.MISC_MAJOR,
				checkMinor: 196,
			},
			{
				name:       "FixedMajorRejectedExperimental",
				out:        linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: linux.FUSE_KERNEL_MINOR_VERSION, DevMajor: 60, DevMinor: 7},
				devInfo:    []byte("DEVNAME=fixed_exp\x00"),
				checkMajor: 60,
				checkMinor: 7,
			},
			{
				name:    "FixedMajorRejectedHigh",
				out:     linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: linux.FUSE_KERNEL_MINOR_VERSION, DevMajor: 512, DevMinor: 0},
				devInfo: []byte("DEVNAME=fixed_high\x00"),
			},
			{
				name:    "MinorTooLarge",
				out:     linux.CUSEInitOut{Major: linux.FUSE_KERNEL_VERSION, Minor: linux.FUSE_KERNEL_MINOR_VERSION, DevMajor: 0, DevMinor: cuseMaxMinor + 1},
				devInfo: []byte("DEVNAME=big_min\x00"),
			},
			{
				name:    "EmptyDevInfo",
				out:     goodVer,
				devInfo: nil,
			},
			{
				name:    "MissingNul",
				out:     goodVer,
				devInfo: []byte("DEVNAME=foo"),
			},
			{
				name:    "PathTraversal",
				out:     goodVer,
				devInfo: []byte("DEVNAME=../escape\x00"),
			},
			{
				name:    "AbsolutePath",
				out:     goodVer,
				devInfo: []byte("DEVNAME=/abs\x00"),
			},
			{
				name:    "ExistingDevNode",
				out:     goodVer,
				devInfo: []byte("DEVNAME=cuse\x00"),
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fd, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
				if err != nil {
					t.Fatalf("OpenAt(/dev/cuse): %v", err)
				}
				defer fd.DecRef(ctx)
				hdr := readCUSEInitReq(ctx, t, fd)

				var payload []byte
				if tc.useRaw {
					payload = tc.rawPayload
				} else {
					payload = make([]byte, tc.out.SizeBytes()+len(tc.devInfo))
					p := tc.out.MarshalUnsafe(payload)
					copy(p, tc.devInfo)
				}
				err = writeDevReply(ctx, fd, hdr.Unique, tc.hdrErr, payload)
				if err != tc.wantWriteErr {
					t.Errorf("write CUSE_INIT reply = %v, want %v", err, tc.wantWriteErr)
				}
				// Next channel Read must observe aborted connection (ENODEV).
				readBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
				if _, err := fd.Read(ctx, usermem.BytesIOSequence(readBuf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ENODEV, err) {
					t.Errorf("subsequent channel Read = %v, want ENODEV", err)
				}
				if tc.checkMajor != 0 && s.VFS.IsDeviceRegistered(vfs.CharDevice, tc.checkMajor, tc.checkMinor) {
					t.Errorf("device (%d:%d) registered after rejected CUSE_INIT", tc.checkMajor, tc.checkMinor)
				}
			})
		}

		// Ensure /dev/cuse itself was never removed after the EEXIST attempt, and
		// dynamic (0, 0) allocation still works after rejected fixed-major attempts.
		if _, err := s.VFS.StatAt(ctx, creds, &cusePop, &vfs.StatOptions{}); err != nil {
			t.Fatalf("/dev/cuse missing after EEXIST init attempt: %v", err)
		}
		okFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		if err := doCUSEInit(ctx, t, okFD, goodVer, []byte("DEVNAME=after_bad_init\x00")); err != nil {
			t.Fatalf("doCUSEInit after rejected attempts: %v", err)
		}
		okFD.DecRef(ctx)
	})

	t.Run("ExplicitMinorAndBareContextTeardown", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		fd, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		initOut := linux.CUSEInitOut{
			Major:    linux.FUSE_KERNEL_VERSION,
			Minor:    linux.FUSE_KERNEL_MINOR_VERSION,
			DevMajor: 0, // dynamic major with explicit non-zero minor
			DevMinor: 7,
		}
		if err := doCUSEInit(ctx, t, fd, initOut, []byte("DEVNAME=explicit_cuse7\x00")); err != nil {
			t.Fatalf("doCUSEInit (0,7): %v", err)
		}
		devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/explicit_cuse7")}
		st, err := s.VFS.StatAt(ctx, creds, &devPop, &vfs.StatOptions{})
		if err != nil || st.RdevMajor == 0 || st.RdevMinor != 7 {
			t.Fatalf("StatAt(/dev/explicit_cuse7) = (%+v, %v), want non-zero major and minor 7", st, err)
		}
		// Release with bare s.Ctx (no CtxMountNamespace) to exercise c.devMntNs fallback.
		fd.DecRef(s.Ctx)
		if _, err := s.VFS.StatAt(ctx, creds, &devPop, &vfs.StatOptions{}); !linuxerr.Equals(linuxerr.ENOENT, err) {
			t.Errorf("StatAt(/dev/explicit_cuse7) after bare-ctx Release = %v, want ENOENT", err)
		}
		if s.VFS.IsDeviceRegistered(vfs.CharDevice, st.RdevMajor, 7) {
			t.Errorf("device (%d:7) still registered after Release", st.RdevMajor)
		}
	})

	t.Run("ReplacedDevNodePreservedOnTeardown", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		fd, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		initOut := linux.CUSEInitOut{
			Major: linux.FUSE_KERNEL_VERSION,
			Minor: linux.FUSE_KERNEL_MINOR_VERSION,
		}
		if err := doCUSEInit(ctx, t, fd, initOut, []byte("DEVNAME=replaced_dev\x00")); err != nil {
			t.Fatalf("doCUSEInit: %v", err)
		}
		devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/replaced_dev")}
		if err := s.VFS.UnlinkAt(ctx, creds, &devPop); err != nil {
			t.Fatalf("UnlinkAt: %v", err)
		}
		regFD, err := s.VFS.OpenAt(ctx, creds, &devPop, &vfs.OpenOptions{Flags: linux.O_CREAT | linux.O_EXCL | linux.O_RDWR, Mode: 0644})
		if err != nil {
			t.Fatalf("OpenAt(O_CREAT) replacement file: %v", err)
		}
		regFD.DecRef(ctx)

		fd.DecRef(ctx)

		st, err := s.VFS.StatAt(ctx, creds, &devPop, &vfs.StatOptions{Mask: linux.STATX_TYPE})
		if err != nil {
			t.Fatalf("replacement regular file was deleted by CUSE teardown: %v", err)
		}
		if linux.FileMode(st.Mode).FileType() != linux.S_IFREG {
			t.Errorf("replacement mode = %#o, want regular file", st.Mode)
		}
	})

	t.Run("UnprivilegedOpenDenied", func(t *testing.T) {
		s, _, ctx := setupCUSE(t)
		defer s.Destroy()
		k := kernel.KernelFromContext(s.Ctx)
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		// 1. Non-root uid 1000 is rejected by mode 0600 DAC check with EACCES.
		unprivCreds := auth.NewUserCredentials(1000, 1000, nil, nil, k.RootUserNamespace())
		if fd, err := s.VFS.OpenAt(auth.ContextWithCredentials(ctx, unprivCreds), unprivCreds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR}); !linuxerr.Equals(linuxerr.EACCES, err) {
			if fd != nil {
				fd.DecRef(ctx)
			}
			t.Fatalf("uid 1000 OpenAt(/dev/cuse) = %v, want EACCES", err)
		}

		// 2. Root uid 0 without CAP_SYS_ADMIN passes DAC and hits cuseDevice.Open EPERM gate.
		rootNoCapCreds := auth.NewUserCredentials(auth.RootKUID, auth.RootKGID, nil, &auth.TaskCapabilities{}, k.RootUserNamespace())
		noCapCtx := auth.ContextWithCredentials(ctx, rootNoCapCreds)
		if fd, err := s.VFS.OpenAt(noCapCtx, rootNoCapCreds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR}); !linuxerr.Equals(linuxerr.EPERM, err) {
			if fd != nil {
				fd.DecRef(ctx)
			}
			t.Fatalf("root-without-CAP_SYS_ADMIN OpenAt(/dev/cuse) = %v, want EPERM", err)
		}
	})

	t.Run("ServerCloseAbortsBlockedRead", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}
		cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		initOut := linux.CUSEInitOut{
			Major:    linux.FUSE_KERNEL_VERSION,
			Minor:    linux.FUSE_KERNEL_MINOR_VERSION,
			MaxRead:  4096,
			MaxWrite: 4096,
		}
		if err := doCUSEInit(ctx, t, cuseFD, initOut, []byte("DEVNAME=abort_dev\x00")); err != nil {
			t.Fatalf("doCUSEInit: %v", err)
		}

		gotReadReq := make(chan struct{})
		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			inBuf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
			stop := make(chan struct{})
			for {
				n, _, err := readDevPacket(ctx, cuseFD, inBuf, stop)
				if err != nil {
					return
				}
				var hdr linux.FUSEHeaderIn
				hdr.UnmarshalUnsafe(inBuf[:n])
				switch hdr.Opcode {
				case linux.FUSE_OPEN:
					out := linux.FUSEOpenOut{Fh: 9}
					buf := make([]byte, out.SizeBytes())
					out.MarshalUnsafe(buf)
					_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, buf)
				case linux.FUSE_READ:
					// Hold FUSE_READ without replying and exit server loop.
					close(gotReadReq)
					return
				}
			}
		}()

		devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/abort_dev")}
		clientFD, err := s.VFS.OpenAt(ctx, creds, &devPop, &vfs.OpenOptions{Flags: linux.O_RDONLY})
		if err != nil {
			t.Fatalf("OpenAt(/dev/abort_dev): %v", err)
		}
		defer clientFD.DecRef(ctx)

		k := kernel.KernelFromContext(s.Ctx)
		readCtx := vfs.WithMountNamespace(k.SupervisorContext(), s.MntNs)
		readErrCh := make(chan error, 1)
		go func() {
			buf := make([]byte, 64)
			_, err := clientFD.Read(readCtx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			readErrCh <- err
		}()

		<-gotReadReq
		<-serverDone
		// Closing /dev/cuse must abort the blocked client Read immediately.
		cuseFD.DecRef(ctx)

		select {
		case err := <-readErrCh:
			if !linuxerr.Equals(linuxerr.ECONNABORTED, err) {
				t.Errorf("blocked Read error after server close = %v, want ECONNABORTED", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for blocked client Read to abort")
		}
	})
}

func TestCUSEInterleavings(t *testing.T) {
	t.Run("ParkedServerReadAbortedOnBadInit", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		defer cuseFD.DecRef(ctx)

		hdr := readCUSEInitReq(ctx, t, cuseFD)

		// Park a second server thread waiting on readDevPacket while the queue is empty.
		parkedReady := make(chan struct{})
		readErrCh := make(chan error, 1)
		stop := make(chan struct{})
		defer close(stop)
		go func() {
			w, ch := waiter.NewChannelEntry(waiter.ReadableEvents | waiter.EventErr)
			if err := cuseFD.EventRegister(&w); err != nil {
				readErrCh <- err
				return
			}
			defer cuseFD.EventUnregister(&w)
			buf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
			_, err := cuseFD.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			if err != linuxerr.ErrWouldBlock {
				readErrCh <- fmt.Errorf("initial Read = %v, want ErrWouldBlock", err)
				return
			}
			close(parkedReady)
			select {
			case <-ch:
			case <-stop:
				return
			}
			_, err = cuseFD.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
			readErrCh <- err
		}()

		<-parkedReady
		// Send an invalid DEVNAME reply: write succeeds (n), aborts, and wakes the parked reader.
		badOut := linux.CUSEInitOut{
			Major: linux.FUSE_KERNEL_VERSION,
			Minor: linux.FUSE_KERNEL_MINOR_VERSION,
		}
		payload := make([]byte, badOut.SizeBytes())
		badOut.MarshalUnsafe(payload)
		if err := writeDevReply(ctx, cuseFD, hdr.Unique, 0, payload); err != nil {
			t.Fatalf("writeDevReply(bad init) = %v, want nil", err)
		}

		select {
		case err := <-readErrCh:
			if !linuxerr.Equals(linuxerr.ENODEV, err) {
				t.Fatalf("parked reader woke with %v, want ENODEV", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for parked server reader to wake on abortInit")
		}
	})

	t.Run("ClientOpenWaitsForInitThenAborts", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		defer cuseFD.DecRef(ctx)

		hdr := readCUSEInitReq(ctx, t, cuseFD)
		charDev := &cuseCharDevice{cuse: cuseFD.Impl().(*cuseChannelFD).cuse}

		k := kernel.KernelFromContext(s.Ctx)
		openCtx := vfs.WithMountNamespace(k.SupervisorContext(), s.MntNs)
		openErrCh := make(chan error, 1)
		started := make(chan struct{})
		go func() {
			close(started)
			fd, err := charDev.Open(openCtx, s.Root.Mount(), s.Root.Dentry(), vfs.OpenOptions{Flags: linux.O_RDWR})
			if fd != nil {
				fd.DecRef(openCtx)
			}
			openErrCh <- err
		}()

		<-started
		select {
		case err := <-openErrCh:
			t.Fatalf("Open returned %v before CUSE_INIT was answered", err)
		case <-time.After(50 * time.Millisecond):
		}

		// Abort CUSE_INIT via daemon error reply.
		if err := writeDevReply(ctx, cuseFD, hdr.Unique, -int32(unix.EIO), nil); err != nil {
			t.Fatalf("writeDevReply: %v", err)
		}

		select {
		case err := <-openErrCh:
			if !linuxerr.Equals(linuxerr.ENXIO, err) {
				t.Fatalf("pre-init client Open after abort = %v, want ENXIO", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for pre-init client Open to unblock")
		}
	})

	t.Run("ConcurrentOpenVsTeardown", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		initOut := linux.CUSEInitOut{
			Major: linux.FUSE_KERNEL_VERSION,
			Minor: linux.FUSE_KERNEL_MINOR_VERSION,
		}
		if err := doCUSEInit(ctx, t, cuseFD, initOut, []byte("DEVNAME=race_tty\x00")); err != nil {
			t.Fatalf("doCUSEInit: %v", err)
		}

		stop := make(chan struct{})
		srvDone := make(chan struct{})
		firstOpenServed := make(chan struct{})
		var firstOpenOnce sync.Once
		go func() {
			defer close(srvDone)
			buf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
			for {
				n, stopped, err := readDevPacket(ctx, cuseFD, buf, stop)
				if stopped || err != nil {
					return
				}
				var hdr linux.FUSEHeaderIn
				hdr.UnmarshalUnsafe(buf[:n])
				if hdr.Opcode == linux.FUSE_OPEN {
					out := linux.FUSEOpenOut{Fh: 1}
					raw := make([]byte, out.SizeBytes())
					out.MarshalUnsafe(raw)
					_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, raw)
					firstOpenOnce.Do(func() { close(firstOpenServed) })
				} else {
					_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, nil)
				}
			}
		}()

		const openers = 8
		k := kernel.KernelFromContext(s.Ctx)
		var wg sync.WaitGroup
		errCh := make(chan error, openers)
		startGate := make(chan struct{})
		devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/race_tty")}
		for i := 0; i < openers; i++ {
			openerCtx := vfs.WithMountNamespace(k.SupervisorContext(), s.MntNs)
			wg.Add(1)
			go func(octx context.Context) {
				defer wg.Done()
				<-startGate
				fd, err := s.VFS.OpenAt(octx, creds, &devPop, &vfs.OpenOptions{Flags: linux.O_RDWR})
				if fd != nil {
					fd.DecRef(octx)
				}
				if err != nil &&
					!linuxerr.Equals(linuxerr.ENOENT, err) &&
					!linuxerr.Equals(linuxerr.ENXIO, err) &&
					!linuxerr.Equals(linuxerr.ECONNABORTED, err) {
					errCh <- err
				}
			}(openerCtx)
		}

		close(startGate)
		select {
		case <-firstOpenServed:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for first FUSE_OPEN before teardown")
		}
		close(stop)
		<-srvDone
		cuseFD.DecRef(ctx)

		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out in ConcurrentOpenVsTeardown")
		}
		close(errCh)
		for err := range errCh {
			t.Errorf("unexpected error during open-vs-teardown race: %v", err)
		}
	})

	t.Run("LiveClientFDReturnsENOTCONNAfterTeardown", func(t *testing.T) {
		s, task, ctx := setupCUSE(t)
		defer s.Destroy()
		creds := task.Credentials()
		cusePop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/cuse")}

		cuseFD, err := s.VFS.OpenAt(ctx, creds, &cusePop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/cuse): %v", err)
		}
		initOut := linux.CUSEInitOut{
			Major:    linux.FUSE_KERNEL_VERSION,
			Minor:    linux.FUSE_KERNEL_MINOR_VERSION,
			Flags:    linux.CUSE_UNRESTRICTED_IOCTL,
			MaxRead:  4096,
			MaxWrite: 4096,
		}
		if err := doCUSEInit(ctx, t, cuseFD, initOut, []byte("DEVNAME=live_teardown_tty\x00")); err != nil {
			t.Fatalf("doCUSEInit: %v", err)
		}

		stop := make(chan struct{})
		srvDone := make(chan struct{})
		go func() {
			defer close(srvDone)
			buf := make([]byte, linux.FUSE_MIN_READ_BUFFER)
			for {
				n, stopped, err := readDevPacket(ctx, cuseFD, buf, stop)
				if stopped || err != nil {
					return
				}
				var hdr linux.FUSEHeaderIn
				hdr.UnmarshalUnsafe(buf[:n])
				if hdr.Opcode == linux.FUSE_OPEN {
					out := linux.FUSEOpenOut{Fh: 1}
					raw := make([]byte, out.SizeBytes())
					out.MarshalUnsafe(raw)
					_ = writeDevReply(ctx, cuseFD, hdr.Unique, 0, raw)
				}
			}
		}()

		devPop := vfs.PathOperation{Root: s.Root, Start: s.Root, Path: fspath.Parse("/dev/live_teardown_tty")}
		clientFD, err := s.VFS.OpenAt(ctx, creds, &devPop, &vfs.OpenOptions{Flags: linux.O_RDWR})
		if err != nil {
			t.Fatalf("OpenAt(/dev/live_teardown_tty): %v", err)
		}

		// Close the CUSE server channel while clientFD remains open.
		close(stop)
		<-srvDone
		cuseFD.DecRef(ctx)

		buf := make([]byte, 32)
		if _, err := clientFD.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{}); !linuxerr.Equals(linuxerr.ENOTCONN, err) {
			t.Errorf("Read on live clientFD after teardown = %v, want ENOTCONN", err)
		}
		if _, err := clientFD.Write(ctx, usermem.BytesIOSequence([]byte("x")), vfs.WriteOptions{}); !linuxerr.Equals(linuxerr.ENOTCONN, err) {
			t.Errorf("Write on live clientFD after teardown = %v, want ENOTCONN", err)
		}
		userMem := &usermem.BytesIO{Bytes: make([]byte, 256)}
		var args arch.SyscallArguments
		args[1] = arch.SyscallArgument{Value: linux.TCGETS}
		args[2] = arch.SyscallArgument{Value: 64}
		if _, err := clientFD.Ioctl(ctx, userMem, 0, args); !linuxerr.Equals(linuxerr.ENOTCONN, err) {
			t.Errorf("Ioctl on live clientFD after teardown = %v, want ENOTCONN", err)
		}

		k := kernel.KernelFromContext(s.Ctx)
		decCtx := vfs.WithMountNamespace(k.SupervisorContext(), s.MntNs)
		decDone := make(chan struct{})
		go func() {
			clientFD.DecRef(decCtx)
			close(decDone)
		}()
		select {
		case <-decDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for clientFD.DecRef after teardown")
		}
	})
}

func TestCUSESaveRestoreState(t *testing.T) {
	s := setup(t)
	defer s.Destroy()

	conn, err := newFUSEConnectionOpts(&filesystemOptions{
		maxActiveRequests: maxActiveRequestsDefault,
		maxRead:           65536,
	})
	if err != nil {
		t.Fatalf("newFUSEConnectionOpts: %v", err)
	}
	defer conn.DecRef(s.Ctx)

	cuse := &cuseConn{
		conn: conn,
		reg: cuseRegistration{
			registered:   true,
			major:        240,
			minor:        3,
			dynamicMajor: true,
			devName:      "sr_tty0",
		},
	}
	cuse.unrestrictedIoctl.Store(true)
	cuse.reg.charDev = &cuseCharDevice{cuse: cuse}
	conn.mu.Lock()
	conn.connInitSuccess = true
	conn.minor = linux.FUSE_KERNEL_MINOR_VERSION
	conn.maxWrite = 65536
	conn.setInitializedLocked()
	conn.mu.Unlock()

	var saved bytes.Buffer
	if _, err := state.Save(s.Ctx, &saved, cuse); err != nil {
		t.Fatalf("state.Save(cuseConn): %v", err)
	}
	var restored cuseConn
	if _, err := state.Load(s.Ctx, &saved, &restored); err != nil {
		t.Fatalf("state.Load(cuseConn): %v", err)
	}
	defer restored.conn.DecRef(s.Ctx)

	restored.mu.Lock()
	reg := restored.reg
	restored.mu.Unlock()
	if !reg.registered || reg.major != 240 || reg.minor != 3 || !reg.dynamicMajor || reg.devName != "sr_tty0" {
		t.Errorf("restored metadata mismatch: %+v", reg)
	}
	if !restored.unrestrictedIoctl.Load() {
		t.Errorf("restored unrestrictedIoctl = false, want true")
	}
}
