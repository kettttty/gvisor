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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

func marshalIoctlRetry(inIovs, outIovs []linux.FUSEIoctlIovec) []byte {
	out := linux.FUSEIoctlOut{
		Flags:   linux.FUSE_IOCTL_RETRY,
		InIovs:  uint32(len(inIovs)),
		OutIovs: uint32(len(outIovs)),
	}
	buf := make([]byte, out.SizeBytes()+(len(inIovs)+len(outIovs))*int(linux.SizeOfFUSEIoctlIovec))
	pos := out.MarshalUnsafe(buf)
	for i := range inIovs {
		pos = inIovs[i].MarshalUnsafe(pos)
	}
	for i := range outIovs {
		pos = outIovs[i].MarshalUnsafe(pos)
	}
	return buf
}

func marshalIoctlFinal(result int32, payload []byte) []byte {
	out := linux.FUSEIoctlOut{Result: result}
	buf := make([]byte, out.SizeBytes()+len(payload))
	pos := out.MarshalUnsafe(buf)
	copy(pos, payload)
	return buf
}

func readDevPacket(ctx context.Context, fd *vfs.FileDescription, buf []byte, stop <-chan struct{}) (int64, bool, error) {
	w, ch := waiter.NewChannelEntry(waiter.ReadableEvents)
	if err := fd.EventRegister(&w); err != nil {
		return 0, false, err
	}
	defer fd.EventUnregister(&w)

	for {
		n, err := fd.Read(ctx, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		if err != linuxerr.ErrWouldBlock {
			return n, false, err
		}
		select {
		case <-ch:
		case <-stop:
			return 0, true, nil
		}
	}
}

func writeDevReply(ctx context.Context, fd *vfs.FileDescription, unique linux.FUSEOpID, errno int32, payload []byte) error {
	hdr := linux.FUSEHeaderOut{
		Len:    linux.SizeOfFUSEHeaderOut + uint32(len(payload)),
		Error:  errno,
		Unique: unique,
	}
	buf := make([]byte, hdr.Len)
	hdr.MarshalUnsafe(buf[:linux.SizeOfFUSEHeaderOut])
	copy(buf[linux.SizeOfFUSEHeaderOut:], payload)
	_, err := fd.Write(ctx, usermem.BytesIOSequence(buf), vfs.WriteOptions{})
	return err
}

func TestFuseIoctlUnrestrictedAndRestricted(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	ctx := s.Ctx

	conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	defer devFD.DecRef(ctx)
	conn.maxWrite = 128 * 1024
	conn.maxPages = fuseDefaultMaxPagesPerReq
	conn.setInitialized()

	initialTermios := linux.Termios{
		InputFlags:   linux.ICRNL | linux.IXON,
		OutputFlags:  linux.OPOST | linux.ONLCR,
		ControlFlags: linux.B38400 | linux.CS8 | linux.CREAD,
		LocalFlags:   linux.ISIG | linux.ICANON | linux.ECHO,
	}
	initialTermios.ControlCharacters[linux.VEOF] = 4
	initialTermios.ControlCharacters[linux.VINTR] = 3
	termios := initialTermios
	termiosSize := uint64(termios.SizeBytes())
	kTermiosSize := uint64((*linux.KernelTermios)(nil).SizeBytes())
	winsizeSize := uint64((*linux.Winsize)(nil).SizeBytes())
	tiocsigCmd := linux.IOW('T', 0x36, 4)
	scatterCmd := linux.IOWR('T', 0x80, 7)

	var (
		mu             sync.Mutex
		tcgetsRetries  int
		tcsetswRetries int
		winszRetries   int
		tcgets2Direct  int
		scatterRetries int
	)

	stop := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 256*1024)
		for {
			n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
			if stopped || err != nil {
				return
			}
			var hdr linux.FUSEHeaderIn
			body := hdr.UnmarshalUnsafe(buf[:n])
			if hdr.Opcode != linux.FUSE_IOCTL {
				_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.ENOSYS), nil)
				continue
			}
			var in linux.FUSEIoctlIn
			inData := in.UnmarshalUnsafe(body)

			mu.Lock()
			switch in.Cmd {
			case linux.TCGETS:
				if uint64(in.OutSize) < termiosSize {
					tcgetsRetries++
					reply := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: termiosSize}})
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				payload := make([]byte, termiosSize)
				termios.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TCSETSW:
				if uint64(len(inData)) < termiosSize {
					tcsetswRetries++
					reply := marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: termiosSize}}, nil)
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				termios.UnmarshalUnsafe(inData[:termiosSize])
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, nil))
			case linux.TCGETS2:
				if uint64(in.OutSize) < kTermiosSize {
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				tcgets2Direct++
				kt := linux.KernelTermios{
					InputFlags:        termios.InputFlags,
					OutputFlags:       termios.OutputFlags,
					ControlFlags:      termios.ControlFlags,
					LocalFlags:        termios.LocalFlags,
					LineDiscipline:    termios.LineDiscipline,
					ControlCharacters: termios.ControlCharacters,
				}
				payload := make([]byte, kTermiosSize)
				kt.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TIOCGWINSZ:
				if uint64(in.OutSize) < winsizeSize {
					winszRetries++
					reply := marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: winsizeSize}})
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				ws := linux.Winsize{Row: 24, Col: 80}
				payload := make([]byte, winsizeSize)
				ws.MarshalUnsafe(payload)
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(0, payload))
			case linux.TIOCGPGRP:
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(-int32(unix.ENOSYS), nil))
			case tiocsigCmd:
				mu.Unlock()
				if in.InSize != 0 || in.OutSize != 0 || in.Flags&linux.FUSE_IOCTL_UNRESTRICTED == 0 {
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(42, nil))
			case scatterCmd:
				if in.InSize == 0 && in.OutSize == 0 {
					scatterRetries++
					reply := marshalIoctlRetry(
						[]linux.FUSEIoctlIovec{{Base: 64, Len: 4}, {Base: 128, Len: 3}},
						[]linux.FUSEIoctlIovec{{Base: 256, Len: 3}, {Base: 320, Len: 5}},
					)
					mu.Unlock()
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, reply)
					continue
				}
				mu.Unlock()
				if string(inData) != "ABCDxyz" || in.OutSize != 8 {
					_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.EINVAL), nil)
					continue
				}
				_ = writeDevReply(ctx, devFD, hdr.Unique, 0, marshalIoctlFinal(8, []byte("12345678")))
			default:
				mu.Unlock()
				_ = writeDevReply(ctx, devFD, hdr.Unique, -int32(unix.ENOSYS), nil)
			}
		}
	}()
	defer func() {
		close(stop)
		conn.Abort(ctx)
		<-srvDone
	}()

	userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
	const bufAddr = 64

	// 1. Unencoded TCGETS (0x5401) round-trips 36 bytes via FUSE_IOCTL_RETRY.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCGETS, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TCGETS = (%d, %v), want (0, nil)", ret, err)
	}
	var gotTermios linux.Termios
	gotTermios.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(termiosSize)])
	if gotTermios != initialTermios {
		t.Fatalf("TCGETS = %+v, want %+v", gotTermios, initialTermios)
	}

	// 2. Unencoded TCSETSW (0x5403) copies 36 bytes in via FUSE_IOCTL_RETRY.
	wantUpdated := initialTermios
	wantUpdated.LocalFlags &^= linux.ECHO
	wantUpdated.ControlCharacters[linux.VEOF] = 0x1a
	wantUpdated.MarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(termiosSize)])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCSETSW, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TCSETSW = (%d, %v), want (0, nil)", ret, err)
	}

	// 3. Encoded TCGETS2 completes in 1 RTT even in restricted mode.
	clear(userMem.Bytes[bufAddr : bufAddr+int(kTermiosSize)])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TCGETS2, bufAddr, false); err != nil || ret != 0 {
		t.Fatalf("TCGETS2 (restricted) = (%d, %v), want (0, nil)", ret, err)
	}
	var gotKT linux.KernelTermios
	gotKT.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(kTermiosSize)])
	if gotKT.LocalFlags != wantUpdated.LocalFlags || gotKT.ControlCharacters[linux.VEOF] != 0x1a {
		t.Fatalf("TCGETS2 = %+v, want LocalFlags=%#x VEOF=0x1a", gotKT, wantUpdated.LocalFlags)
	}

	// 4. Unencoded TIOCGWINSZ (0x5413) round-trips 8 bytes via FUSE_IOCTL_RETRY.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TIOCGWINSZ, bufAddr, true); err != nil || ret != 0 {
		t.Fatalf("TIOCGWINSZ = (%d, %v), want (0, nil)", ret, err)
	}
	var gotWS linux.Winsize
	gotWS.UnmarshalUnsafe(userMem.Bytes[bufAddr : bufAddr+int(winsizeSize)])
	if gotWS.Row != 24 || gotWS.Col != 80 {
		t.Fatalf("TIOCGWINSZ = %+v, want 24x80", gotWS)
	}

	// 5. ENOSYS in FUSEIoctlOut.Result or header maps to ENOTTY.
	if _, err := fuseIoctl(ctx, conn, 0, 7, userMem, linux.TIOCGPGRP, bufAddr, true); err != linuxerr.ENOTTY {
		t.Errorf("TIOCGPGRP (Result=-ENOSYS) = %v, want ENOTTY", err)
	}
	if _, err := fuseIoctl(ctx, conn, 0, 7, userMem, 0x5499, bufAddr, true); err != linuxerr.ENOTTY {
		t.Errorf("unknown ioctl (hdr=-ENOSYS) = %v, want ENOTTY", err)
	}

	// 6. Unrestricted _IOW with a by-value non-pointer arg arrives with
	// in_size=0 (no EFAULT) and propagates a positive Result.
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, tiocsigCmd, 0xdeadbeef, true); err != nil || ret != 42 {
		t.Fatalf("TIOCSIG by-value = (%d, %v), want (42, nil)", ret, err)
	}

	// 7. Multi-iovec scatter/gather copies disjoint input and output slices.
	copy(userMem.Bytes[64:68], "ABCD")
	copy(userMem.Bytes[128:131], "xyz")
	clear(userMem.Bytes[256:328])
	if ret, err := fuseIoctl(ctx, conn, 0, 7, userMem, scatterCmd, 0, true); err != nil || ret != 8 {
		t.Fatalf("scatter/gather = (%d, %v), want (8, nil)", ret, err)
	}
	if got1, got2 := string(userMem.Bytes[256:259]), string(userMem.Bytes[320:325]); got1 != "123" || got2 != "45678" {
		t.Fatalf("scatter/gather out = (%q, %q), want (\"123\", \"45678\")", got1, got2)
	}

	mu.Lock()
	defer mu.Unlock()
	if tcgetsRetries != 1 || tcsetswRetries != 1 || winszRetries != 1 || tcgets2Direct != 1 || scatterRetries != 1 {
		t.Errorf("counts = (tcgets=%d tcsetsw=%d winsz=%d tcgets2=%d scatter=%d), want (1,1,1,1,1)",
			tcgetsRetries, tcsetswRetries, winszRetries, tcgets2Direct, scatterRetries)
	}
}

func TestFuseIoctlSafetyLimits(t *testing.T) {
	tests := []struct {
		name         string
		unrestricted bool
		cmd          uint32
		arg          uint64
		replyFn      func(call int, in linux.FUSEIoctlIn) []byte
		wantErr      unix.Errno
		wantCalls    int
	}{
		{
			name:         "RetryRejectedWhenRestricted",
			unrestricted: false,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 36}})
			},
			wantErr:   unix.EIO,
			wantCalls: 1,
		},
		{
			name:         "TooManyIovs",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				iovs := make([]linux.FUSEIoctlIovec, linux.FUSE_IOCTL_MAX_IOV+1)
				for i := range iovs {
					iovs[i] = linux.FUSEIoctlIovec{Base: in.Arg, Len: 1}
				}
				return marshalIoctlRetry(nil, iovs)
			},
			wantErr:   unix.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "IovCountUint32Overflow",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				out := linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					InIovs:  1,
					OutIovs: ^uint32(0),
				}
				buf := make([]byte, out.SizeBytes())
				out.MarshalUnsafe(buf)
				return buf
			},
			wantErr:   unix.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "OversizedInIovecLen",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: 1 << 30}}, nil)
			},
			wantErr:   unix.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "OversizedIovecLen",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 1 << 30}})
			},
			wantErr:   unix.ENOMEM,
			wantCalls: 1,
		},
		{
			name:         "TruncatedRetryIovecs",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				out := linux.FUSEIoctlOut{
					Flags:   linux.FUSE_IOCTL_RETRY,
					OutIovs: 2,
				}
				buf := make([]byte, out.SizeBytes()+int(linux.SizeOfFUSEIoctlIovec))
				out.MarshalUnsafe(buf)
				return buf
			},
			wantErr:   unix.EIO,
			wantCalls: 1,
		},
		{
			name:         "BadUserPointerEFAULT",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			arg:          0x100000, // out of BytesIO bounds
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: in.Arg, Len: 36}}, nil)
			},
			wantErr:   unix.EFAULT,
			wantCalls: 1,
		},
		{
			name:         "InIovecAddrWraparoundEFAULT",
			unrestricted: true,
			cmd:          linux.TCSETSW,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlRetry([]linux.FUSEIoctlIovec{{Base: ^uint64(0) - 8, Len: 36}}, nil)
			},
			wantErr:   unix.EFAULT,
			wantCalls: 1,
		},
		{
			name:         "OutIovecAddrWraparoundEFAULT",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(call int, _ linux.FUSEIoctlIn) []byte {
				if call == 1 {
					return marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: ^uint64(0) - 8, Len: 36}})
				}
				return marshalIoctlFinal(0, make([]byte, 36))
			},
			wantErr:   unix.EFAULT,
			wantCalls: 2,
		},
		{
			name:         "OversizedOutputPayload",
			unrestricted: true,
			cmd:          linux.TCGETS2,
			replyFn: func(_ int, in linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(0, make([]byte, in.OutSize+1))
			},
			wantErr:   unix.EIO,
			wantCalls: 1,
		},
		{
			name:         "ShortIoctlOutHeader",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return make([]byte, 4)
			},
			wantErr:   unix.EIO,
			wantCalls: 1,
		},
		{
			name:         "InvalidNegativeErrno",
			unrestricted: true,
			cmd:          linux.TCGETS,
			replyFn: func(_ int, _ linux.FUSEIoctlIn) []byte {
				return marshalIoctlFinal(-9999, nil)
			},
			wantErr:   unix.EINVAL,
			wantCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := setup(t)
			defer s.Destroy()
			ctx := s.Ctx

			conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
			if err != nil {
				t.Fatalf("newTestConnection: %v", err)
			}
			defer devFD.DecRef(ctx)
			conn.maxWrite = 128 * 1024
			conn.maxPages = fuseDefaultMaxPagesPerReq
			conn.setInitialized()

			var calls atomic.Int32
			stop := make(chan struct{})
			srvDone := make(chan struct{})
			go func() {
				defer close(srvDone)
				buf := make([]byte, 256*1024)
				for {
					n, stopped, err := readDevPacket(ctx, devFD, buf, stop)
					if stopped || err != nil {
						return
					}
					var hdr linux.FUSEHeaderIn
					body := hdr.UnmarshalUnsafe(buf[:n])
					var in linux.FUSEIoctlIn
					in.UnmarshalUnsafe(body)
					call := int(calls.Add(1))
					_ = writeDevReply(ctx, devFD, hdr.Unique, 0, tc.replyFn(call, in))
				}
			}()
			defer func() {
				close(stop)
				conn.Abort(ctx)
				<-srvDone
			}()

			userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
			arg := tc.arg
			if arg == 0 {
				arg = 64
			}
			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, tc.cmd, arg, tc.unrestricted)
			if want := linuxerr.ErrorFromUnix(tc.wantErr); err != want || ret != 0 {
				t.Errorf("fuseIoctl() = (%d, %v), want (0, %v)", ret, err, want)
			}
			if tc.wantCalls > 0 && int(calls.Load()) != tc.wantCalls {
				t.Errorf("server calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
		})
	}
}

type ioctlInterruptContext struct {
	interruptibleTaskContext
}

func (c *ioctlInterruptContext) Interrupted() bool {
	select {
	case <-c.interruptCh:
		return true
	default:
		return false
	}
}

func TestFuseIoctlEndlessRetryInterrupted(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	srvCtx := s.Ctx

	conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	defer devFD.DecRef(srvCtx)
	conn.maxWrite = 128 * 1024
	conn.maxPages = fuseDefaultMaxPagesPerReq
	conn.setInitialized()

	// Exercise more than 16 consecutive FUSE_IOCTL_RETRY replies (confirming
	// there is no fixed retry cap), then interrupt the client context.
	const minRetriesBeforeInterrupt = 25
	reachedTarget := make(chan struct{})
	var calls atomic.Int32
	stop := make(chan struct{})
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		buf := make([]byte, 256*1024)
		for {
			n, stopped, err := readDevPacket(srvCtx, devFD, buf, stop)
			if stopped || err != nil {
				return
			}
			var hdr linux.FUSEHeaderIn
			body := hdr.UnmarshalUnsafe(buf[:n])
			if hdr.Opcode != linux.FUSE_IOCTL {
				continue
			}
			var in linux.FUSEIoctlIn
			in.UnmarshalUnsafe(body)
			if calls.Add(1) == minRetriesBeforeInterrupt {
				close(reachedTarget)
			}
			_ = writeDevReply(srvCtx, devFD, hdr.Unique, 0, marshalIoctlRetry(nil, []linux.FUSEIoctlIovec{{Base: in.Arg, Len: 4}}))
		}
	}()
	defer func() {
		close(stop)
		conn.Abort(srvCtx)
		<-srvDone
	}()

	clientCtx := &ioctlInterruptContext{
		interruptibleTaskContext: interruptibleTaskContext{
			Context:      srvCtx,
			enteredBlock: make(chan struct{}, 1),
			interruptCh:  make(chan struct{}),
		},
	}

	type result struct {
		ret uintptr
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		userMem := &usermem.BytesIO{Bytes: make([]byte, 4096)}
		ret, err := fuseIoctl(clientCtx, conn, 0, 1, userMem, linux.TCGETS, 64, true)
		resCh <- result{ret: ret, err: err}
	}()

	select {
	case <-reachedTarget:
	case res := <-resCh:
		t.Fatalf("fuseIoctl exited early at %d calls with (%d, %v), want >= %d retries before interrupt",
			calls.Load(), res.ret, res.err, minRetriesBeforeInterrupt)
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %d RETRY rounds (got %d)", minRetriesBeforeInterrupt, calls.Load())
	}

	close(clientCtx.interruptCh)

	select {
	case res := <-resCh:
		if res.ret != 0 || res.err != linuxerr.ERESTARTSYS {
			t.Fatalf("fuseIoctl() = (%d, %v), want (0, ERESTARTSYS)", res.ret, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("fuseIoctl did not exit after interrupt (calls=%d)", calls.Load())
	}
}

func TestFuseIoctlRestrictedSizeLimitENOMEM(t *testing.T) {
	s := setup(t)
	defer s.Destroy()
	ctx := s.Ctx

	conn, devFD, err := newTestConnection(s, maxActiveRequestsDefault)
	if err != nil {
		t.Fatalf("newTestConnection: %v", err)
	}
	defer devFD.DecRef(ctx)
	conn.maxWrite = 4096
	conn.maxPages = 1 // maxPayload = 4096
	conn.setInitialized()

	userMem := &usermem.BytesIO{Bytes: make([]byte, 16384)}
	for _, tc := range []struct {
		name string
		cmd  uint32
	}{
		{name: "Write", cmd: linux.IOW('X', 1, 8192)},
		{name: "Read", cmd: linux.IOR('X', 2, 8192)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ret, err := fuseIoctl(ctx, conn, 0, 1, userMem, tc.cmd, 0, false)
			if ret != 0 || err != linuxerr.ENOMEM {
				t.Errorf("fuseIoctl() = (%d, %v), want (0, ENOMEM)", ret, err)
			}
		})
	}
}
