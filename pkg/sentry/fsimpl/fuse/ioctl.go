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
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/usermem"
)

// fuseIoctl forwards an ioctl(2) syscall over conn via FUSE_IOCTL. When
// unrestricted is true, FUSE_IOCTL_UNRESTRICTED is set and FUSE_IOCTL_RETRY
// iovec transfers are supported within size and iovec-count bounds.
func fuseIoctl(ctx context.Context, conn *connection, nodeID, fh uint64, uio usermem.IO, cmd uint32, arg uint64, unrestricted bool) (uintptr, error) {
	var reqFlags uint32
	if unrestricted {
		reqFlags |= linux.FUSE_IOCTL_UNRESTRICTED
	}

	maxPages := conn.maxPages
	if maxPages == 0 || maxPages > fuseMaxMaxPages {
		maxPages = fuseDefaultMaxPagesPerReq
	}
	maxPayload := uint64(maxPages) << hostarch.PageShift
	ioctlInSize := uint64(linux.SizeOfFUSEIoctlIn)
	ioctlOutSize := uint64(linux.SizeOfFUSEIoctlOut)
	iovecSize := uint64(linux.SizeOfFUSEIoctlIovec)

	// Input payload must also fit within the server's minimum guaranteed read
	// buffer so the FUSE_IOCTL request is never larger than a server's read(2).
	minServerReadBuf := uint64(linux.FUSE_MIN_READ_BUFFER)
	if negotiated := uint64(linux.SizeOfFUSEHeaderIn) + uint64(linux.SizeOfFUSEWriteIn) + uint64(conn.maxWrite); negotiated > minServerReadBuf {
		minServerReadBuf = negotiated
	}
	maxInPayload := min(maxPayload, minServerReadBuf-uint64(linux.SizeOfFUSEHeaderIn)-ioctlInSize)

	var inIovs, outIovs []linux.FUSEIoctlIovec
	var inSize, outSize uint64

	// In restricted mode, pre-populate iovecs from _IOC_DIR/_IOC_SIZE because
	// FUSE_IOCTL_RETRY is disallowed. In unrestricted mode (CUSE), the initial
	// request always sends in_size=0, out_size=0 so by-value _IOW commands
	// (e.g. TIOCSIG) are not dereferenced as pointers and the server drives all
	// buffer transfers via FUSE_IOCTL_RETRY.
	if !unrestricted {
		dir := linux.IOC_DIR(cmd)
		size := uint64(linux.IOC_SIZE(cmd))
		if dir != linux.IOC_NONE && size > 0 {
			if dir&linux.IOC_WRITE != 0 {
				if size > maxInPayload {
					return 0, linuxerr.ENOMEM
				}
				inIovs = []linux.FUSEIoctlIovec{{Base: arg, Len: size}}
				inSize = size
			}
			if dir&linux.IOC_READ != 0 {
				if size > maxPayload {
					return 0, linuxerr.ENOMEM
				}
				outIovs = []linux.FUSEIoctlIovec{{Base: arg, Len: size}}
				outSize = size
			}
		}
	}

	creds := auth.CredentialsFromContext(ctx)
	pid := pidFromContext(ctx)

	for {
		var inBuf []byte
		if inSize > 0 {
			inBuf = make([]byte, inSize)
			var off uint64
			for _, iov := range inIovs {
				if iov.Len == 0 {
					continue
				}
				if _, ok := hostarch.Addr(iov.Base).AddLength(iov.Len); !ok {
					return 0, linuxerr.EFAULT
				}
				if _, err := uio.CopyIn(ctx, hostarch.Addr(iov.Base), inBuf[off:off+iov.Len], usermem.IOOpts{}); err != nil {
					return 0, err
				}
				off += iov.Len
			}
		}

		in := linux.FUSEIoctlPayloadIn{
			Header: linux.FUSEIoctlIn{
				Fh:      fh,
				Flags:   reqFlags,
				Cmd:     cmd,
				Arg:     arg,
				InSize:  uint32(inSize),
				OutSize: uint32(outSize),
			},
			Payload: inBuf,
		}
		req := conn.NewRequest(creds, pid, nodeID, linux.FUSE_IOCTL, &in)
		res, err := conn.Call(ctx, req)
		if err != nil {
			return 0, err
		}
		if err := res.Error(); err != nil {
			if linuxerr.Equals(linuxerr.ENOSYS, err) {
				return 0, linuxerr.ENOTTY
			}
			return 0, err
		}
		hdrLen := uint64(res.hdr.SizeBytes())
		if uint64(len(res.data)) < hdrLen+ioctlOutSize {
			return 0, linuxerr.EIO
		}
		var out linux.FUSEIoctlOut
		out.UnmarshalUnsafe(res.data[hdrLen : hdrLen+ioctlOutSize])
		trailing := res.data[hdrLen+ioctlOutSize:]

		if out.Flags&linux.FUSE_IOCTL_RETRY != 0 {
			if !unrestricted {
				return 0, linuxerr.EIO
			}
			if out.InIovs > linux.FUSE_IOCTL_MAX_IOV ||
				out.OutIovs > linux.FUSE_IOCTL_MAX_IOV ||
				out.InIovs+out.OutIovs > linux.FUSE_IOCTL_MAX_IOV {
				return 0, linuxerr.ENOMEM
			}
			totalIovs := uint64(out.InIovs) + uint64(out.OutIovs)
			if uint64(len(trailing)) != totalIovs*iovecSize {
				return 0, linuxerr.EIO
			}
			newInIovs := make([]linux.FUSEIoctlIovec, out.InIovs)
			newOutIovs := make([]linux.FUSEIoctlIovec, out.OutIovs)
			pos := trailing
			var newInSize uint64
			for i := range newInIovs {
				pos = newInIovs[i].UnmarshalUnsafe(pos)
				if newInIovs[i].Len > maxInPayload || newInSize > maxInPayload-newInIovs[i].Len {
					return 0, linuxerr.ENOMEM
				}
				newInSize += newInIovs[i].Len
			}
			var newOutSize uint64
			for i := range newOutIovs {
				pos = newOutIovs[i].UnmarshalUnsafe(pos)
				if newOutIovs[i].Len > maxPayload || newOutSize > maxPayload-newOutIovs[i].Len {
					return 0, linuxerr.ENOMEM
				}
				newOutSize += newOutIovs[i].Len
			}
			// Check for pending signals/stops between rounds so a server that
			// replies FUSE_IOCTL_RETRY immediately cannot starve interruption.
			if ctx.Interrupted() {
				return 0, linuxerr.ERESTARTSYS
			}
			inIovs = newInIovs
			outIovs = newOutIovs
			inSize = newInSize
			outSize = newOutSize
			continue
		}

		if uint64(len(trailing)) > outSize {
			return 0, linuxerr.EIO
		}
		if len(trailing) > 0 {
			rem := trailing
			for _, iov := range outIovs {
				if len(rem) == 0 {
					break
				}
				if iov.Len == 0 {
					continue
				}
				toCopy := min(uint64(len(rem)), iov.Len)
				if _, ok := hostarch.Addr(iov.Base).AddLength(toCopy); !ok {
					return 0, linuxerr.EFAULT
				}
				if _, err := uio.CopyOut(ctx, hostarch.Addr(iov.Base), rem[:toCopy], usermem.IOOpts{}); err != nil {
					return 0, err
				}
				rem = rem[toCopy:]
			}
		}

		if out.Result < 0 {
			errno := unix.Errno(-int64(out.Result))
			if errno == unix.ENOSYS {
				return 0, linuxerr.ENOTTY
			}
			return 0, linuxError(errno)
		}
		return uintptr(out.Result), nil
	}
}
