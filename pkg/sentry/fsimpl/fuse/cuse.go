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
	"path"
	"strings"

	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/atomicbitops"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/fspath"
	"gvisor.dev/gvisor/pkg/hostarch"
	"gvisor.dev/gvisor/pkg/sentry/arch"
	"gvisor.dev/gvisor/pkg/sentry/kernel"
	"gvisor.dev/gvisor/pkg/sentry/kernel/auth"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
	"gvisor.dev/gvisor/pkg/usermem"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// cuseDevMinor is the misc minor number for /dev/cuse (10:203).
	cuseDevMinor = 203

	// cuseMinMinorVersion is the minimum FUSE protocol minor version with CUSE
	// support (FUSE 7.11).
	cuseMinMinorVersion = 11

	// cuseNodeID is the FUSE node ID for CUSE character device requests, which
	// address a single device rather than a filesystem inode.
	cuseNodeID = 0

	// cuseMaxMinor matches Linux 20-bit minor device numbers (see
	// pkg/abi/linux/dev.go).
	cuseMaxMinor = (1 << 20) - 1
)

func cuseRootCreds(ctx context.Context) *auth.Credentials {
	return auth.NewRootCredentials(kernel.KernelFromContext(ctx).RootUserNamespace())
}

// cuseDevice implements vfs.Device for /dev/cuse.
//
// +stateify savable
type cuseDevice struct{}

// Open implements vfs.Device.Open.
func (cuseDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	creds := auth.CredentialsFromContext(ctx)
	// Require CAP_SYS_ADMIN in the root user namespace because CUSE registers
	// global char devices in VirtualFilesystem.devices.
	if !creds.HasRootCapability(linux.CAP_SYS_ADMIN) {
		return nil, linuxerr.EPERM
	}

	vfsObj := mnt.Filesystem().VirtualFilesystem()
	fsopts := &filesystemOptions{
		maxActiveRequests: maxActiveRequestsDefault,
		maxRead:           fuseMinMaxRead,
	}
	conn, err := newFUSEConnectionOpts(fsopts)
	if err != nil {
		return nil, err
	}

	// Capture the /dev mount root and mount namespace so CUSE_INIT can create
	// /dev/<DEVNAME> and Release can safely unlink it even if Release runs with
	// a context lacking a mount namespace (e.g. kernel shutdown or cross-ns close).
	devMntNs := vfs.MountNamespaceFromContext(ctx)
	var devRoot vfs.VirtualDentry
	if fsName := mnt.Filesystem().FilesystemType().Name(); fsName == "dev" || fsName == "devtmpfs" {
		devRoot = vfs.MakeVirtualDentry(mnt, mnt.Root())
		devRoot.IncRef()
	} else if devMntNs != nil {
		// Fallback if /dev/cuse was mknod'd outside /dev: look up /dev in the
		// opener's mount namespace.
		rootVD := devMntNs.Root(ctx)
		if rootVD.Ok() {
			pop := &vfs.PathOperation{
				Root:  rootVD,
				Start: rootVD,
				Path:  fspath.Parse("/dev"),
			}
			if vd, err := vfsObj.GetDentryAt(ctx, cuseRootCreds(ctx), pop, &vfs.GetDentryOptions{CheckSearchable: true}); err == nil {
				devRoot = vd
			}
			rootVD.DecRef(ctx)
		}
	}

	cuse := &cuseConn{
		conn:     conn,
		vfsObj:   vfsObj,
		devRoot:  devRoot,
		devMntNs: devMntNs,
	}

	fd := &cuseChannelFD{
		cuse: cuse,
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, creds, mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
	}); err != nil {
		if devRoot.Ok() {
			devRoot.DecRef(ctx)
		}
		if devMntNs != nil {
			devMntNs.DecRef(ctx)
		}
		conn.DecRef(ctx)
		return nil, err
	}

	if err := cuse.initSend(creds, pidFromContext(ctx)); err != nil {
		fd.vfsfd.DecRef(ctx)
		return nil, err
	}

	return &fd.vfsfd, nil
}

// cuseRegistration holds the set-once character device registration state of a
// CUSE connection. Access is serialized by the cuseChannelFD reference count
// (written once in initRecv while the server's write holds an FD ref, cleared
// once in teardown from cuseChannelFD.Release at ref 0) and guarded by
// cuseConn.mu for checklocks.
//
// +stateify savable
type cuseRegistration struct {
	registered     bool
	charDev        *cuseCharDevice
	major          uint32
	minor          uint32
	dynamicMajor   bool
	dynamicShared  bool
	devName        string
	createdDevNode bool
}

func (r *cuseRegistration) release(ctx context.Context, c *cuseConn) {
	if r.registered {
		c.vfsObj.UnregisterDevice(vfs.CharDevice, r.major, r.minor, r.charDev)
		if r.createdDevNode && c.devRoot.Ok() {
			c.removeDevNode(ctx, r.devName, r.major, r.minor)
		}
		r.registered = false
		r.charDev = nil
		r.createdDevNode = false
	}
	if r.dynamicShared {
		c.vfsObj.PutSharedDynamicCharDevNumber(vfs.CUSEDeviceMajorKey, r.major, r.minor)
		r.dynamicShared = false
	} else if r.dynamicMajor {
		c.vfsObj.PutDynamicCharDevMajor(r.major)
		r.dynamicMajor = false
	}
}

// cuseConn holds the state of one CUSE character device instance backed by a
// FUSE connection.
//
// +stateify savable
type cuseConn struct {
	conn   *connection
	vfsObj *vfs.VirtualFilesystem

	// mu protects reg.
	// Lock order: cuseConn.mu is never held across VFS operations or conn.mu.
	mu sync.Mutex `state:"nosave"`

	// +checklocks:mu
	reg cuseRegistration

	// devRoot and devMntNs are references captured on open of /dev/cuse and
	// released when cuseChannelFD is closed.
	devRoot  vfs.VirtualDentry
	devMntNs *vfs.MountNamespace

	// unrestrictedIoctl is set during CUSE_INIT before conn.setInitializedLocked
	// and read immutably thereafter.
	unrestrictedIoctl atomicbitops.Bool
}

func (c *cuseConn) initSend(creds *auth.Credentials, pid uint32) error {
	in := linux.CUSEInitIn{
		Major: linux.FUSE_KERNEL_VERSION,
		Minor: linux.FUSE_KERNEL_MINOR_VERSION,
		Flags: linux.CUSE_UNRESTRICTED_IOCTL,
	}
	req := c.conn.NewRequest(creds, pid, cuseNodeID, linux.CUSE_INIT, &in)
	return c.conn.CallAsync(context.Background(), req)
}

func (c *cuseConn) abortInit(ctx context.Context) {
	c.conn.Abort(ctx)
	c.conn.waitQueue.Notify(waiter.ReadableEvents | waiter.EventErr)
}

// initRecv processes the CUSE_INIT reply outside conn.mu.
//
// Matching Linux CUSE reply handling, malformed reply sizes fail the server's
// write(2) with EINVAL, whereas post-copy validation or registration failures
// abort the connection and return nil so write(2) consumes the reply and the
// server observes ENODEV on its next read(2).
func (c *cuseConn) initRecv(ctx context.Context, res *Response) error {
	if err := res.Error(); err != nil {
		c.abortInit(ctx)
		return nil
	}

	initOutSize := linux.SizeOfCUSEInitOut
	if res.DataLen() < initOutSize {
		c.abortInit(ctx)
		return linuxerr.EINVAL
	}
	infoLen := res.DataLen() - initOutSize
	if infoLen > linux.CUSE_INIT_INFO_MAX {
		c.abortInit(ctx)
		return linuxerr.EINVAL
	}

	var out linux.CUSEInitOut
	hdrLen := uint32(res.hdr.SizeBytes())
	out.UnmarshalUnsafe(res.data[hdrLen : hdrLen+initOutSize])

	if out.Major != linux.FUSE_KERNEL_VERSION || out.Minor < cuseMinMinorVersion {
		c.abortInit(ctx)
		return nil
	}

	devInfo := res.data[hdrLen+initOutSize : hdrLen+initOutSize+infoLen]
	devName, err := parseCUSEDevName(devInfo)
	if err != nil {
		c.abortInit(ctx)
		return nil
	}

	// Reject explicit non-zero DevMajor so userspace CUSE servers cannot claim
	// device numbers that sentry subsystems register lazily (such as accel or
	// vfio).
	if out.DevMajor != 0 {
		c.abortInit(ctx)
		return nil
	}

	reg := cuseRegistration{
		minor:   out.DevMinor,
		devName: devName,
	}
	if reg.minor == 0 {
		allocMajor, allocMinor, err := c.vfsObj.GetSharedDynamicCharDevNumber(vfs.CUSEDeviceMajorKey)
		if err != nil {
			c.abortInit(ctx)
			return nil
		}
		reg.major = allocMajor
		reg.minor = allocMinor
		reg.dynamicShared = true
	} else {
		if reg.minor > cuseMaxMinor {
			c.abortInit(ctx)
			return nil
		}
		allocMajor, err := c.vfsObj.GetDynamicCharDevMajor()
		if err != nil {
			c.abortInit(ctx)
			return nil
		}
		reg.major = allocMajor
		reg.dynamicMajor = true
	}

	charDev := &cuseCharDevice{cuse: c}
	// Leave Pathname empty so later fsimpl/dev mounts do not auto-create stale
	// /dev/<name> nodes in unrelated mount namespaces; createDevNode creates the
	// node only in the opener's /dev mount.
	if err := c.vfsObj.RegisterDevice(vfs.CharDevice, reg.major, reg.minor, charDev, &vfs.RegisterDeviceOptions{
		GroupName: devName,
	}); err != nil {
		reg.release(ctx, c)
		c.abortInit(ctx)
		return nil
	}
	reg.registered = true
	reg.charDev = charDev

	if c.devRoot.Ok() {
		if err := c.createDevNode(ctx, devName, reg.major, reg.minor); err != nil {
			reg.release(ctx, c)
			c.abortInit(ctx)
			return nil
		}
		reg.createdDevNode = true
	}

	maxRead := max(out.MaxRead, fuseMinMaxRead)
	maxWrite := max(out.MaxWrite, fuseMinMaxWrite)

	c.mu.Lock()
	c.reg = reg
	c.mu.Unlock()

	if out.Flags&linux.CUSE_UNRESTRICTED_IOCTL != 0 {
		c.unrestrictedIoctl.Store(true)
	}

	c.conn.mu.Lock()
	c.conn.connInitSuccess = true
	c.conn.minor = out.Minor
	c.conn.maxRead = maxRead
	c.conn.maxWrite = maxWrite
	c.conn.setInitializedLocked()
	c.conn.mu.Unlock()

	return nil
}

// parseCUSEDevName extracts and validates DEVNAME=<name> from the NUL-separated
// KEY=VALUE device info payload of CUSE_INIT.
func parseCUSEDevName(info []byte) (string, error) {
	if len(info) == 0 || info[len(info)-1] != 0 {
		return "", linuxerr.EINVAL
	}
	var devName string
	for len(info) > 0 {
		idx := bytes.IndexByte(info, 0)
		entry := string(info[:idx])
		info = info[idx+1:]
		if entry == "" {
			continue
		}
		key, val, ok := strings.Cut(entry, "=")
		if !ok {
			return "", linuxerr.EINVAL
		}
		if key == "DEVNAME" {
			devName = val
		}
	}
	if err := validateCUSEDevName(devName); err != nil {
		return "", err
	}
	return devName, nil
}

func validateCUSEDevName(name string) error {
	for _, comp := range strings.Split(name, "/") {
		if comp == "" || comp == "." || comp == ".." {
			return linuxerr.EINVAL
		}
	}
	return nil
}

func (c *cuseConn) createDevNode(ctx context.Context, devName string, major, minor uint32) error {
	rootCreds := cuseRootCreds(ctx)
	if parent := path.Dir(devName); parent != "." {
		if err := c.vfsObj.MkdirAllAt(ctx, parent, c.devRoot, rootCreds, &vfs.MkdirOptions{
			Mode: 0755,
		}, true /* mustBeDir */); err != nil {
			return err
		}
	}
	pop := &vfs.PathOperation{
		Root:  c.devRoot,
		Start: c.devRoot,
		Path:  fspath.Parse(devName),
	}
	// Unlike dev.CreateDeviceFile, do NOT ignore EEXIST: a CUSE server must
	// not shadow or later unlink a pre-existing /dev node such as /dev/null.
	if err := c.vfsObj.MknodAt(ctx, rootCreds, pop, &vfs.MknodOptions{
		Mode:     linux.S_IFCHR | 0600,
		DevMajor: major,
		DevMinor: minor,
	}); err != nil {
		return err
	}
	// Best-effort /dev/char/<major>:<minor> symlink matching fsimpl/dev.
	if err := c.vfsObj.MkdirAllAt(ctx, "char", c.devRoot, rootCreds, &vfs.MkdirOptions{
		Mode: 0755,
	}, true /* mustBeDir */); err == nil {
		linkPath := fmt.Sprintf("char/%d:%d", major, minor)
		_ = c.vfsObj.SymlinkAt(ctx, rootCreds, &vfs.PathOperation{
			Root:  c.devRoot,
			Start: c.devRoot,
			Path:  fspath.Parse(linkPath),
		}, "../"+devName)
	}
	return nil
}

func (c *cuseConn) removeDevNode(ctx context.Context, devName string, major, minor uint32) {
	unlinkCtx := ctx
	if c.devMntNs != nil {
		unlinkCtx = vfs.WithMountNamespace(ctx, c.devMntNs)
	} else {
		mntns := vfs.MountNamespaceFromContext(ctx)
		if mntns == nil {
			return
		}
		mntns.DecRef(ctx)
	}

	rootCreds := cuseRootCreds(ctx)
	pop := &vfs.PathOperation{
		Root:  c.devRoot,
		Start: c.devRoot,
		Path:  fspath.Parse(devName),
	}
	// Only unlink if the node still refers to our char device.
	if st, err := c.vfsObj.StatAt(unlinkCtx, rootCreds, pop, &vfs.StatOptions{
		Mask: linux.STATX_TYPE,
	}); err == nil {
		if linux.FileMode(st.Mode).FileType() == linux.S_IFCHR && st.RdevMajor == major && st.RdevMinor == minor {
			_ = c.vfsObj.UnlinkAt(unlinkCtx, rootCreds, pop)
		}
	}
	linkPath := fmt.Sprintf("char/%d:%d", major, minor)
	_ = c.vfsObj.UnlinkAt(unlinkCtx, rootCreds, &vfs.PathOperation{
		Root:  c.devRoot,
		Start: c.devRoot,
		Path:  fspath.Parse(linkPath),
	})
}

func (c *cuseConn) teardown(ctx context.Context) {
	c.mu.Lock()
	reg := c.reg
	c.reg = cuseRegistration{}
	c.mu.Unlock()

	reg.release(ctx, c)

	if c.devRoot.Ok() {
		c.devRoot.DecRef(ctx)
		c.devRoot = vfs.VirtualDentry{}
	}
	if c.devMntNs != nil {
		c.devMntNs.DecRef(ctx)
		c.devMntNs = nil
	}
	// Abort immediately so any blocked client operations unblock even if open
	// client FDs still hold references on c.conn.
	c.conn.Abort(ctx)
}

// cuseChannelFD implements vfs.FileDescriptionImpl for an open /dev/cuse
// channel used by the CUSE server daemon.
//
// +stateify savable
type cuseChannelFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	// cuse is immutable after Open.
	cuse *cuseConn
}

// RegisterFileAsyncHandler implements vfs.FileDescriptionImpl.RegisterFileAsyncHandler.
func (*cuseChannelFD) RegisterFileAsyncHandler(*vfs.FileDescription) error {
	return linuxerr.EPERM
}

// UnregisterFileAsyncHandler implements vfs.FileDescriptionImpl.UnregisterFileAsyncHandler.
func (*cuseChannelFD) UnregisterFileAsyncHandler(*vfs.FileDescription) {}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *cuseChannelFD) Release(ctx context.Context) {
	fd.cuse.teardown(ctx)
	fd.cuse.conn.DecRef(ctx)
}

func (fd *cuseChannelFD) connected() bool {
	fd.cuse.conn.mu.Lock()
	defer fd.cuse.conn.mu.Unlock()
	return fd.cuse.conn.connected
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *cuseChannelFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	if !fd.connected() {
		return 0, linuxerr.ENODEV
	}
	return fd.cuse.conn.read(ctx, dst)
}

// PRead implements vfs.FileDescriptionImpl.PRead.
func (fd *cuseChannelFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if !fd.connected() {
		return 0, linuxerr.ENODEV
	}
	return 0, linuxerr.ENOSYS
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *cuseChannelFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	if !fd.connected() {
		return 0, linuxerr.ENODEV
	}
	n, cuseInitResp, err := fd.cuse.conn.writeLocked(ctx, src)
	if err != nil {
		return 0, err
	}
	if cuseInitResp != nil {
		// Process CUSE_INIT outside conn.mu so VFS device registration and
		// /dev node creation do not run while holding connection locks.
		if err := fd.cuse.initRecv(ctx, cuseInitResp); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// PWrite implements vfs.FileDescriptionImpl.PWrite.
func (fd *cuseChannelFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if !fd.connected() {
		return 0, linuxerr.ENODEV
	}
	return 0, linuxerr.ENOSYS
}

// Readiness implements waiter.Waitable.Readiness.
func (fd *cuseChannelFD) Readiness(mask waiter.EventMask) waiter.EventMask {
	var ready waiter.EventMask
	if !fd.connected() {
		ready |= waiter.EventErr
		return ready & mask
	}
	return fd.cuse.conn.readiness(ready) & mask
}

// EventRegister implements waiter.Waitable.EventRegister.
func (fd *cuseChannelFD) EventRegister(e *waiter.Entry) error {
	fd.cuse.conn.waitQueue.EventRegister(e)
	return nil
}

// EventUnregister implements waiter.Waitable.EventUnregister.
func (fd *cuseChannelFD) EventUnregister(e *waiter.Entry) {
	fd.cuse.conn.waitQueue.EventUnregister(e)
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
func (*cuseChannelFD) Epollable() bool {
	return true
}

// Seek implements vfs.FileDescriptionImpl.Seek.
func (fd *cuseChannelFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	if !fd.connected() {
		return 0, linuxerr.ENODEV
	}
	return 0, linuxerr.ENOSYS
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl.
func (*cuseChannelFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	// Like Linux, /dev/cuse does not support FUSE_DEV_IOC_CLONE.
	return 0, linuxerr.ENOTTY
}

// cuseCharDevice implements vfs.Device for a dynamically created CUSE
// character device.
//
// +stateify savable
type cuseCharDevice struct {
	cuse *cuseConn
}

// Open implements vfs.Device.Open.
func (d *cuseCharDevice) Open(ctx context.Context, mnt *vfs.Mount, vfsd *vfs.Dentry, opts vfs.OpenOptions) (*vfs.FileDescription, error) {
	if !d.cuse.conn.TryIncRef() {
		return nil, linuxerr.ENXIO
	}

	creds := auth.CredentialsFromContext(ctx)
	openFlags := opts.Flags & (linux.O_ACCMODE | linux.O_NONBLOCK | linux.O_APPEND | linux.O_DIRECT)
	in := linux.FUSEOpenIn{Flags: openFlags}
	req := d.cuse.conn.NewRequest(creds, pidFromContext(ctx), cuseNodeID, linux.FUSE_OPEN, &in)
	res, err := d.cuse.conn.Call(ctx, req)
	if err != nil {
		d.cuse.conn.DecRef(ctx)
		if linuxerr.Equals(linuxerr.ENOTCONN, err) {
			return nil, linuxerr.ENXIO
		}
		return nil, err
	}
	if err := res.Error(); err != nil {
		d.cuse.conn.DecRef(ctx)
		return nil, err
	}
	var out linux.FUSEOpenOut
	if err := res.UnmarshalPayload(&out); err != nil {
		d.cuse.conn.DecRef(ctx)
		return nil, err
	}

	fd := &cuseFileFD{
		cuse: d.cuse,
		fh:   out.Fh,
	}
	if err := fd.vfsfd.Init(fd, opts.Flags, creds, mnt, vfsd, &vfs.FileDescriptionOptions{
		UseDentryMetadata: true,
		SpecialFile:       true,
		AllowDirectIO:     true,
	}); err != nil {
		// Best-effort release to the CUSE server if VFS Init failed.
		relIn := linux.FUSEReleaseIn{Fh: out.Fh, Flags: openFlags}
		relReq := d.cuse.conn.NewRequest(creds, pidFromContext(ctx), cuseNodeID, linux.FUSE_RELEASE, &relIn)
		relReq.force = true
		_ = d.cuse.conn.CallAsync(ctx, relReq)
		d.cuse.conn.DecRef(ctx)
		return nil, err
	}
	return &fd.vfsfd, nil
}

// cuseFileFD implements vfs.FileDescriptionImpl for an opened CUSE character
// device.
//
// If a caller task enters a stop (such as for checkpointing) after the CUSE
// server has already read an in-flight FUSE_READ, FUSE_WRITE, or FUSE_IOCTL
// request, the FUSE connection sends FUSE_INTERRUPT, forgets the request (the
// server's reply to the old unique fails with ENOENT), and restarts the
// syscall on resume, which re-sends the request from the beginning.
//
// +stateify savable
type cuseFileFD struct {
	vfsfd vfs.FileDescription
	vfs.FileDescriptionDefaultImpl
	vfs.DentryMetadataFileDescriptionImpl
	vfs.NoLockFD

	cuse *cuseConn
	fh   uint64
}

// Epollable implements vfs.FileDescriptionImpl.Epollable.
//
// FUSE_POLL is not implemented; poll/select/epoll report the character device
// as always readable and writable (FileDescriptionDefaultImpl.Readiness
// returns ReadableEvents|WritableEvents), matching FUSE/CUSE behavior when a
// server does not implement FUSE_POLL.
func (*cuseFileFD) Epollable() bool {
	return true
}

// Release implements vfs.FileDescriptionImpl.Release.
func (fd *cuseFileFD) Release(ctx context.Context) {
	in := linux.FUSEReleaseIn{
		Fh:    fd.fh,
		Flags: fd.vfsfd.StatusFlags(),
	}
	req := fd.cuse.conn.NewRequest(auth.CredentialsFromContext(ctx), pidFromContext(ctx), cuseNodeID, linux.FUSE_RELEASE, &in)
	req.force = true
	_ = fd.cuse.conn.CallAsync(ctx, req)
	fd.cuse.conn.DecRef(ctx)
}

// PRead implements vfs.FileDescriptionImpl.PRead using direct I/O (exact read
// size, no page rounding, no cached file size gate, immediate return on short
// read). Each read(2)/pread(2) on a CUSE character device starts at offset 0
// and advances the per-chunk offset within the syscall.
func (fd *cuseFileFD) PRead(ctx context.Context, dst usermem.IOSequence, offset int64, opts vfs.ReadOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	totalWanted := dst.NumBytes()
	if totalWanted == 0 {
		return 0, nil
	}

	maxRead := min(uint64(fd.cuse.conn.maxRead), uint64(fd.cuse.conn.maxPages)<<hostarch.PageShift)

	creds := auth.CredentialsFromContext(ctx)
	pid := pidFromContext(ctx)
	var copied int64
	for copied < totalWanted {
		chunk := uint32(min(uint64(totalWanted-copied), maxRead))
		in := linux.FUSEReadIn{
			Fh:     fd.fh,
			Offset: uint64(copied),
			Size:   chunk,
			Flags:  fd.vfsfd.StatusFlags(),
		}
		req := fd.cuse.conn.NewRequest(creds, pid, cuseNodeID, linux.FUSE_READ, &in)
		res, err := fd.cuse.conn.Call(ctx, req)
		if err != nil {
			if copied > 0 {
				return copied, nil
			}
			return 0, err
		}
		if err := res.Error(); err != nil {
			if copied > 0 {
				return copied, nil
			}
			return 0, err
		}

		hdrLen := res.hdr.SizeBytes()
		var payload []byte
		if len(res.data) > hdrLen {
			payload = res.data[hdrLen:]
		}
		if uint32(len(payload)) > chunk {
			return copied, linuxerr.EIO
		}
		if len(payload) == 0 {
			if copied == 0 {
				return 0, io.EOF
			}
			break
		}
		n, err := dst.DropFirst64(copied).CopyOut(ctx, payload)
		copied += int64(n)
		if err != nil {
			if copied > 0 {
				return copied, nil
			}
			return 0, err
		}
		// Short read from a character device must return immediately rather
		// than issuing another FUSE_READ that might block.
		if uint32(len(payload)) < chunk {
			break
		}
	}
	return copied, nil
}

// Read implements vfs.FileDescriptionImpl.Read.
func (fd *cuseFileFD) Read(ctx context.Context, dst usermem.IOSequence, opts vfs.ReadOptions) (int64, error) {
	return fd.PRead(ctx, dst, 0, opts)
}

// PWrite implements vfs.FileDescriptionImpl.PWrite using direct I/O. Each
// write(2)/pwrite(2) on a CUSE character device starts at offset 0 and
// advances the per-chunk offset within the syscall.
func (fd *cuseFileFD) PWrite(ctx context.Context, src usermem.IOSequence, offset int64, opts vfs.WriteOptions) (int64, error) {
	if offset < 0 {
		return 0, linuxerr.EINVAL
	}
	if opts.Flags&^linux.RWF_HIPRI != 0 {
		return 0, linuxerr.EOPNOTSUPP
	}
	toWrite := src.NumBytes()
	if toWrite == 0 {
		return 0, nil
	}

	maxWrite := min(uint64(fd.cuse.conn.maxWrite), uint64(fd.cuse.conn.maxPages)<<hostarch.PageShift)

	creds := auth.CredentialsFromContext(ctx)
	pid := pidFromContext(ctx)
	buf := make([]byte, min(toWrite, int64(maxWrite)))
	var written int64
	for written < toWrite {
		chunk := uint32(min(uint64(toWrite-written), maxWrite))
		data := buf[:chunk]
		cp, cpErr := src.DropFirst64(written).CopyIn(ctx, data)
		if cp == 0 {
			if written == 0 {
				return 0, cpErr
			}
			break
		}
		in := linux.FUSEWritePayloadIn{
			Header: linux.FUSEWriteIn{
				Fh:     fd.fh,
				Offset: uint64(written),
				Size:   uint32(cp),
				Flags:  fd.vfsfd.StatusFlags(),
			},
			Payload: data[:cp],
		}
		req := fd.cuse.conn.NewRequest(creds, pid, cuseNodeID, linux.FUSE_WRITE, &in)
		res, err := fd.cuse.conn.Call(ctx, req)
		if err != nil {
			if written > 0 {
				return written, nil
			}
			return 0, err
		}
		if err := res.Error(); err != nil {
			if written > 0 {
				return written, nil
			}
			return 0, err
		}
		var out linux.FUSEWriteOut
		if err := res.UnmarshalPayload(&out); err != nil {
			if written > 0 {
				return written, nil
			}
			return 0, err
		}
		if out.Size > uint32(cp) {
			return written, linuxerr.EIO
		}
		written += int64(out.Size)
		if cpErr != nil || out.Size < uint32(cp) {
			break
		}
	}
	return written, nil
}

// Write implements vfs.FileDescriptionImpl.Write.
func (fd *cuseFileFD) Write(ctx context.Context, src usermem.IOSequence, opts vfs.WriteOptions) (int64, error) {
	return fd.PWrite(ctx, src, 0, opts)
}

// Seek implements vfs.FileDescriptionImpl.Seek. As on Linux, lseek(2) on a
// CUSE device always returns 0.
func (fd *cuseFileFD) Seek(ctx context.Context, offset int64, whence int32) (int64, error) {
	return 0, nil
}

// Ioctl implements vfs.FileDescriptionImpl.Ioctl using FUSE_IOCTL, including
// FUSE_IOCTL_UNRESTRICTED and FUSE_IOCTL_RETRY iovec transfers when negotiated
// in CUSE_INIT.
func (fd *cuseFileFD) Ioctl(ctx context.Context, uio usermem.IO, sysno uintptr, args arch.SyscallArguments) (uintptr, error) {
	return fuseIoctl(ctx, fd.cuse.conn, cuseNodeID, fd.fh, uio, args[1].Uint(), uint64(args[2].Pointer()), fd.cuse.unrestrictedIoctl.Load())
}
