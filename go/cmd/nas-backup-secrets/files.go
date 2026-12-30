package main

import (
	"context"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
)

const (
	fileMode      = 0o600
	directoryMode = 0o700
)

// keeper is what the file system needs from the store.
type keeper interface {
	save(name string, content []byte) error
	drop(name string) error
}

// tree is the state of all directories. One lock covers it, because every
// change is short or has to wait for the database anyway.
type tree struct {
	mu        sync.Mutex
	kept      keeper
	permanent int
	temporary int
	uid, gid  uint32
}

// directory is the root of one mount.
type directory struct {
	fs.Inode
	tree *tree
	kind backuprule.SecretDir
	// initial holds the files that the database had at the start.
	initial map[string][]byte
	changed time.Time
}

// file is one version of a secret. After it was published nothing writes to it.
type file struct {
	fs.Inode
	tree      *tree
	content   []byte
	changed   time.Time
	published bool
}

var (
	_ fs.NodeOnAdder   = (*directory)(nil)
	_ fs.NodeGetattrer = (*directory)(nil)
	_ fs.NodeSetattrer = (*directory)(nil)
	_ fs.NodeCreater   = (*directory)(nil)
	_ fs.NodeRenamer   = (*directory)(nil)
	_ fs.NodeLinker    = (*directory)(nil)
	_ fs.NodeUnlinker  = (*directory)(nil)
	_ fs.NodeStatfser  = (*directory)(nil)
	_ fs.NodeGetattrer = (*file)(nil)
	_ fs.NodeSetattrer = (*file)(nil)
	_ fs.NodeOpener    = (*file)(nil)
	_ fs.NodeReader    = (*file)(nil)
	_ fs.NodeWriter    = (*file)(nil)
	_ fs.NodeFsyncer   = (*file)(nil)
	_ fs.NodeFlusher   = (*file)(nil)
	_ fs.InodeEmbedder = (*file)(nil)
	_ keeper           = (*store)(nil)
	_ fs.NodeFsyncer   = (*directory)(nil)
)

func (d *directory) OnAdd(ctx context.Context) {
	for name, content := range d.initial {
		node := &file{tree: d.tree, content: content, changed: d.changed, published: true}
		d.AddChild(name, d.NewPersistentInode(ctx, node, fs.StableAttr{Mode: syscall.S_IFREG}), false)
	}
	d.initial = nil
}

func (d *directory) attributes(out *fuse.Attr) {
	out.Mode = syscall.S_IFDIR | directoryMode
	out.Uid, out.Gid = d.tree.uid, d.tree.gid
	out.Nlink = 2
	out.SetTimes(&d.changed, &d.changed, &d.changed)
}

func (d *directory) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	d.attributes(&out.Attr)
	return 0
}

// Setattr accepts what install -d -m 0700 -o root -g root asks for, which is
// what the directory has.
func (d *directory) Setattr(_ context.Context, _ fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	if errno := d.tree.unchanged(in, directoryMode); errno != 0 {
		return errno
	}
	d.attributes(&out.Attr)
	return 0
}

func (d *directory) Statfs(_ context.Context, out *fuse.StatfsOut) syscall.Errno {
	*out = fuse.StatfsOut{Bsize: 4096, NameLen: 255}
	return 0
}

func (d *directory) Fsync(context.Context, fs.FileHandle, uint32) syscall.Errno { return 0 }

// unchanged refuses every change of owner, mode and time that would have an effect.
func (t *tree) unchanged(in *fuse.SetAttrIn, mode uint32) syscall.Errno {
	if wanted, ok := in.GetMode(); ok && wanted&0o7777 != mode {
		return syscall.EPERM
	}
	if uid, ok := in.GetUID(); ok && uid != t.uid {
		return syscall.EPERM
	}
	if gid, ok := in.GetGID(); ok && gid != t.gid {
		return syscall.EPERM
	}
	if in.Valid&(fuse.FATTR_MTIME|fuse.FATTR_MTIME_NOW) != 0 && in.Valid&fuse.FATTR_SIZE == 0 {
		return syscall.EPERM
	}
	return 0
}

func (d *directory) class(name string) backuprule.SecretName {
	return backuprule.ClassifySecret(d.kind, name)
}

func (d *directory) child(name string) *file {
	inode := d.GetChild(name)
	if inode == nil {
		return nil
	}
	node, _ := inode.Operations().(*file)
	return node
}

func (d *directory) Create(ctx context.Context, name string, _, _ uint32, out *fuse.EntryOut) (*fs.Inode, fs.FileHandle, uint32, syscall.Errno) {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	class := d.class(name)
	if backuprule.CreateSecret(class, d.tree.temporary) != backuprule.InMemory {
		if class == backuprule.Temporary {
			return nil, nil, 0, syscall.ENOSPC
		}
		return nil, nil, 0, syscall.EPERM
	}
	if d.child(name) != nil {
		return nil, nil, 0, syscall.EEXIST
	}
	node := &file{tree: d.tree, changed: time.Now()}
	d.tree.temporary++
	d.changed = node.changed
	node.attributes(&out.Attr)
	return d.NewPersistentInode(ctx, node, fs.StableAttr{Mode: syscall.S_IFREG}), nil, fuse.FOPEN_DIRECT_IO, 0
}

// publish saves a version and shows it. Its content is final from here on.
func (d *directory) publish(name string, node *file) syscall.Errno {
	if err := d.tree.kept.save(keptName(d.kind, name), node.content); err != nil {
		slog.Error("Unable to save a backup secret", "file", name, "error", err)
		return syscall.EIO
	}
	node.published = true
	d.changed = time.Now()
	return 0
}

func (d *directory) Rename(_ context.Context, name string, parent fs.InodeEmbedder, newName string, flags uint32) syscall.Errno {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	target, ok := parent.(*directory)
	node := d.child(name)
	switch {
	case !ok || target != d:
		return syscall.EXDEV
	case node == nil:
		return syscall.ENOENT
	case flags != 0:
		return syscall.EINVAL
	}
	from, to, existing := d.class(name), d.class(newName), d.child(newName)
	switch backuprule.PublishSecret(from, to, existing != nil, d.tree.permanent) {
	case backuprule.SaveSecret:
		if errno := d.publish(newName, node); errno != 0 {
			return errno
		}
		d.tree.temporary--
		if existing == nil {
			d.tree.permanent++
		}
		return 0
	case backuprule.InMemory:
		// rclone reserves the new name with an empty file first.
		if existing == nil {
			if d.tree.temporary >= backuprule.MaxTemporary {
				return syscall.ENOSPC
			}
			d.tree.temporary++
		}
		d.tree.permanent--
		d.changed = time.Now()
		return 0
	case backuprule.RefuseSecret, backuprule.DropSecret:
	}
	return syscall.EPERM
}

// Link gives a complete temporary file its permanent name when none exists yet.
func (d *directory) Link(_ context.Context, target fs.InodeEmbedder, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	node, ok := target.(*file)
	if !ok {
		return nil, syscall.EPERM
	}
	source, _ := node.Parent()
	if d.child(name) != nil {
		return nil, syscall.EEXIST
	}
	if d.child(source) != node || backuprule.PublishSecret(d.class(source), d.class(name), false, d.tree.permanent) != backuprule.SaveSecret {
		return nil, syscall.EPERM
	}
	if errno := d.publish(name, node); errno != 0 {
		return nil, errno
	}
	d.tree.permanent++
	node.attributes(&out.Attr)
	return node.EmbeddedInode(), 0
}

func (d *directory) Unlink(_ context.Context, name string) syscall.Errno {
	d.tree.mu.Lock()
	defer d.tree.mu.Unlock()
	if d.child(name) == nil {
		return syscall.ENOENT
	}
	switch backuprule.RemoveSecret(d.class(name)) {
	case backuprule.DropSecret:
		if err := d.tree.kept.drop(keptName(d.kind, name)); err != nil {
			slog.Error("Unable to remove a backup secret", "file", name, "error", err)
			return syscall.EIO
		}
		d.tree.permanent--
	case backuprule.InMemory:
		// An old version that was moved aside and never replaced stays in the
		// database, so an interrupted change cannot lose it.
		d.tree.temporary--
	case backuprule.RefuseSecret, backuprule.SaveSecret:
		return syscall.EPERM
	}
	d.changed = time.Now()
	return 0
}

func (f *file) attributes(out *fuse.Attr) {
	out.Mode = syscall.S_IFREG | fileMode
	out.Uid, out.Gid = f.tree.uid, f.tree.gid
	out.Nlink = 1
	out.Size = uint64(len(f.content))
	out.SetTimes(&f.changed, &f.changed, &f.changed)
}

func (f *file) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	f.tree.mu.Lock()
	defer f.tree.mu.Unlock()
	f.attributes(&out.Attr)
	return 0
}

func (f *file) Setattr(_ context.Context, _ fs.FileHandle, in *fuse.SetAttrIn, out *fuse.AttrOut) syscall.Errno {
	f.tree.mu.Lock()
	defer f.tree.mu.Unlock()
	if !f.published {
		// Cockpit derives the mode of a new version from its umask. The file
		// keeps 0600, so ignoring that never shows a secret to anybody.
		in.Valid &^= fuse.FATTR_MODE
	}
	if errno := f.tree.unchanged(in, fileMode); errno != 0 {
		return errno
	}
	if size, ok := in.GetSize(); ok {
		if size > backuprule.MaxSecretFile {
			return syscall.EFBIG
		}
		if errno := f.writable(0, int64(size)); errno != 0 { // #nosec G115 -- bounded above
			return errno
		}
		f.resize(int(size)) // #nosec G115 -- bounded above
	}
	f.attributes(&out.Attr)
	return 0
}

func (f *file) writable(offset, length int64) syscall.Errno {
	class := backuprule.Temporary
	if f.published {
		class = backuprule.Permanent
	}
	if backuprule.WriteSecret(class, offset, length) == backuprule.InMemory {
		return 0
	}
	if f.published {
		return syscall.EPERM
	}
	return syscall.EFBIG
}

func (f *file) resize(size int) {
	if size <= len(f.content) {
		clear(f.content[size:])
		f.content = f.content[:size]
	} else {
		larger := make([]byte, size)
		copy(larger, f.content)
		clear(f.content)
		f.content = larger
	}
	f.changed = time.Now()
}

func (f *file) Open(_ context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	f.tree.mu.Lock()
	defer f.tree.mu.Unlock()
	if f.published && flags&syscall.O_ACCMODE != syscall.O_RDONLY {
		return nil, 0, syscall.EPERM
	}
	return nil, fuse.FOPEN_DIRECT_IO, 0
}

func (f *file) Read(_ context.Context, _ fs.FileHandle, into []byte, offset int64) (fuse.ReadResult, syscall.Errno) {
	f.tree.mu.Lock()
	defer f.tree.mu.Unlock()
	if offset < 0 || offset >= int64(len(f.content)) {
		return fuse.ReadResultData(nil), 0
	}
	// The reply is written after the lock is released, so it gets a copy.
	return fuse.ReadResultData(into[:copy(into, f.content[offset:])]), 0
}

func (f *file) Write(_ context.Context, _ fs.FileHandle, data []byte, offset int64) (uint32, syscall.Errno) {
	f.tree.mu.Lock()
	defer f.tree.mu.Unlock()
	if errno := f.writable(offset, int64(len(data))); errno != 0 {
		return 0, errno
	}
	if end := int(offset) + len(data); end > len(f.content) {
		f.resize(end)
	}
	copy(f.content[offset:], data)
	f.changed = time.Now()
	return uint32(len(data)), 0 // #nosec G115 -- bounded by MaxSecretFile
}

// Fsync has nothing to do: a file that is not published is not kept, and
// publishing returns only after the database is on the disk.
func (f *file) Fsync(context.Context, fs.FileHandle, uint32) syscall.Errno { return 0 }

func (f *file) Flush(context.Context, fs.FileHandle) syscall.Errno { return 0 }
