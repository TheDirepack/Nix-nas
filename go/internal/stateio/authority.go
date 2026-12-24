package stateio

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"golang.org/x/sys/unix"
)

type pathPolicy struct {
	UID       int
	GID       int
	Mode      fs.FileMode `json:"root_mode"`
	Sensitive bool
}

type treeItem struct {
	name     string
	relative string
	info     fs.FileInfo
}

// @ ghost
// @ requires info != nil
// @ decreases
// @ pure func Supported(info fs.FileInfo) bool { return info.IsDir() || info.Mode().IsRegular() }

// authorityTree lists a tree that holds only directories and regular files.
//
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i].info != nil && Supported(res[i].info)
func authorityTree(root *os.Root, base string) (res []treeItem, err error) {
	info, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("state authority may not be a symlink: %s", base)
	}
	items, err := listTree(root, base)
	if err != nil {
		return items, err
	}
	// @ invariant 0 <= i && i <= len(items)
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j]) && items[j].info != nil
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < i ==> Supported(items[j].info)
	for i := 0; i < len(items); i++ {
		if err := refuseUnsupported(items[i].name, items[i].info); err != nil {
			return items, err
		}
	}
	return items, nil
}

// @ requires info != nil
// @ ensures (err == nil) == Supported(info)
func refuseUnsupported(name string, info fs.FileInfo) (err error) {
	if info.IsDir() || info.Mode().IsRegular() {
		return nil
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("state authority contains a symlink: %s", name)
	}
	return fmt.Errorf("state authority contains an unsupported object: %s", name)
}

// listTree hands a closure to fs.WalkDir, which does not follow symlinks.
//
// @ trusted
// @ ensures err == nil ==> forall i int :: { &res[i] } 0 <= i && i < len(res) ==> acc(&res[i]) && res[i].info != nil
func listTree(root *os.Root, base string) (res []treeItem, err error) {
	var items []treeItem
	// WalkDir's lexical traversal matches pathlib's component-wise digest order.
	err = fs.WalkDir(root.FS(), base, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		items = append(items, treeItem{name: name, relative: position(base, name), info: info})
		return nil
	})
	return items, err
}

func openRegular(root *os.Root, name string) (res *os.File, err error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.Join(fmt.Errorf("unable to open regular state file: %s", name), err, file.Close())
	}
	return file, nil
}

// @ ensures err == nil ==> acc(res)
func capturePolicies(root *os.Root, base string, defaults pathPolicy) (res map[string]pathPolicy, err error) {
	policies := map[string]pathPolicy{".": defaults}
	items, err := authorityTree(root, base)
	// @ ghost if err == nil {
	// @ 	assert forall i int :: { &items[i] } 0 <= i && i < len(items) ==> acc(&items[i])
	// @ }
	if len(items) == 0 && errors.Is(err, fs.ErrNotExist) {
		return policies, nil
	}
	if err != nil {
		return nil, err
	}
	// @ invariant acc(policies)
	// @ invariant forall i int :: { &items[i] } 0 <= i && i < len(items) ==> acc(&items[i]) && items[i].info != nil
	for _, item := range items {
		metadata, ok := item.info.Sys().(*syscall.Stat_t)
		if !ok || metadata == nil {
			return nil, fmt.Errorf("filesystem ownership metadata unavailable for %q", item.relative)
		}
		// @ inhale acc(metadata, _)
		policies[item.relative] = pathPolicy{
			UID: int(metadata.Uid), GID: int(metadata.Gid),
			Mode: item.info.Mode().Perm(), Sensitive: defaults.Sensitive,
		}
	}
	return policies, nil
}

// @ requires acc(policies, _) && item.info != nil
// @ ensures acc(policies, _)
func policyFor(item treeItem, policies map[string]pathPolicy) (res pathPolicy) {
	policy, found := policies[item.relative]
	if !found {
		// @ invariant acc(policies, _)
		for parent := path.Dir(item.relative); ; parent = path.Dir(parent) {
			if inherited, ok := policies[parent]; ok {
				policy = inherited
				break
			}
		}
		mode := item.info.Mode().Perm()
		if item.info.IsDir() {
			policy.Mode = mode&0o775 | 0o700
		} else {
			policy.Mode = mode&0o664 | 0o600
		}
	}
	if policy.Sensitive {
		if item.info.IsDir() {
			policy.Mode &= 0o750
		} else {
			policy.Mode &= 0o640
		}
	}
	return policy
}

func setPolicy(file *os.File, policy pathPolicy) error {
	if os.Geteuid() == 0 {
		if err := file.Chown(policy.UID, policy.GID); err != nil {
			return err
		}
	}
	return file.Chmod(policy.Mode.Perm())
}

// @ requires item.info != nil && item.info.Mode().IsRegular()
func copyRegular(src, dst *os.Root, item treeItem, target string, policy pathPolicy) (err error) {
	// @ share err
	input, err := openRegular(src, item.name)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := dst.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer closeInto(&err, output)
	if _, err := io.Copy(output, input); err != nil {
		return err
	}
	if err := setPolicy(output, policy); err != nil {
		return err
	}
	return output.Sync()
}

// closeInto joins the close error into the caller's named result.
// @ preserves acc(err)
func closeInto(err *error, file *os.File) {
	*err = errors.Join(*err, file.Close())
}

// @ requires acc(policies, _)
// @ requires forall i int :: { &items[i] } 0 <= i && i < len(items) ==> acc(&items[i], _) && items[i].info != nil && Supported(items[i].info)
func copyTree(src, dst *os.Root, items []treeItem, policies map[string]pathPolicy) error {
	// @ invariant acc(policies, _)
	// @ invariant forall i int :: { &items[i] } 0 <= i && i < len(items) ==> acc(&items[i], _) && items[i].info != nil && Supported(items[i].info)
	for _, item := range items {
		target := path.Join("replacement", item.relative)
		if item.info.IsDir() {
			if err := dst.Mkdir(target, 0o700); err != nil {
				return err
			}
		} else if err := copyRegular(src, dst, item, target, policyFor(item, policies)); err != nil {
			return err
		}
	}
	// @ invariant acc(policies, _) && -1 <= i && i < len(items)
	// @ invariant forall j int :: { &items[j] } 0 <= j && j < len(items) ==> acc(&items[j], _) && items[j].info != nil && Supported(items[j].info)
	for i := len(items) - 1; i >= 0; i-- {
		item := items[i]
		if item.info.IsDir() {
			dir, err := dst.Open(path.Join("replacement", item.relative))
			if err != nil {
				return err
			}
			err = setPolicy(dir, policyFor(item, policies))
			if err == nil {
				err = dir.Sync()
			}
			if err := errors.Join(err, dir.Close()); err != nil {
				return err
			}
		}
	}
	return nil
}

func replaceAuthority(source, destination string, defaults pathPolicy) error {
	src, err := os.OpenRoot(path.Dir(source))
	if err != nil {
		return err
	}
	defer src.Close()
	items, err := authorityTree(src, path.Base(source))
	if err != nil {
		return err
	}

	parent := path.Dir(destination)
	// #nosec G301 G703 -- the registry selects the destination, and missing parents inherit the process umask
	if err := os.MkdirAll(parent, 0o777); err != nil {
		return err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	name := path.Base(destination)
	policies, err := capturePolicies(root, name, defaults)
	if err != nil {
		return err
	}
	// A fixed name, so the next restore removes what a power cut left behind.
	// The caller holds the operation lock.
	workName := "." + name + ".nas-state-work"
	if err := root.RemoveAll(workName); err != nil {
		return err
	}
	if err := root.Mkdir(workName, 0o700); err != nil {
		return err
	}
	workRoot, err := root.OpenRoot(workName)
	if err != nil {
		return err
	}
	err = copyTree(src, workRoot, items, policies)
	replaced := false
	if err == nil {
		replaced, err = exchange(root, workName, name)
	}
	// After the exchange the work directory holds the previous content.
	err = errors.Join(err, workRoot.RemoveAll("replacement"), workRoot.Close(), root.Remove(workName))
	if replaced {
		return outcome.Committed(destination, err)
	}
	return err
}

// exchange puts the replacement at name. An error with replaced set came after
// that: the new content is visible, but a power cut can still undo it.
func exchange(root *os.Root, workName, name string) (replaced bool, err error) {
	info, err := root.Lstat(name)
	flags := uint(unix.RENAME_EXCHANGE)
	if errors.Is(err, fs.ErrNotExist) {
		flags = unix.RENAME_NOREPLACE
	} else if err != nil {
		return false, err
	} else if !info.IsDir() && !info.Mode().IsRegular() {
		return false, fmt.Errorf("refusing to replace unsupported destination: %s", name)
	}
	directory, err := root.Open(".")
	if err != nil {
		return false, err
	}
	defer directory.Close()
	// One exchange, so a power cut never leaves the destination missing.
	fd := int(directory.Fd()) // #nosec G115 -- an open descriptor fits an int
	if err := unix.Renameat2(fd, path.Join(workName, "replacement"), fd, name, flags); err != nil {
		return false, err
	}
	return true, directory.Sync()
}

func removeAuthority(filename string) error {
	root, err := os.OpenRoot(path.Dir(filename))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	name := path.Base(filename)
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return fmt.Errorf("Refusing to remove unsupported path: %s", filename)
	}
	return root.RemoveAll(name)
}
