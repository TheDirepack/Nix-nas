package backupstatus

import (
	"net"
	"net/netip"
	"os"
	"path"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

var (
	networkBackends = map[string]bool{"sftp": true, "rest": true, "s3": true, "azure": true, "gs": true, "swift": true, "b2": true, "rclone": true}
	// Memory-backed and kernel pseudo filesystems lose a repository at reboot.
	volatileFilesystems = map[string]bool{
		"tmpfs": true, "ramfs": true, "devtmpfs": true, "proc": true, "sysfs": true, "devpts": true,
		"cgroup": true, "cgroup2": true, "debugfs": true, "tracefs": true, "securityfs": true,
		"configfs": true, "pstore": true, "bpf": true, "efivarfs": true, "mqueue": true, "hugetlbfs": true,
	}

	locationNames = map[backuprule.Location]string{
		backuprule.Unavailable: "unavailable", backuprule.Invalid: "invalid", backuprule.Unverified: "unverified",
		backuprule.Volatile: "volatile", backuprule.SamePool: "same-pool", backuprule.SystemDisk: "system-disk",
		backuprule.OffPool: "off-pool", backuprule.Network: "network",
		backuprule.ThisHost: "this-host",
	}
)

// Mount is one mountinfo row.
type Mount struct{ Root, Point, Filesystem, Source string }

// ParseMountinfo returns the mount root, mount point, filesystem type and source of each
// well-formed row of /proc/self/mountinfo (proc(5)): fields are separated by
// single spaces, the optional fields end at "-", and the kernel escapes
// space, tab, newline and backslash as \ooo.
func ParseMountinfo(text string) []Mount {
	var mounts []Mount
	for _, line := range strings.Split(text, "\n") {
		left, right, found := strings.Cut(line, " - ")
		fields, tail := strings.Split(left, " "), strings.Split(right, " ")
		if !found || len(fields) < 6 || len(tail) < 2 {
			continue
		}
		mounts = append(mounts, Mount{
			Root:       backuprule.UnescapeMountField(fields[3]),
			Point:      backuprule.UnescapeMountField(fields[4]),
			Filesystem: tail[0],
			Source:     backuprule.UnescapeMountField(tail[1]),
		})
	}
	return mounts
}

// ContainingMount returns the mount that holds the clean path p, or nil.
func ContainingMount(p string, mounts []Mount) *Mount {
	var best *Mount
	for i := range mounts {
		if backuprule.Beneath(mounts[i].Point, p) && (best == nil || len(mounts[i].Point) >= len(best.Point)) {
			best = &mounts[i]
		}
	}
	return best
}

// Classification is where a repository lives, without the repository string.
type Classification struct {
	Backend  string
	Location backuprule.Location
}

// Classify classifies a Restic repository string. mounts is nil when the
// mount table is unavailable; resolve follows symlinks of a local path.
func Classify(reference, storagePool, storageRoot string, mounts []Mount, resolve func(string) string) Classification {
	scheme, _, found := strings.Cut(reference, ":")
	if !found || !inputrule.Word(scheme, inputrule.Lower, inputrule.LowerDigits, len(scheme)) {
		scheme = ""
	}
	if networkBackends[scheme] {
		rest := reference[len(scheme)+1:]
		if strings.Trim(rest, ":/ \t") == "" {
			return Classification{scheme, backuprule.Invalid}
		}
		return Classification{scheme, backuprule.NetworkLocation(targetsThisHost(scheme, rest))}
	}
	candidate := reference
	switch {
	case scheme == "local":
		candidate = reference[len("local:"):]
	case scheme != "":
		return Classification{scheme, backuprule.Invalid}
	}
	if !strings.HasPrefix(candidate, "/") {
		return Classification{"local", backuprule.Invalid}
	}
	if resolve == nil {
		resolve = realpath
	}
	lexical, resolved := path.Clean(candidate), path.Clean(resolve(candidate))
	underPool := backuprule.Beneath(storageRoot, lexical) || backuprule.Beneath(storageRoot, resolved)
	mount := ContainingMount(resolved, mounts)
	found = mount != nil
	if !found {
		mount = &Mount{}
	}
	expectedFS := storageplanrule.MountFilesystem(storage.Selected())
	samePoolMount := false
	if expectedFS != "" && mount.Filesystem == expectedFS {
		if expectedFS == "btrfs" {
			if strings.HasPrefix(mount.Source, "/dev/mapper/nas-"+storagePool+"-") {
				samePoolMount = true
			} else if poolMount := ContainingMount(storageRoot, mounts); poolMount != nil && poolMount.Filesystem == "btrfs" && mount.Source == poolMount.Source {
				samePoolMount = true
			}
		} else {
			samePoolMount = backuprule.OnPool(mount.Source, storagePool)
		}
	}
	location := backuprule.LocalLocation(underPool, found, samePoolMount,
		volatileFilesystems[mount.Filesystem], mount.Point == "/")
	return Classification{"local", location}
}

// replicaLocation says where the target of the replication is. Only a path can
// be on this machine without naming its pool: the target of Btrfs.
func (policy *Policy) replicaLocation(mounts []Mount) backuprule.Location {
	target := policy.ReplicationTarget
	switch host, _, remote := strings.Cut(target, ":"); {
	case target == "":
		return backuprule.Invalid
	case strings.HasPrefix(target, "/"):
		return Classify("local:"+target, policy.StoragePool, policy.StorageRoot.String(), mounts, nil).Location
	case remote && !strings.Contains(host, "/"):
		return backuprule.NetworkLocation(targetsThisHost("", target))
	case storageplanrule.InPool(target, policy.StoragePool):
		return backuprule.SamePool
	}
	return backuprule.OffPool
}

// isThisHost reports whether a host name or address designates this machine;
// tests replace it.
var isThisHost = machineHost

// targetsThisHost reports whether a network repository is served by this
// machine: a loopback or local-interface endpoint, or an rclone remote of the
// local backend. Names are not resolved, so an alias for this host is not seen.
func targetsThisHost(scheme, rest string) bool {
	if scheme == "rclone" {
		remote, _, found := strings.Cut(rest, ":")
		return !found || strings.Contains(remote, "/") || remote == "local" || (remote == "" && strings.HasPrefix(rest, ":local"))
	}
	if i := strings.Index(rest, "://"); i >= 0 && !strings.Contains(rest[:i], "/") {
		rest = rest[i+3:]
	}
	authority, _, _ := strings.Cut(strings.TrimPrefix(rest, "//"), "/")
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	host := authority
	if strings.HasPrefix(authority, "[") {
		host, _, _ = strings.Cut(authority[1:], "]")
	} else {
		host, _, _ = strings.Cut(authority, ":")
	}
	return host != "" && isThisHost(host)
}

func machineHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "localhost" || host == "localhost.localdomain" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		if address.IsLoopback() || address.IsUnspecified() {
			return true
		}
		interfaces, _ := net.InterfaceAddrs()
		for _, candidate := range interfaces {
			if prefix, err := netip.ParsePrefix(candidate.String()); err == nil && prefix.Addr().Unmap() == address {
				return true
			}
		}
		return false
	}
	name, err := os.Hostname()
	name = strings.ToLower(name)
	return err == nil && name != "" && (host == name || host == strings.SplitN(name, ".", 2)[0])
}

const maxSymlinkDepth = 40

// realpath resolves symlinks like os.path.realpath(strict=False): components
// that do not exist are kept verbatim and loops are left unresolved.
func realpath(raw string) string {
	pending := reverseComponents(raw)
	resolved := []string{}
	links := 0
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch name {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		candidate := "/" + strings.Join(append(append([]string{}, resolved...), name), "/")
		info, err := os.Lstat(candidate)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			resolved = append(resolved, name)
			continue
		}
		links++
		target, err := os.Readlink(candidate)
		if links > maxSymlinkDepth || err != nil {
			resolved = append(resolved, name)
			for i := len(pending) - 1; i >= 0; i-- {
				resolved = append(resolved, pending[i])
			}
			return "/" + strings.Join(resolved, "/")
		}
		if strings.HasPrefix(target, "/") {
			resolved = resolved[:0]
		}
		pending = append(pending, reverseComponents(target)...)
	}
	return "/" + strings.Join(resolved, "/")
}

func reverseComponents(raw string) []string {
	parts := strings.Split(raw, "/")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	return parts
}
