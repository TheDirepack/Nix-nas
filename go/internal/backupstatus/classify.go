package backupstatus

import (
	"net"
	"net/netip"
	"os"
	"path"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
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
type Mount struct{ Point, Filesystem, Source string }

// ParseMountinfo returns the mount point, filesystem type and source of each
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
		if backuprule.Under(p, mounts[i].Point) && (best == nil || len(mounts[i].Point) >= len(best.Point)) {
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
func Classify(reference, zfsPool, zfsRoot string, mounts []Mount, resolve func(string) string) Classification {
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
	underPool := backuprule.Under(lexical, zfsRoot) || backuprule.Under(resolved, zfsRoot)
	mount := ContainingMount(resolved, mounts)
	found = mount != nil
	if !found {
		mount = &Mount{}
	}
	location := backuprule.LocalLocation(underPool, found, mount.Filesystem == "zfs" && backuprule.OnPool(mount.Source, zfsPool),
		volatileFilesystems[mount.Filesystem], mount.Point == "/")
	return Classification{"local", location}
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

// Repository is the classified configured repository.
type Repository struct {
	Source   string
	Backend  string
	Location backuprule.Location
	Error    string
}

// ConfiguredRepository classifies the repository the Restic units use under policy.
func ConfiguredRepository(policy *Policy, mounts []Mount) Repository {
	reference, err := policy.repositoryReference()
	if err != nil {
		return Repository{Source: policy.source(), Backend: "unknown", Location: backuprule.Unavailable, Error: err.Error()}
	}
	classified := Classify(reference, policy.ZFSPool, policy.ZFSRoot.String(), mounts, nil)
	return Repository{Source: policy.source(), Backend: classified.Backend, Location: classified.Location}
}

// CheckReadiness returns the reasons the configuration cannot claim an
// off-pool copy. ZFS replication satisfies the requirement on its own;
// otherwise the Restic repository must be backuprule.Ready.
func CheckReadiness(policy *Policy, mounts []Mount) []string {
	if policy.ReplicationTarget != "" {
		return nil
	}
	if !policy.Enabled || !policy.UsesRepositoryFile() {
		return []string{"installationReady requires an off-pool Restic repository or enabled ZFS replication."}
	}
	repository := ConfiguredRepository(policy, mounts)
	if backuprule.Ready(repository.Location) {
		return nil
	}
	switch repository.Location {
	case backuprule.Unavailable:
		return []string{repository.Error}
	case backuprule.SamePool:
		return []string{"nas.backup.repositoryFile names a path on the managed ZFS pool; it is not an independent backup."}
	case backuprule.Volatile:
		return []string{"nas.backup.repositoryFile names a memory-backed or pseudo filesystem that is lost at reboot."}
	case backuprule.Unverified:
		return []string{"nas.backup.repositoryFile names a local path whose filesystem could not be determined."}
	case backuprule.ThisHost:
		return []string{"nas.backup.repositoryFile names a backend served by this host; it is not an independent backup."}
	case backuprule.Invalid, backuprule.SystemDisk, backuprule.OffPool, backuprule.Network:
	}
	return []string{"nas.backup.repositoryFile must name an absolute local path or a supported Restic backend with a destination."}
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
