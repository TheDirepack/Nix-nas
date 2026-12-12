package backupstatus

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	networkBackends = map[string]bool{"sftp": true, "rest": true, "s3": true, "azure": true, "gs": true, "swift": true, "b2": true, "rclone": true}
	// Memory-backed and kernel pseudo filesystems lose a repository at reboot.
	volatileFilesystems = map[string]bool{
		"tmpfs": true, "ramfs": true, "devtmpfs": true, "proc": true, "sysfs": true, "devpts": true,
		"cgroup": true, "cgroup2": true, "debugfs": true, "tracefs": true, "securityfs": true,
		"configfs": true, "pstore": true, "bpf": true, "efivarfs": true, "mqueue": true, "hugetlbfs": true,
	}
	schemePattern = regexp.MustCompile(`^([a-z][a-z0-9]*):`)
	octalEscape   = regexp.MustCompile(`\\([0-7]{3})`)
)

// Mount is one mountinfo row.
type Mount struct{ Point, Filesystem, Source string }

func unescapeMountField(value string) string {
	return octalEscape.ReplaceAllStringFunc(value, func(escaped string) string {
		code, _ := strconv.ParseInt(escaped[1:], 8, 32)
		return string(rune(code))
	})
}

// pySplitlines ports str.splitlines for the line boundaries it recognises.
func pySplitlines(text string) []string {
	var lines []string
	start := 0
	runes := []rune(text)
	offsets := make([]int, len(runes)+1)
	position := 0
	for i, r := range runes {
		offsets[i] = position
		position += len(string(r))
	}
	offsets[len(runes)] = position
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			end := i
			if runes[i] == '\r' && i+1 < len(runes) && runes[i+1] == '\n' {
				i++
			}
			lines = append(lines, text[start:offsets[end]])
			start = offsets[i+1]
		}
	}
	if start < len(text) {
		lines = append(lines, text[start:])
	}
	return lines
}

// ParseMountinfo returns the mount point, filesystem type and source of each
// well-formed mountinfo row.
func ParseMountinfo(text string) []Mount {
	var mounts []Mount
	for _, line := range pySplitlines(text) {
		left, right, found := strings.Cut(line, " - ")
		fields := strings.FieldsFunc(left, pyIsSpace)
		tail := strings.FieldsFunc(right, pyIsSpace)
		if !found || len(fields) < 5 || len(tail) < 2 {
			continue
		}
		mounts = append(mounts, Mount{unescapeMountField(fields[4]), tail[0], unescapeMountField(tail[1])})
	}
	return mounts
}

func containingMount(path purePath, mounts []Mount) *Mount {
	var best *Mount
	for i := range mounts {
		if path.under(parsePure(mounts[i].Point)) && (best == nil || len(mounts[i].Point) >= len(best.Point)) {
			best = &mounts[i]
		}
	}
	return best
}

func onPool(source, pool string) bool {
	return source == pool || strings.HasPrefix(source, pool+"/")
}

// Classify classifies a Restic repository string without returning the string.
//
// Location is "network" for a Restic network backend, "same-pool" for a local
// path on the managed pool, "system-disk" for a path on the root filesystem,
// "volatile" for a memory-backed or pseudo filesystem, "off-pool" for a local
// path mounted from another filesystem, "unverified" when the mount cannot be
// determined (mountinfo nil or no containing mount), and "invalid" for a
// relative path, an unknown scheme, or a backend without a destination.
func Classify(reference, zfsPool, zfsRoot string, mountinfo *string, resolve func(string) string) map[string]string {
	result := func(backend, location string) map[string]string {
		return map[string]string{"backend": backend, "location": location}
	}
	scheme := ""
	if submatch := schemePattern.FindStringSubmatch(reference); submatch != nil {
		scheme = submatch[1]
	}
	if networkBackends[scheme] {
		if strings.Trim(reference[len(scheme)+1:], ":/ \t") == "" {
			return result(scheme, "invalid")
		}
		return result(scheme, "network")
	}
	var candidate string
	switch {
	case scheme == "local":
		candidate = reference[len("local:"):]
	case strings.HasPrefix(reference, "/"):
		candidate = reference
	default:
		backend := scheme
		if backend == "" {
			backend = "local"
		}
		return result(backend, "invalid")
	}
	if !strings.HasPrefix(candidate, "/") {
		return result("local", "invalid")
	}
	if resolve == nil {
		resolve = realpath
	}
	root := parsePure(normpath(zfsRoot))
	lexical := parsePure(normpath(candidate))
	resolved := parsePure(resolve(candidate))
	if lexical.under(root) || resolved.under(root) {
		return result("local", "same-pool")
	}
	if mountinfo == nil {
		return result("local", "unverified")
	}
	mount := containingMount(resolved, ParseMountinfo(*mountinfo))
	switch {
	case mount == nil:
		return result("local", "unverified")
	case mount.Filesystem == "zfs" && onPool(mount.Source, zfsPool):
		return result("local", "same-pool")
	case volatileFilesystems[mount.Filesystem]:
		return result("local", "volatile")
	case mount.Point == "/":
		return result("local", "system-disk")
	}
	return result("local", "off-pool")
}

// ConfiguredRepository classifies the repository the Restic units use under policy.
func ConfiguredRepository(policy *Policy, mountinfo *string) map[string]string {
	source, reference, err := repositoryReference(policy)
	if err != nil {
		return map[string]string{"source": "repository-file", "backend": "unknown", "location": "unavailable", "error": err.Error()}
	}
	classified := Classify(reference, policy.ZFSPool, policy.ZFSRoot, mountinfo, nil)
	classified["source"] = source
	return classified
}

// CheckReadiness returns the reasons the configuration cannot claim an
// off-pool copy.
//
// ZFS replication satisfies the requirement on its own. Otherwise the Restic
// repository must be readable and must not name a path on the managed pool.
// A path that currently resolves to the root filesystem is not rejected here:
// at boot its intended disk may not be mounted yet, so status reports it.
// Every other location that is not demonstrably off-pool fails closed.
func CheckReadiness(policy *Policy, mountinfo *string) []string {
	if policy.Replication {
		return nil
	}
	if !policy.Enabled || policy.RepositorySource != "repository-file" {
		return []string{"installationReady requires an off-pool Restic repository or enabled ZFS replication."}
	}
	repository := ConfiguredRepository(policy, mountinfo)
	switch repository["location"] {
	case "unavailable":
		return []string{repository["error"]}
	case "same-pool":
		return []string{"nas.backup.repositoryFile names a path on the managed ZFS pool; it is not an independent backup."}
	case "invalid":
		return []string{"nas.backup.repositoryFile must name an absolute local path or a supported Restic backend with a destination."}
	case "volatile":
		return []string{"nas.backup.repositoryFile names a memory-backed or pseudo filesystem that is lost at reboot."}
	case "unverified":
		return []string{"nas.backup.repositoryFile names a local path whose filesystem could not be determined."}
	}
	return nil
}
