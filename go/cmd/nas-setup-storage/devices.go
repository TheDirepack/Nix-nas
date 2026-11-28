package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type blockNode struct {
	ID       string      `json:"maj:min"`
	Type     string      `json:"type"`
	ReadOnly *bool       `json:"ro"`
	Mounts   []*string   `json:"mountpoints"`
	Children []blockNode `json:"children"`
}

func deviceNumber(number uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(number), unix.Minor(number))
}

func swapDevices() (map[string]bool, error) {
	table, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(table)), "\n")
	if !strings.HasPrefix(lines[0], "Filename") {
		return nil, errors.New("invalid swap table")
	}
	used := make(map[string]bool)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 5 {
			return nil, errors.New("invalid swap entry")
		}
		path := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(fields[0])
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return nil, fmt.Errorf("inspect active swap: %w", err)
		}
		number := st.Dev
		if st.Mode&unix.S_IFMT == unix.S_IFBLK {
			number = st.Rdev
		}
		used[deviceNumber(number)] = true
	}
	return used, nil
}

func inspectInventory(nodes []blockNode, swaps, seen, unsafe map[string]bool, parents []string, ancestorInUse bool) error {
	for _, node := range nodes {
		if node.ID == "" || node.Type == "" || node.ReadOnly == nil || node.Mounts == nil {
			return errors.New("incomplete block device inventory")
		}
		seen[node.ID] = true
		chain := append(parents, node.ID)
		inUse := ancestorInUse || swaps[node.ID] || *node.ReadOnly ||
			(node.Type != "disk" && node.Type != "part" && node.Type != "loop")
		for _, mount := range node.Mounts {
			inUse = inUse || (mount != nil && *mount != "")
		}
		if inUse {
			for _, id := range chain {
				unsafe[id] = true
			}
		}
		if err := inspectInventory(node.Children, swaps, seen, unsafe, chain, inUse); err != nil {
			return err
		}
	}
	return nil
}

func verifyDevices(disks []device) error {
	output, err := run(nil, "lsblk", "--json", "--tree", "--output", "NAME,MAJ:MIN,TYPE,MOUNTPOINTS,RO")
	if err != nil {
		return err
	}
	var inventory struct {
		Devices []blockNode `json:"blockdevices"`
	}
	if err := json.Unmarshal(output, &inventory); err != nil {
		return fmt.Errorf("read block device inventory: %w", err)
	}
	swaps, err := swapDevices()
	if err != nil {
		return err
	}
	seen, unsafe := make(map[string]bool), make(map[string]bool)
	if err := inspectInventory(inventory.Devices, swaps, seen, unsafe, nil, false); err != nil {
		return err
	}
	for _, disk := range disks {
		if !seen[disk.MajorMinor] || unsafe[disk.MajorMinor] {
			return fmt.Errorf("storage device %s is missing, in use, or read-only", disk.Path)
		}
		if err := verifyIdentity(disk); err != nil {
			return fmt.Errorf("recheck storage device %s: %w", disk.Path, err)
		}
	}
	return nil
}

// The CLI tools reopen device paths. Refuse aliases in directories that an
// unprivileged user could redirect between validation and that open.
func trustedDevicePath(path string) error {
	for hops := 0; hops < 40; hops++ {
		if !strings.HasPrefix(path, "/dev/") {
			return errors.New("device path escapes /dev")
		}
		current := "/"
		parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
		redirected := false
		for index, part := range parts {
			current = filepath.Join(current, part)
			var st unix.Stat_t
			if err := unix.Lstat(current, &st); err != nil {
				return err
			}
			if st.Uid != 0 {
				return errors.New("device path is not root-owned")
			}
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				target, err := os.Readlink(current)
				if err != nil {
					return err
				}
				remaining := target
				for strings.HasPrefix(remaining, "../") {
					remaining = strings.TrimPrefix(remaining, "../")
				}
				if strings.Contains("/"+remaining+"/", "/../") {
					return errors.New("device alias contains ambiguous traversal")
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(current), target)
				}
				path = filepath.Join(append([]string{target}, parts[index+1:]...)...)
				redirected = true
				break
			}
			if index < len(parts)-1 && (st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0o022 != 0) {
				return errors.New("device path contains an untrusted directory")
			}
		}
		if !redirected {
			return nil
		}
	}
	return errors.New("too many device path redirects")
}

func verifyIdentity(disk device) error {
	if err := trustedDevicePath(filepath.Clean(disk.Path)); err != nil {
		return err
	}
	// Exclusive block opens also detect kernel claims that have no mountpoint.
	fd, err := unix.Open(disk.Path, unix.O_RDONLY|unix.O_EXCL|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	changed := errors.New("device identity changed after confirmation")
	if st.Mode&unix.S_IFMT != unix.S_IFBLK || deviceNumber(st.Rdev) != disk.MajorMinor {
		return changed
	}
	sysPath, err := filepath.EvalSymlinks(filepath.Join("/sys/dev/block", disk.MajorMinor))
	if err != nil || sysPath != disk.SysPath {
		return changed
	}
	size, err := os.ReadFile(filepath.Join(sysPath, "size"))
	if err != nil || strings.TrimSpace(string(size)) != disk.Size {
		return changed
	}
	start, err := os.ReadFile(filepath.Join(sysPath, "start"))
	if err == nil {
		sysPath = filepath.Dir(sysPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	seq, err := os.ReadFile(filepath.Join(sysPath, "diskseq"))
	if err != nil || strings.TrimSpace(string(seq)) != disk.DiskSeq || strings.TrimSpace(string(start)) != disk.Start {
		return changed
	}
	return nil
}
