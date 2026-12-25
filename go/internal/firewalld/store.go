package firewalld

import (
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
)

type firewallNameXML struct {
	Name string `xml:"name,attr"`
}

type firewallPortXML struct {
	Port     string `xml:"port,attr"`
	Protocol string `xml:"protocol,attr"`
	ToPort   string `xml:"to-port,attr,omitempty"`
}

type firewallAddressXML struct {
	Address string `xml:"address,attr"`
}

type firewallRuleXML struct {
	Family      string             `xml:"family,attr"`
	Priority    int                `xml:"priority,attr"`
	Destination firewallAddressXML `xml:"destination"`
	Port        *firewallPortXML   `xml:"port"`
	Accept      *struct{}          `xml:"accept"`
	Drop        *struct{}          `xml:"drop"`
}

type firewallZoneXML struct {
	XMLName   xml.Name        `xml:"zone"`
	Interface firewallNameXML `xml:"interface"`
}

type firewallPolicyXML struct {
	XMLName  xml.Name          `xml:"policy"`
	Target   string            `xml:"target,attr"`
	Priority int               `xml:"priority,attr"`
	Ports    []firewallPortXML `xml:"port"`
	Forwards []firewallPortXML `xml:"forward-port"`
	Rules    []firewallRuleXML `xml:"rule"`
	Ingress  firewallNameXML   `xml:"ingress-zone"`
	Egress   firewallNameXML   `xml:"egress-zone"`
}

// joinedPorts merges overlapping ranges, which firewalld does at run time but
// not in its files.
func joinedPorts(ports []firewallrule.Port) []firewallPortXML {
	sorted := slices.SortedFunc(slices.Values(ports), func(a, b firewallrule.Port) int {
		return cmp.Or(cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.First, b.First))
	})
	var joined []firewallrule.Port
	for _, port := range sorted {
		if last := len(joined) - 1; last >= 0 && joined[last].Protocol == port.Protocol && port.First <= joined[last].Last+1 {
			joined[last].Last = max(joined[last].Last, port.Last)
			continue
		}
		joined = append(joined, port)
	}
	result := make([]firewallPortXML, 0, len(joined))
	for _, port := range joined {
		text := strconv.Itoa(port.First)
		if port.Last != port.First {
			text += "-" + strconv.Itoa(port.Last)
		}
		result = append(result, firewallPortXML{Port: text, Protocol: port.Protocol})
	}
	return result
}

type firewallEntry struct {
	mode fs.FileMode
	// data is the content of a file or the target of a symbolic link.
	data string
}

// firewallTree is a firewalld configuration directory, keyed by relative path.
type firewallTree map[string]firewallEntry

func readFirewallTree(root string) (firewallTree, error) {
	tree := firewallTree{}
	err := filepath.WalkDir(root, func(path string, item fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := item.Info()
		if err != nil {
			return err
		}
		entry := firewallEntry{mode: info.Mode()}
		//exhaustive:ignore
		switch entry.mode.Type() {
		case fs.ModeDir:
		case fs.ModeSymlink:
			entry.data, err = os.Readlink(path)
		case 0:
			var data []byte
			data, err = os.ReadFile(path) // #nosec G304 G122 -- walks the configuration directory of firewalld, which only root writes
			entry.data = string(data)
		default:
			err = fmt.Errorf("%s is not a file of a firewalld configuration", path)
		}
		tree[name] = entry
		return err
	})
	return tree, err
}

// ownedFirewallFile covers firewalld's own ".old" copies as well.
func ownedFirewallFile(name string) bool {
	directory, file := filepath.Split(name)
	object, isObject := strings.CutSuffix(strings.TrimSuffix(file, ".old"), ".xml")
	return isObject && (directory == "zones/" || directory == "policies/") && nativerule.OwnsFirewallObject(object)
}

// withObjects returns the tree with exactly the given objects of V2.
func (tree firewallTree) withObjects(objects []nativeObject) (firewallTree, error) {
	next := maps.Clone(tree)
	maps.DeleteFunc(next, func(name string, _ firewallEntry) bool { return ownedFirewallFile(name) })
	for _, object := range objects {
		directory := "policies"
		if object.kind == "zone" {
			directory = "zones"
		}
		if _, present := next[directory]; !present {
			next[directory] = firewallEntry{mode: fs.ModeDir | 0o700}
		}
		data, err := xml.Marshal(object.config)
		if err != nil {
			return nil, err
		}
		next[directory+"/"+object.name+".xml"] = firewallEntry{mode: 0o600, data: xml.Header + string(data) + "\n"}
	}
	return next, nil
}

func (tree firewallTree) write(root string) error {
	var directories []string
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		entry, path := tree[name], filepath.Join(root, name)
		var err error
		//exhaustive:ignore
		switch entry.mode.Type() {
		case fs.ModeDir:
			directories = append(directories, path)
			err = os.Mkdir(path, entry.mode.Perm())
		case fs.ModeSymlink:
			err = os.Symlink(entry.data, path)
		default:
			err = writeSynced(path, entry)
		}
		if err != nil {
			return err
		}
	}
	for _, directory := range directories {
		if err := nascommon.FsyncDirectory(directory); err != nil {
			return err
		}
	}
	return nil
}

func writeSynced(path string, entry firewallEntry) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, entry.mode.Perm()) // #nosec G304 -- a path below the new staging directory
	if err != nil {
		return err
	}
	_, err = file.WriteString(entry.data)
	return errors.Join(err, file.Sync(), file.Close())
}

func exchangeDirectories(a, b string) error {
	if err := unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE); err != nil {
		return fmt.Errorf("exchange the firewalld configuration: %w", err)
	}
	return nascommon.FsyncDirectory(filepath.Dir(b))
}
