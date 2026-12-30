package preset

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/appsource"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Run runs a command with this input.
type Run func(input string, argv ...string) (nascommon.CommandResult, error)

// Installer puts presets on this NAS.
type Installer struct {
	Catalogue Catalogue
	// Root is the mount point of Dataset, which holds the data of the NAS.
	Root, Dataset string
	// PublicHost is the name of the NAS, with its port if it is not 443.
	PublicHost string
	// Apps holds a directory with the sources of each application.
	Apps string
	Run  Run
}

const (
	control = "nas-managed-services-control"
	secret  = "@SECRET@"
	// recordFile remembers where the preset of an application came from.
	recordFile = "preset.json"
)

type record struct {
	Source string `json:"source"`
	SHA256 string `json:"sha256"`
}

type resource struct {
	Path      string `json:"path"`
	Dataset   string `json:"dataset"`
	directory string // below the root
}

// Review is what the administrator decides about.
type Review struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Digest      string   `json:"digest"`
	Address     string   `json:"address"`
	Access      []string `json:"access"`
	Images      []string `json:"images"`
	Storage     []string `json:"storage"`
	After       string   `json:"after"`
	// Administrator is the account that the installation created.
	Administrator *Administrator `json:"administrator,omitempty"`
}

// plan is a preset with the names of this NAS.
type plan struct {
	Review
	preset           Preset
	service, compose string
	revision         string
	storage          map[string]resource
	// address is where the application takes the requests of its setup.
	address string
}

func (i Installer) command(input string, argv ...string) (string, error) {
	result, err := i.Run(input, argv...)
	if err == nil && result.ReturnCode != 0 {
		err = failure(argv[0], result)
	}
	return result.Stdout, err
}

func failure(command string, result nascommon.CommandResult) error {
	text := strings.TrimSpace(result.Stderr)
	var fault struct{ Error struct{ Message string } }
	if json.Unmarshal([]byte(text), &fault) == nil && fault.Error.Message != "" {
		text = fault.Error.Message
	}
	return fmt.Errorf("%s: %s", command, cmp.Or(text, fmt.Sprintf("exit status %d", result.ReturnCode)))
}

// host is the name of the application and the port of the NAS. In the network
// of a home a name has two parts, because many computers look up no others there.
func (i Installer) host(id string) (name, port string) {
	name, port, found := strings.Cut(i.PublicHost, ":")
	if found {
		port = ":" + port
	}
	if strings.HasSuffix(name, ".local") {
		return id + ".local", port
	}
	return id + "." + name, port
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}

// render replaces the default names, with which a preset is written.
func (i Installer) render(id, text string) string {
	host, port := i.host(id)
	written := id + ".local"
	text = strings.ReplaceAll(text, "https://"+written+"/", "https://"+written+port+"/")
	text = strings.NewReplacer("tank/nas/", i.Dataset+"/", "/tank/", i.Root+"/").Replace(text)
	var result strings.Builder
	for {
		at := strings.Index(text, written)
		if at < 0 {
			return result.String() + text
		}
		end := at + len(written)
		whole := (at == 0 || !wordByte(text[at-1])) && (end == len(text) || !wordByte(text[end]))
		result.WriteString(text[:at])
		if whole {
			result.WriteString(host)
		} else {
			result.WriteString(written)
		}
		text = text[end:]
	}
}

type document struct {
	Revision string `json:"revision"`
	Split    bool   `json:"split"`
	Files    []struct {
		Application string `json:"application"`
		YAML        string `json:"yaml"`
	} `json:"files"`
}

func (d document) installed(id string) string {
	for _, file := range d.Files {
		if file.Application == id {
			return file.YAML
		}
	}
	return ""
}

func (i Installer) desired() (document, error) {
	var state document
	out, err := i.command("", control, "document")
	if err == nil {
		err = json.Unmarshal([]byte(out), &state)
	}
	return state, err
}

// prepare checks the whole preset and changes nothing.
func (i Installer) prepare(preset Preset) (plan, error) {
	host, port := i.host(preset.ID)
	p := plan{
		preset: preset, service: i.render(preset.ID, preset.Files[serviceFile]), compose: i.render(preset.ID, preset.Files[composeFile]),
		Review: Review{
			ID: preset.ID, Name: preset.Name, Description: preset.Description, Digest: preset.Digest(),
			Address: "https://" + host + port + "/", Images: preset.images(), Access: []string{}, Storage: []string{},
			After: i.render(preset.ID, preset.After),
		},
	}
	state, err := i.desired()
	if err != nil {
		return p, err
	}
	switch {
	case !state.Split:
		return p, fmt.Errorf("the desired state is one file; run %s split first", control)
	case state.installed(preset.ID) != "":
		return p, fmt.Errorf("%s is already installed", preset.ID)
	}
	p.revision = state.Revision
	if err := i.compile(&p); err != nil {
		return p, err
	}
	out, err := i.command(p.service, control, "review-document", "-", p.revision, preset.ID)
	if err != nil {
		return p, err
	}
	var answer struct {
		Review []struct{ Service, Text string }
	}
	if err := json.Unmarshal([]byte(out), &answer); err != nil {
		return p, err
	}
	for _, fact := range answer.Review {
		p.Access = append(p.Access, fact.Text)
	}
	if preset.Setup != nil {
		p.Access = append(p.Access, fmt.Sprintf("The NAS creates its administrator %q and keeps the password", preset.Setup.User))
	}
	return p, nil
}

// compile lets the V2 compiler judge both files, and admits only one
// application with storage of its own or in the shares.
func (i Installer) compile(p *plan) (err error) {
	out, err := i.command(p.service, "nas-v2", "compile-snapshot")
	if err != nil {
		return err
	}
	var compiled struct {
		Effective struct {
			Services map[string]struct {
				Runtime struct {
					Type, Source string
					Images       map[string]string
				}
			} `json:"services"`
			StorageResources map[string]resource `json:"storageResources"`
			Derived          struct {
				Routes []compiledRoute `json:"routes"`
			} `json:"derived"`
		} `json:"effective"`
	}
	if err := json.Unmarshal([]byte(out), &compiled); err != nil {
		return err
	}
	service, found := compiled.Effective.Services[p.ID]
	if !found || len(compiled.Effective.Services) != 1 {
		return fmt.Errorf("a preset has one application with its own name, %s", p.ID)
	}
	if p.preset.Setup != nil {
		if p.address, err = setupAddress(p.preset.Setup.Route, compiled.Effective.Derived.Routes); err != nil {
			return err
		}
	}
	p.storage = compiled.Effective.StorageResources
	for _, name := range slices.Sorted(maps.Keys(p.storage)) {
		found := p.storage[name]
		relative, err := filepath.Rel(i.Root, found.Path)
		if err != nil || !strings.HasPrefix(relative, "apps/"+p.ID+"/") && !strings.HasPrefix(relative, "shares/") {
			return fmt.Errorf("a preset cannot use the storage %s", found.Path)
		}
		if found.Dataset != "" && found.Dataset != i.Dataset+"/"+relative {
			return fmt.Errorf("the path %s does not belong to the dataset %s", found.Path, found.Dataset)
		}
		found.directory = relative
		p.storage[name] = found
		p.Storage = append(p.Storage, found.Path)
	}
	for name := range p.preset.Files {
		if owner, _, found := strings.Cut(strings.TrimPrefix(name, firstFiles), "/"); found && p.storage[owner].Path == "" {
			return fmt.Errorf("the file %s belongs to no storage of the preset", name)
		}
	}
	switch source := service.Runtime.Source; {
	case p.compose == "" && source == "":
		return nil
	case p.compose == "" || service.Runtime.Type != "compose" || source != filepath.Join(appspec.AppRoot, p.ID, composeFile):
		return errors.New("the application of a preset runs one image or the compose.yaml of the preset")
	}
	work, err := os.MkdirTemp("", "nas-preset-")
	if err != nil {
		return err
	}
	defer statefile.RemoveTreeInto(&err, work)
	directory := filepath.Join(work, p.ID)
	file := filepath.Join(directory, composeFile)
	if err := errors.Join(os.Mkdir(directory, 0o700), statefile.WritePrivate(file, []byte(p.compose))); err != nil {
		return err
	}
	_, err = appsource.ReadCompose(work, p.ID, file, service.Runtime.Images)
	return err
}

// Review checks a preset and tells what it asks for.
func (i Installer) Review(preset Preset) (Review, error) {
	p, err := i.prepare(preset)
	return p.Review, err
}

// Install installs the preset whose review the administrator saw.
func (i Installer) Install(ctx context.Context, preset Preset, source, reviewed string) (Review, error) {
	if preset.Digest() != reviewed {
		return Review{}, errors.New("the preset changed since you looked at it; look at it again")
	}
	p, err := i.prepare(preset)
	if err != nil {
		return p.Review, err
	}
	if _, err := i.command("", "mountpoint", "--quiet", "--", i.Root); err != nil {
		return p.Review, fmt.Errorf("%s is not mounted; unlock the NAS first", i.Root)
	}
	earlier, err := i.earlierData(p)
	if err != nil {
		return p.Review, err
	}
	if err := i.createStorage(p); err != nil {
		return p.Review, err
	}
	if err := i.writeSources(p, source); err != nil {
		return p.Review, err
	}
	if preset.Setup == nil {
		return p.Review, i.save(p)
	}
	account, err := i.prepareAdministrator(p, earlier)
	if err != nil {
		return p.Review, err
	}
	if err := i.save(p); err != nil {
		return p.Review, err
	}
	err = i.setUp(ctx, &p, account)
	return p.Review, err
}

// save hands the application to the control command, which refuses a change with
// the status 1 or 2.
func (i Installer) save(p plan) error {
	result, err := i.Run(p.service, control, "replace-document", "-", p.revision, p.ID)
	if err == nil && result.ReturnCode != 0 {
		err = failure(control, result)
		if result.ReturnCode > 2 {
			err = fmt.Errorf("%w: %w", errUncertain, err)
		}
	}
	return err
}

// createStorage makes the datasets before the directories below them. It works
// beneath the root, so a link in the shares leads nowhere else.
func (i Installer) createStorage(p plan) (err error) {
	root, err := os.OpenRoot(i.Root)
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, root)
	for _, datasets := range []bool{true, false} {
		for _, name := range slices.Sorted(maps.Keys(p.storage)) {
			if storage := p.storage[name]; (storage.Dataset != "") == datasets {
				if err := i.createPlace(root, p, name, storage); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (i Installer) createPlace(root *os.Root, p plan, name string, storage resource) error {
	if storage.Dataset != "" {
		if err := i.createDataset(root, storage.directory); err != nil {
			return err
		}
	} else if info, err := root.Stat(storage.directory); err == nil && info.IsDir() {
		return nil
	} else if err := root.MkdirAll(storage.directory, 0o700); err != nil {
		return err
	}
	if err := admit(root, storage.directory); err != nil {
		return err
	}
	return p.writeFirstFiles(root, name, storage.directory)
}

// subvolumeInode is the inode of the root directory of every Btrfs subvolume.
const subvolumeInode = 256

// createDataset also creates what is missing between the dataset of the NAS and
// this one.
func (i Installer) createDataset(root *os.Root, directory string) error {
	parts := strings.Split(directory, "/")
	if storage.Selected() == storageplanrule.Btrfs {
		for at := range parts {
			below := strings.Join(parts[:at+1], "/")
			if info, err := root.Stat(below); err == nil && info.IsDir() {
				// The application needs its own subvolume, or no snapshot is of it alone. A
				// directory above it may stay one.
				if stat, ok := info.Sys().(*syscall.Stat_t); at < len(parts)-1 || ok && stat.Ino == subvolumeInode {
					continue
				}
				entries, err := fs.ReadDir(root.FS(), below)
				if err != nil {
					return err
				}
				if len(entries) != 0 {
					return fmt.Errorf("%s holds files already, so no new subvolume can be there", path.Join(i.Root, below))
				}
				if err := root.Remove(below); err != nil {
					return err
				}
			}
			if _, err := i.command("", "btrfs", "subvolume", "create", path.Join(i.Root, below)); err != nil {
				return err
			}
			if err := root.Chmod(below, 0o700); err != nil {
				return err
			}
		}
		return nil
	}
	for at := range parts {
		below := strings.Join(parts[:at+1], "/")
		result, err := i.Run("", "zfs", "list", "-H", i.Dataset+"/"+below)
		if err != nil {
			return err
		}
		if result.ReturnCode == 0 {
			continue
		}
		if entries, err := fs.ReadDir(root.FS(), below); err == nil && len(entries) != 0 {
			return fmt.Errorf("a new dataset at %s would hide the files that are there", path.Join(i.Root, below))
		}
		if _, err := i.command("", "zfs", "create", i.Dataset+"/"+below); err != nil {
			return err
		}
		if err := root.Chmod(below, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// admit lets the users of the containers enter their directory. A folder of the
// shares belongs to the owner of the folder above it.
func admit(root *os.Root, directory string) error {
	if !strings.HasPrefix(directory, "shares/") {
		return root.Chmod(directory, 0o755)
	}
	info, err := root.Stat(path.Dir(directory))
	if err != nil {
		return err
	}
	if owner, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := root.Chown(directory, int(owner.Uid), int(owner.Gid)); err != nil {
			return err
		}
	}
	return root.Chmod(directory, info.Mode())
}

// writeFirstFiles fills a storage resource that is still empty.
func (p plan) writeFirstFiles(root *os.Root, name, directory string) error {
	entries, err := fs.ReadDir(root.FS(), directory)
	if err != nil || len(entries) != 0 {
		return err
	}
	for _, file := range slices.Sorted(maps.Keys(p.preset.Files)) {
		relative, found := strings.CutPrefix(file, firstFiles+name+"/")
		if !found {
			continue
		}
		target := path.Join(directory, relative)
		// The program in the container reads them with a user of its own.
		if err := errors.Join(root.MkdirAll(path.Dir(target), 0o755), root.WriteFile(target, []byte(p.preset.Files[file]), 0o644)); err != nil {
			return err
		}
	}
	return nil
}

// writeSources writes what the application reads from its own directory. A
// second attempt keeps the secret, because the database knows the first one.
func (i Installer) writeSources(p plan, source string) error {
	directory := filepath.Join(i.Apps, p.ID)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	known, err := os.ReadFile(filepath.Join(directory, "secret")) // #nosec G304 -- the name of the application was validated.
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(known) == 0 {
		random := make([]byte, 32)
		if _, err := rand.Read(random); err != nil {
			return err
		}
		known = []byte(hex.EncodeToString(random))
		err = statefile.WritePrivate(filepath.Join(directory, "secret"), known)
	}
	if err != nil {
		return err
	}
	if p.compose != "" {
		text := strings.ReplaceAll(p.compose, secret, string(known))
		if err := statefile.WritePrivate(filepath.Join(directory, composeFile), []byte(text)); err != nil {
			return err
		}
	}
	return statefile.WriteJSON(filepath.Join(directory, recordFile), record{source, p.Digest}, 0o600)
}

// Difference shows how the present preset differs from the installed copy.
func (i Installer) Difference(ctx context.Context, id string) (difference string, err error) {
	state, err := i.desired()
	if err != nil {
		return "", err
	}
	installed := state.installed(id)
	if installed == "" {
		return "", fmt.Errorf("%s is not installed", id)
	}
	from := record{Source: id}
	directory := filepath.Join(i.Apps, id)
	if raw, err := os.ReadFile(filepath.Join(directory, recordFile)); err == nil { // #nosec G304 -- the desired state has this application.
		if err := json.Unmarshal(raw, &from); err != nil {
			return "", err
		}
	}
	if from.Source == "" {
		return "", fmt.Errorf("%s was installed from a file; there is no newer preset to compare with", id)
	}
	preset, err := i.Catalogue.Fetch(ctx, from.Source)
	if err != nil {
		return "", err
	}
	if preset.ID != id {
		return "", fmt.Errorf("%s now has another application, %s", from.Source, preset.ID)
	}
	pairs := [][3]string{{serviceFile, installed, i.render(id, preset.Files[serviceFile])}}
	if compose, err := os.ReadFile(filepath.Join(directory, composeFile)); err == nil { // #nosec G304 -- as above.
		text := string(compose)
		// The secret stays out of the output.
		if known, err := os.ReadFile(filepath.Join(directory, "secret")); err == nil && len(known) != 0 { // #nosec G304 -- as above.
			text = strings.ReplaceAll(text, string(known), secret)
		}
		pairs = append(pairs, [3]string{composeFile, text, i.render(id, preset.Files[composeFile])})
	}
	work, err := os.MkdirTemp("", "nas-preset-")
	if err != nil {
		return "", err
	}
	defer statefile.RemoveTreeInto(&err, work)
	for _, pair := range pairs {
		old, present := filepath.Join(work, "installed"), filepath.Join(work, "preset")
		if err := errors.Join(statefile.WritePrivate(old, []byte(pair[1])), statefile.WritePrivate(present, []byte(pair[2]))); err != nil {
			return "", err
		}
		result, err := i.Run("", "diff", "-u", "--label", "installed "+pair[0], "--label", "preset "+pair[0], old, present)
		if err != nil {
			return "", err
		}
		if result.ReturnCode > 1 {
			return "", errors.New(strings.TrimSpace(result.Stderr))
		}
		difference += result.Stdout
	}
	return difference, nil
}
