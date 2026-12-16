package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
)

const composeCacheDirectory = ".nas-v2-compose-quadlet"

var composeSafeFile = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,255}$`)
var composeServiceName = regexp.MustCompile(`(?mi)^\s*ServiceName\s*=`)
var composeContainerName = regexp.MustCompile(`(?mi)^\s*ContainerName\s*=`)
var quadletRelationship = regexp.MustCompile(`^([\t ]*[A-Za-z][A-Za-z0-9+_-]*)=([^\r\n]*)(\r?\n?)$`)
var quadletWord = regexp.MustCompile(`\S+`)

type composeNativeTools struct {
	podman, provider, podlet string
}

type composeNativeBundle struct {
	Files    map[string][]byte    `json:"files"`
	Manifest composeCacheManifest `json:"manifest"`
}

type composeCacheFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type composeCacheManifest struct {
	SchemaVersion int                `json:"schemaVersion"`
	Fingerprint   string             `json:"fingerprint"`
	Source        string             `json:"source"`
	EntryUnits    []string           `json:"entryUnits"`
	Files         []composeCacheFile `json:"files"`
}

type composeCommandOutput struct {
	Buffer    bytes.Buffer
	truncated bool
}

func (output *composeCommandOutput) Write(raw []byte) (int, error) {
	n := outputPrefix(len(raw), maxEffectiveBytes-output.Buffer.Len())
	output.truncated = output.truncated || len(raw) > n
	_, _ = output.Buffer.Write(raw[:n])
	return len(raw), nil
}

func composeCommand(ctx context.Context, binary string, args, environment []string, input []byte) ([]byte, error) {
	tool, err := systemdExecutable(binary, "Compose import binary")
	if err != nil {
		return nil, err
	}
	deadline, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()                                      /*@ as context.CancelSpec @*/
	cmd := exec.CommandContext(deadline, tool, args...) // #nosec G204 G702 -- pinned import tool, fixed flags, private staged files
	cmd.WaitDelay = time.Second
	cmd.Env = append( /*@ perm(1/2), @*/ cmd.Environ(), environment...)
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	var output /*@@@*/ composeCommandOutput
	var diagnostic /*@@@*/ validatorDiagnostic
	cmd.Stdout, cmd.Stderr = &output, &diagnostic
	if err := cmd.Run(); err != nil {
		if deadline.Err() != nil {
			return nil, fmt.Errorf("Compose import command timed out or was canceled: %w", deadline.Err())
		}
		detail := strings.TrimSpace(diagnostic.String())
		if detail == "" {
			raw := output.Buffer.Bytes()
			detail = strings.TrimSpace(string(raw[:outputPrefix(len(raw), 4000)]))
		}
		return nil, fmt.Errorf("Compose import command failed: %s: %w: %s", filepath.Base(binary), err, detail)
	}
	if output.truncated {
		return nil, errors.New("Compose import command output exceeds its size limit")
	}
	return output.Buffer.Bytes(), nil
}

func validateCanonicalCompose(id string, raw []byte) error {
	value, err := v2spec.ParseComposeDocument(raw)
	if err != nil {
		return fmt.Errorf("Compose provider returned invalid canonical YAML for %q: %w", id, err)
	}
	servicesValue := value["services"]
	services, _ := servicesValue.(map[string]any)
	if len(services) == 0 {
		return fmt.Errorf("Compose provider returned no services for %q", id)
	}
	if len(services) < 2 {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(services)) {
		definitionValue := services[name]
		definition, ok := definitionValue.(map[string]any)
		if !ok {
			return fmt.Errorf("canonical Compose service %q is invalid", name)
		}
		_, mode := definition["network_mode"]
		_, networks := definition["networks"]
		if !mode && !networks {
			// Podlet does not synthesize Compose's implicit default network.
			return fmt.Errorf("Compose provider left service %q on an implicit default network", name)
		}
	}
	return nil
}

func canonicalCompose(ctx context.Context, id string, projected composeSourceProjection, tools composeNativeTools) (raw []byte, err error) {
	// @ share err
	provider, err := systemdExecutable(tools.provider, fmt.Sprintf("Compose service %q provider binary", id))
	if err != nil {
		return nil, err
	}
	directory /*@@@*/, err := os.MkdirTemp("", "nas-v2-compose-config-")
	if err != nil {
		return nil, err
	}
	defer removeTreeInto(&err, directory)
	override := filepath.Join(directory, "v2.override.yaml")
	if err := os.WriteFile(override, projected.Override, 0o600); err != nil {
		return nil, err
	}
	args := []string{"compose", "--project-name", "nas-v2-" + id,
		"--file", "-", "--file", override, "config"}
	environment := []string{"PODMAN_COMPOSE_PROVIDER=" + provider, "COMPOSE_PROJECT_DIR=" + filepath.Dir(projected.Source)}
	raw, err = composeCommand(ctx, tools.podman, args, environment, projected.Model)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("Compose service %q resolved to an empty model", id)
	}
	if err := validateCanonicalCompose(id, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

func quadletRelationshipSection(section string) bool {
	switch section {
	case "Build", "Container", "Image", "Kube", "Network", "Pod", "Volume":
		return true
	default:
		return false
	}
}

func quadletRelationshipKey(key string) bool {
	return quadletRelationshipSection(key)
}

func rewriteQuadletRelationships(text string, mapping map[string]string) string {
	// @ share mapping
	var output /*@@@*/ strings.Builder
	section := ""
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = trimmed[1 : len(trimmed)-1]
		}
		submatch := quadletRelationship.FindStringSubmatch(line)
		if !quadletRelationshipSection(section) || submatch == nil {
			output.WriteString(line)
			continue
		}
		key /*@@@*/ := strings.TrimSuffix(strings.TrimSpace(submatch[1]), "+")
		if !quadletRelationshipKey(key) {
			output.WriteString(line)
			continue
		}
		value := quadletWord.ReplaceAllStringFunc(submatch[2], func(word string) string {
			reference, suffix := word, ""
			if key == "Volume" {
				if i := strings.IndexByte(word, ':'); i >= 0 {
					reference, suffix = word[:i], word[i:]
				}
			}
			if namespaced, present := mapping[reference]; present {
				return namespaced + suffix
			}
			return word
		})
		fmt.Fprintf(&output, "%s=%s%s", submatch[1], value, submatch[3])
	}
	return output.String()
}

func injectUnitLines(text string, directives []string) string {
	listed := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		listed[line] = true
	}
	var missing []string
	for _, directive := range directives {
		if !listed[directive] {
			missing = append( /*@ perm(1/2), @*/ missing, directive)
		}
	}
	if len(missing) == 0 {
		return text
	}
	block := "\n" + strings.Join(missing, "\n") + "\n"
	var index int
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.EqualFold(trimmed, "[Unit]") {
			offset := index + len(line)
			prefix := text[:offset]
			if !strings.HasSuffix(prefix, "\n") {
				prefix += "\n"
			}
			return prefix + block + text[offset:]
		}
		index += len(line)
	}
	return "[Unit]\n" + strings.Join(missing, "\n") + "\n\n" + text
}

func namespaceComposeBundle(id, owner string, unitLines []string, raw map[string]string) (map[string][]byte, []string, error) {
	if len(raw) == 0 {
		return nil, nil, errors.New("Podlet emitted no Quadlet files")
	}
	if !safeReconcileUnit(owner) {
		return nil, nil, fmt.Errorf("Compose service %q has an invalid systemd owner unit", id)
	}
	mapping := make(map[string]string, len(raw))
	for name := range raw {
		namespaced := "nas-v2-" + id + "-" + name
		if !composeSafeFile.MatchString(name) || !composeSafeFile.MatchString(namespaced) || !projectionQuadlet(name) {
			return nil, nil, fmt.Errorf("Podlet emitted unsupported file %q", name)
		}
		mapping[name] = namespaced
	}
	out := make(map[string][]byte, len(raw))
	var units []string
	for _, name := range sortedStringKeys(raw) {
		text := raw[name]
		if composeServiceName.MatchString(text) {
			return nil, nil, fmt.Errorf("Podlet output %q overrides ServiceName=; managed Compose imports require namespaced native units", name)
		}
		if composeContainerName.MatchString(text) {
			return nil, nil, fmt.Errorf("Compose source for %q sets container_name; remove it so V2 can provide collision-free native names", id)
		}
		text = rewriteQuadletRelationships(text, mapping)
		namespaced := mapping[name]
		switch filepath.Ext(namespaced) {
		case ".container":
			units = append( /*@ perm(1/2), @*/ units, strings.TrimSuffix(namespaced, ".container")+".service")
			text = injectUnitLines(text, slices.Concat([]string{"PartOf=" + owner}, unitLines))
		case ".pod", ".kube":
			text = injectUnitLines(text, slices.Concat([]string{"PartOf=" + owner}, unitLines))
		}
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		out[namespaced] = []byte(text)
	}
	if len(units) == 0 {
		return nil, nil, errors.New("Podlet Compose import emitted no .container entry units")
	}
	slices.Sort(units)
	return out, units, nil
}

func checksumCompose(raw []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func composeInputFingerprint(projected composeSourceProjection, canonical []byte, tools composeNativeTools, owner string, unitLines []string) string {
	// The injected policy changes the rendered bundle, so it must join the key.
	return checksumCompose(bytes.Join([][]byte{[]byte("nas-v2-compose-import-v2"), []byte(owner),
		[]byte(strings.Join(unitLines, "\n")), []byte(projected.Source),
		projected.Override, canonical, []byte(tools.podlet), []byte(tools.podman), []byte(tools.provider)}, []byte{0}))
}

func trustedComposeEntry(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(stat.Uid) == int64(os.Geteuid()) && info.Mode().Perm()&0o022 == 0
}

func readComposeCacheFile(cache *os.Root, name string, remaining int64) ([]byte, error) {
	file, err := cache.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !trustedComposeEntry(info) || info.Size() > remaining {
		return nil, errors.New("invalid or oversized Compose cache entry")
	}
	raw, err := io.ReadAll(io.LimitReader(file, remaining+1))
	if int64(len(raw)) > remaining {
		err = errors.New("Compose cache exceeds its size limit")
	}
	return raw, err
}

func readComposeCache(parent *os.Root, id string, wanted composeCacheManifest) (composeNativeBundle, bool) {
	var result composeNativeBundle
	info, err := parent.Lstat(composeCacheDirectory)
	if err != nil || !info.IsDir() || !trustedComposeEntry(info) {
		return result, false
	}
	cache, err := parent.OpenRoot(composeCacheDirectory)
	if err != nil {
		return result, false
	}
	defer cache.Close()
	opened, err := cache.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return result, false
	}
	raw, err := readComposeCacheFile(cache, "manifest.json", 1<<20)
	if err != nil {
		return result, false
	}
	var manifest /*@@@*/ composeCacheManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.SchemaVersion != 1 || manifest.Fingerprint != wanted.Fingerprint ||
		manifest.Source != wanted.Source || len(manifest.Files) == 0 {
		return result, false
	}
	files := make(map[string][]byte, len(manifest.Files))
	entryUnits := []string{}
	remaining := int64(maxEffectiveBytes)
	for _, entry := range manifest.Files {
		if !composeSafeFile.MatchString(entry.Name) || !projectionQuadlet(entry.Name) ||
			!strings.HasPrefix(entry.Name, "nas-v2-"+id+"-") {
			return result, false
		}
		if _, duplicate := files[entry.Name]; duplicate {
			return result, false
		}
		content, err := readComposeCacheFile(cache, entry.Name, remaining)
		if err != nil || checksumCompose(content) != entry.SHA256 {
			return result, false
		}
		files[entry.Name] = content
		remaining -= int64(len(content))
		if strings.HasSuffix(entry.Name, ".container") {
			entryUnits = append( /*@ perm(1/2), @*/ entryUnits, strings.TrimSuffix(entry.Name, ".container")+".service")
		}
	}
	slices.Sort(entryUnits)
	if len(entryUnits) == 0 || !slices.Equal(entryUnits, manifest.EntryUnits) {
		return result, false
	}
	return composeNativeBundle{Files: files, Manifest: manifest}, true
}

func commitComposeCache(parent *os.Root, bundle composeNativeBundle) (err error) {
	// @ share parent, err
	cache, err := os.MkdirTemp(parent.Name(), "."+composeCacheDirectory+"-")
	if err != nil {
		return err
	}
	name /*@@@*/ := filepath.Base(cache)
	defer removeRootedTreeInto(&err, parent, name)
	stage /*@@@*/, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer closeInto(&err, stage)
	for name, content := range bundle.Files {
		if err := stage.WriteFile(name, content, 0o640); err != nil { // #nosec G306 -- files are inside the private cache directory
			return err
		}
	}
	manifest, err := json.MarshalIndent(bundle.Manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := stage.WriteFile("manifest.json", append( /*@ perm(1/2), @*/ manifest, '\n'), 0o640); err != nil { // #nosec G306 -- private cache directory
		return err
	}
	if err := parent.RemoveAll(composeCacheDirectory); err != nil {
		return err
	}
	// Cache is regenerable. Once complete, make its manifest and files visible together.
	return parent.Rename(name, composeCacheDirectory)
}

func runPodletCompose(ctx context.Context, tools composeNativeTools, id, owner string, unitLines []string, canonical []byte) (files map[string][]byte, units []string, err error) {
	// @ share err
	stage /*@@@*/, err := os.MkdirTemp("", "nas-v2-podlet-")
	if err != nil {
		return nil, nil, err
	}
	defer removeTreeInto(&err, stage)
	root /*@@@*/, err := os.OpenRoot(stage)
	if err != nil {
		return nil, nil, err
	}
	defer closeInto(&err, root)
	merged, output := filepath.Join(stage, "compose.yaml"), filepath.Join(stage, "quadlet")
	if err := root.Mkdir("quadlet", 0o700); err != nil {
		return nil, nil, err
	}
	if err := root.WriteFile("compose.yaml", canonical, 0o600); err != nil {
		return nil, nil, err
	}
	if _, err := composeCommand(ctx, tools.podlet, []string{"--file", output, "compose", merged}, nil, nil); err != nil {
		return nil, nil, err
	}
	directory /*@@@*/, err := root.OpenRoot("quadlet")
	if err != nil {
		return nil, nil, err
	}
	defer closeInto(&err, directory)
	entries, err := fs.ReadDir(directory.FS(), ".")
	if err != nil {
		return nil, nil, err
	}
	raw := make(map[string]string, len(entries))
	remaining := int64(maxEffectiveBytes)
	for i := 0; i < len(entries); i++ {
		entry := entries[i]
		if !entry.Type().IsRegular() {
			return nil, nil, fmt.Errorf("Podlet output must contain regular files only: %s", entry.Name())
		}
		data, err := readComposeCacheFile(directory, entry.Name(), remaining)
		if err != nil || !utf8.Valid(data) {
			return nil, nil, fmt.Errorf("unable to read Podlet output %s: %v", entry.Name(), err)
		}
		raw[entry.Name()] = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
		remaining -= int64(len(data))
	}
	return namespaceComposeBundle(id, owner, unitLines, raw)
}

func importCompose(ctx context.Context, id, appRoot, owner string, unitLines []string, tools composeNativeTools, projected composeSourceProjection) (composeNativeBundle, error) {
	var result composeNativeBundle
	canonical, err := canonicalCompose(ctx, id, projected, tools)
	if err != nil {
		return result, err
	}
	manifest := composeCacheManifest{SchemaVersion: 1, Source: projected.Source,
		Fingerprint: composeInputFingerprint(projected, canonical, tools, owner, unitLines)}
	resolved, err := filepath.EvalSymlinks(filepath.Join(appRoot, id))
	if err != nil {
		return result, err
	}
	parent, err := os.OpenRoot(resolved)
	if err != nil {
		return result, err
	}
	defer parent.Close()
	if cached, valid := readComposeCache(parent, id, manifest); valid {
		return cached, nil
	}
	files, units, err := runPodletCompose(ctx, tools, id, owner, unitLines, canonical)
	if err != nil {
		return result, err
	}
	manifest.EntryUnits = units
	for _, name := range sortedFileNames(files) {
		manifest.Files = append( /*@ perm(1/2), @*/ manifest.Files, composeCacheFile{Name: name, SHA256: checksumCompose(files[name])})
	}
	result = composeNativeBundle{Files: files, Manifest: manifest}
	if err := commitComposeCache(parent, result); err != nil {
		return composeNativeBundle{}, err
	}
	return result, nil
}

func runComposeProjection(ctx context.Context, command string, args []string, input io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	id := flags.String("service", "", "V2 service ID")
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application root")
	var tools /*@@@*/ composeNativeTools
	flags.StringVar(&tools.podman, "podman", "", "pinned Podman executable")
	flags.StringVar(&tools.provider, "provider", "", "pinned Compose provider executable")
	flags.StringVar(&tools.podlet, "podlet", "", "pinned Podlet executable")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return 2
	}
	appRoot, err := systemdExecutable(*root, "managed application root")
	if err == nil {
		err = runComposeRequest(ctx, command, *id, appRoot, tools, input, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runComposeRequest(ctx context.Context, command, id, appRoot string, tools composeNativeTools, input io.Reader, stdout io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxEffectiveBytes {
		return errors.New("effective Compose state exceeds its size limit")
	}
	var state /*@@@*/ composeProjectionInput
	var network /*@@@*/ networkEffective
	if err := json.Unmarshal(raw, &state); err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &network); err != nil {
		return err
	}
	projected, err := projectCompose(state, network, id, appRoot)
	if err != nil {
		return err
	}
	if command == "compose-project" {
		return json.NewEncoder(stdout).Encode(projected)
	}
	bundle, err := importCompose(ctx, id, appRoot, network.Derived.Runtime[id].OwnerUnit, protectedStackLines, tools, projected)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(bundle)
}
