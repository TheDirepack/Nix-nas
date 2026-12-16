package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

var v2ServiceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
var vmPCI = regexp.MustCompile(`^pci:([0-9A-Fa-f]{4}):([0-9A-Fa-f]{2}):([0-9A-Fa-f]{2})\.([0-7])$`)

type vmProjectEffective struct {
	Services         map[string]vmProjectService
	StorageResources map[string]struct{ Path string }
}

type vmProjectService struct {
	Runtime        struct{ Type, Source string }
	Workload       struct{ Kind string }
	Sandbox        struct{ Mode string }
	Storage        []struct{ Resource, MountTag, Access string }
	Credentials    []json.RawMessage
	Resources      map[string]json.RawMessage
	Network        json.RawMessage
	NetworkProfile string
}

type vmProjectResult struct {
	Source string `json:"source"`
	Domain string `json:"domain"`
	XML    []byte `json:"xml"`
}

type domainElement struct {
	tag                 xml.StartElement
	start, openEnd, end int
	children            []*domainElement
	text                strings.Builder
}

func (element *domainElement) named(name string) []*domainElement {
	var result []*domainElement
	if element != nil {
		for _, child := range element.children {
			if child.tag.Name.Space == "" && child.tag.Name.Local == name {
				result = append( /*@ perm(1/2), @*/ result, child)
			}
		}
	}
	return result
}

func (element *domainElement) first(name string) *domainElement {
	children := element.named(name)
	if len(children) == 0 {
		return nil
	}
	return children[0]
}

func (element *domainElement) attribute(name string) string {
	if element != nil {
		for _, attribute := range element.tag.Attr {
			if attribute.Name.Space == "" && attribute.Name.Local == name {
				return attribute.Value
			}
		}
	}
	return ""
}

func parseVMDomain(raw []byte) (*domainElement, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	var root *domainElement
	var stack []*domainElement
	for {
		tokenStart := int(decoder.InputOffset())
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid VM domain XML: %w", err)
		}
		switch token := token.(type) {
		case xml.Directive:
			return nil, errors.New("unsafe VM domain XML: directives are forbidden")
		case xml.StartElement:
			if len(stack) >= 200 {
				return nil, errors.New("VM domain XML is too deeply nested")
			}
			element := &domainElement{tag: token.Copy(), start: tokenStart, openEnd: int(decoder.InputOffset())}
			if len(stack) == 0 {
				if root != nil || token.Name.Local != "domain" || token.Name.Space != "" {
					return nil, errors.New("VM domain XML root must be <domain>")
				}
				root = element
			} else {
				parent := stack[len(stack)-1]
				parent.children = append( /*@ perm(1/2), @*/ parent.children, element)
			}
			stack = append( /*@ perm(1/2), @*/ stack, element)
		case xml.EndElement:
			stack[len(stack)-1].end = tokenStart
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(token)) != 0 {
				return nil, errors.New("invalid VM domain XML outside root")
			}
			if len(stack) != 0 {
				_, _ = stack[len(stack)-1].text.Write(token)
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, errors.New("VM domain XML root must be <domain>")
	}
	return root, nil
}

func readVMDomain(appRoot, serviceID, path string) (string, []byte, error) {
	source, err := syspath.NewAbs(path)
	if err != nil || strings.ToLower(filepath.Ext(path)) != ".xml" {
		return "", nil, errors.New("VM source must be an absolute safe XML path")
	}
	root, err := filepath.EvalSymlinks(appRoot)
	if err != nil {
		return "", nil, fmt.Errorf("VM source must exist beneath its managed app root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(source.String())
	if err != nil || !strings.HasPrefix(resolved, filepath.Join(root, serviceID)+"/") {
		return "", nil, errors.New("VM source must exist beneath its managed app root")
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return "", nil, err
	}
	defer dir.Close()
	serviceRoot, err := dir.OpenRoot(serviceID)
	if err != nil {
		return "", nil, err
	}
	defer serviceRoot.Close()
	file, err := serviceRoot.OpenFile(strings.TrimPrefix(resolved, filepath.Join(root, serviceID)+"/"),
		os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", nil, errors.New("VM source must name a file")
	}
	const maxXMLBytes = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(file, maxXMLBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(raw) > maxXMLBytes {
		return "", nil, errors.New("VM domain XML exceeds 16 MiB")
	}
	return resolved, raw, nil
}

func xmlAttribute(value string) string {
	var buffer /*@@@*/ bytes.Buffer
	_ = xml.EscapeText(&buffer, []byte(value))
	return buffer.String()
}

func addVMStorage(additions *bytes.Buffer, effective vmProjectEffective, service vmProjectService, devices *domainElement) error {
	used := make(map[string]bool)
	for _, filesystem := range devices.named("filesystem") {
		used[filesystem.first("target").attribute("dir")] = true
	}
	for _, attachment := range service.Storage {
		resource, ok := effective.StorageResources[attachment.Resource]
		if !ok {
			return errors.New("compiled VM storage resource is missing")
		}
		if path, err := syspath.NewAbs(resource.Path); err != nil || path.IsRoot() {
			return errors.New("VM storage source must be an absolute safe path")
		}
		tag := attachment.MountTag
		if tag == "" {
			return errors.New("VM storage attachments require mountTag")
		}
		if used[tag] {
			return fmt.Errorf("VM virtiofs mount tag %q is already used", tag)
		}
		used[tag] = true
		fmt.Fprintf(additions, `<filesystem type="mount" accessmode="passthrough"><driver type="virtiofs"/><source dir="%s"/><target dir="%s"/>`,
			xmlAttribute(resource.Path), xmlAttribute(tag))
		if attachment.Access == "read" {
			additions.WriteString("<readonly/>")
		}
		additions.WriteString("</filesystem>\n")
	}
	return nil
}

func addVMAccelerators(additions *bytes.Buffer, service vmProjectService, devices *domainElement) error {
	var accelerators /*@@@*/ []struct{ Mode, Device string }
	if raw := service.Resources["accelerators"]; raw != nil {
		if err := json.Unmarshal(raw, &accelerators); err != nil {
			return err
		}
	}
	used := make(map[[4]string]bool)
	for _, hostdev := range devices.named("hostdev") {
		if hostdev.attribute("type") == "pci" {
			node := hostdev.first("source").first("address")
			var key [4]string
			for i, field := range []string{"domain", "bus", "slot", "function"} {
				value, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(node.attribute(field)), "0x"), 16, 32)
				if err == nil {
					key[i] = strconv.FormatUint(value, 16)
				}
			}
			used[key] = true
		}
	}
	for _, accelerator := range accelerators {
		submatch := vmPCI.FindStringSubmatch(accelerator.Device)
		if accelerator.Mode != "passthrough" || submatch == nil {
			return errors.New("VM accelerators require passthrough mode and an explicit PCI selector")
		}
		var key [4]string
		for i, field := range submatch[1:] {
			value, _ := strconv.ParseUint(field, 16, 32)
			key[i] = strconv.FormatUint(value, 16)
		}
		if used[key] {
			return fmt.Errorf("VM PCI device %q is already present in domain XML", accelerator.Device)
		}
		used[key] = true
		fmt.Fprintf(additions, `<hostdev mode="subsystem" type="pci" managed="yes"><source><address domain="0x%s" bus="0x%s" slot="0x%s" function="0x%s"/></source></hostdev>`+"\n",
			strings.ToLower(submatch[1]), strings.ToLower(submatch[2]), strings.ToLower(submatch[3]), submatch[4])
	}
	return nil
}

func vmXMLWithAdditions(raw []byte, root, devices *domainElement, backing string, additions []byte) []byte {
	if len(additions) == 0 {
		return raw
	}
	var result /*@@@*/ bytes.Buffer
	if devices == nil {
		result.Write(raw[:root.end])
		result.WriteString(backing)
		result.WriteString("<devices>")
		result.Write(additions)
		result.WriteString("</devices>")
		result.Write(raw[root.end:])
		return result.Bytes()
	}
	result.Write(raw[:devices.start])
	result.WriteString(backing)
	if devices.end == devices.openEnd && bytes.HasSuffix(raw[devices.start:devices.openEnd], []byte("/>")) {
		result.Write(raw[devices.start : devices.openEnd-2])
		result.WriteByte('>')
		result.Write(additions)
		result.WriteString("</devices>")
		result.Write(raw[devices.openEnd:])
	} else {
		result.Write(raw[devices.start:devices.end])
		result.Write(additions)
		result.Write(raw[devices.end:])
	}
	return result.Bytes()
}

func projectVM(effective vmProjectEffective, id, appRoot string) (vmProjectResult, error) {
	service, ok := effective.Services[id]
	if !ok || !v2ServiceID.MatchString(id) || service.Runtime.Type != "vm" || service.Workload.Kind != "daemon" {
		return vmProjectResult{}, errors.New("VM service must be a daemon with a VM runtime")
	}
	if len(service.Credentials) != 0 || (len(service.Network) != 0 && string(service.Network) != "null") || service.NetworkProfile != "" {
		return vmProjectResult{}, errors.New("VM credential or network projection is not implemented")
	}
	for _, scalar := range []string{"cpuQuotaPercent", "memoryHighBytes", "memoryMaxBytes", "pidsMax"} {
		if _, defined := service.Resources[scalar]; defined {
			return vmProjectResult{}, errors.New("VM scalar resource projection is not implemented")
		}
	}
	if service.Sandbox.Mode != "inherit" {
		return vmProjectResult{}, errors.New("VM must use runtime-native sandbox inheritance")
	}
	source, raw, err := readVMDomain(appRoot, id, service.Runtime.Source)
	if err != nil {
		return vmProjectResult{}, err
	}
	vmDomain, err := parseVMDomain(raw)
	if err != nil {
		return vmProjectResult{}, err
	}
	names := vmDomain.named("name")
	if len(names) != 1 {
		return vmProjectResult{}, errors.New("VM domain XML must contain exactly one non-empty <name>")
	}
	name := strings.TrimSpace(names[0].text.String())
	if name == "" || strings.HasPrefix(name, "-") || strings.ContainsAny(name, "\x00\r\n") {
		return vmProjectResult{}, errors.New("VM domain name is unsafe")
	}
	deviceElements := vmDomain.named("devices")
	if len(deviceElements) > 1 {
		return vmProjectResult{}, errors.New("VM domain XML may contain only one <devices> element")
	}
	var devices *domainElement
	if len(deviceElements) == 1 {
		devices = deviceElements[0]
	}
	var backing string
	if len(service.Storage) != 0 {
		existing := vmDomain.first("memoryBacking")
		if existing == nil {
			backing = "<memoryBacking><source type=\"memfd\"/><access mode=\"shared\"/></memoryBacking>\n"
		} else if existing.first("source").attribute("type") != "memfd" || existing.first("access").attribute("mode") != "shared" {
			return vmProjectResult{}, errors.New("VM virtiofs attachments require compatible memoryBacking source=memfd and access=shared")
		}
	}
	var additions /*@@@*/ bytes.Buffer
	if err := addVMStorage(&additions, effective, service, devices); err != nil {
		return vmProjectResult{}, err
	}
	if err := addVMAccelerators(&additions, service, devices); err != nil {
		return vmProjectResult{}, err
	}
	rendered := vmXMLWithAdditions(raw, vmDomain, devices, backing, additions.Bytes())
	return vmProjectResult{Source: source, Domain: name, XML: rendered}, nil
}

func runVMProject(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 vm-project", flag.ContinueOnError)
	flags.SetOutput(stderr)
	id := flags.String("service", "", "identifier in the effective V2 document on stdin")
	root := flags.String("app-root", "/var/lib/nas-control/apps", "managed application source root")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *id == "" || flags.NArg() != 0 {
		flags.Usage() /*@ as flag.UsageSpec @*/
		return 2
	}
	var effective /*@@@*/ vmProjectEffective
	err := decodeDescriptor(stdin, &effective)
	if err == nil {
		var result vmProjectResult
		result, err = projectVM(effective, *id, *root)
		if err == nil {
			err = json.NewEncoder(stdout).Encode(result)
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 vm-project: %v\n", err)
		return 2
	}
	return 0
}
