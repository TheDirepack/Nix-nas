// nas-setup-storage applies a first-start storage plan in the host device namespace.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

type device struct {
	Path       string `json:"path"`
	MajorMinor string `json:"majorMinor"`
	SysPath    string `json:"sysPath"`
	DiskSeq    string `json:"diskSeq"`
	Start      string `json:"start"`
	Size       string `json:"size"`
}

type plan struct {
	Devices     []device `json:"devices"`
	Topology    string   `json:"topology"`
	Ashift      int      `json:"ashift"`
	WipeDevices bool     `json:"wipeDevices"`
	Encrypted   bool     `json:"encrypted"`
}

type settings struct {
	Pool, Dataset, Root string
}

type result struct {
	CreatedPool    bool `json:"createdPool"`
	CreatedDataset bool `json:"createdDataset"`
}

type runner func(*secret.Payload, string, ...string) ([]byte, error)

// @ requires stdin != nil ==> acc(stdin, _)
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func run(stdin *secret.Payload, name string, args ...string) ([]byte, error) {
	words := make([]cmdexec.Arg, len(args))
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant len(words) == len(args)
	// @ invariant forall j int :: { &words[j] } 0 <= j && j < len(words) ==> acc(&words[j])
	// @ invariant 0 <= i && i <= len(args)
	// @ invariant forall j int :: { words[j] } 0 <= j && j < i ==> words[j] != nil && words[j].ArgValid()
	// @ decreases len(args) - i
	for i := 0; i < len(args); i++ {
		words[i] = cmdexec.Word(args[i])
	}
	cmd := cmdexec.New(cmdexec.Program(name), words...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit)
	if stdin != nil {
		cmd = cmd.WithStdin(*stdin)
	}
	outcome, err := cmdexec.NewOS().Run(context.Background(), cmd)
	if err != nil {
		return nil, fmt.Errorf("%s %v: %w", name, []string(args), err)
	}
	if !outcome.OK() {
		return nil, fmt.Errorf("%s %v: exit status %d", name, []string(args), outcome.Code)
	}
	return outcome.Stdout, nil
}

// @ requires forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
// @ ensures err == nil && len(p.Devices) == 0 ==> !p.WipeDevices && p.Topology == "" && p.Ashift == 0
// @ ensures err == nil && len(p.Devices) > 0 ==> 9 <= p.Ashift && p.Ashift <= 16
// @ ensures err == nil && len(p.Devices) > 0 ==> (p.Topology == "single" ==> len(p.Devices) == 1)
// @ ensures err == nil ==> forall i int :: { p.Devices[i] } 0 <= i && i < len(p.Devices) ==> strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
// @ ensures err == nil ==> forall i, j int :: { p.Devices[i], p.Devices[j] } 0 <= j && j < i && i < len(p.Devices) ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
func (p plan) validate() (err error) {
	if len(p.Devices) == 0 {
		if p.WipeDevices || p.Topology != "" || p.Ashift != 0 {
			return errors.New("invalid existing-pool plan")
		}
		return nil
	}
	minimums := map[string]int{"single": 1, "stripe": 2, "mirror": 2, "raidz1": 3, "raidz2": 4, "raidz3": 5}
	minimum, ok := minimums[p.Topology]
	if !ok || len(p.Devices) < minimum || (p.Topology == "single" && len(p.Devices) != 1) || p.Ashift < 9 || p.Ashift > 16 {
		return errors.New("invalid pool topology, device count, or ashift")
	}
	// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
	// @ invariant len(p.Devices) > 0 ==> 0 <= di && di <= len(p.Devices)
	// @ invariant len(p.Devices) > 0 ==> forall i int :: { p.Devices[i] } 0 <= i && i < di ==> strings.HasPrefix(p.Devices[i].SysPath, "/sys/devices/") && p.Devices[i].MajorMinor != "" && p.Devices[i].DiskSeq != "" && p.Devices[i].Size != ""
	// @ invariant len(p.Devices) > 0 ==> forall i, j int :: { p.Devices[i], p.Devices[j] } 0 <= j && j < i && i < di ==> p.Devices[i].MajorMinor != p.Devices[j].MajorMinor && p.Devices[i].SysPath != p.Devices[j].SysPath && !strings.HasPrefix(p.Devices[i].SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, p.Devices[i].SysPath+"/")
	// @ decreases len(p.Devices) - di
	for index, disk := range p.Devices /*@ with di @*/ {
		// @ assert index == di && disk == p.Devices[di]
		if !strings.HasPrefix(filepath.Clean(disk.Path), "/dev/") ||
			strings.Contains("/"+disk.Path+"/", "/../") ||
			!strings.HasPrefix(disk.SysPath, "/sys/devices/") ||
			disk.MajorMinor == "" || disk.DiskSeq == "" || disk.Size == "" {
			return fmt.Errorf("invalid device identity for %q", disk.Path)
		}
		// @ ghost prior := p.Devices[:index]
		// @ invariant forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
		// @ invariant forall i int :: { &prior[i] } 0 <= i && i < len(prior) ==> &prior[i] == &p.Devices[i]
		// @ invariant index > 0 ==> 0 <= pj && pj <= index
		// @ invariant index > 0 ==> forall j int :: { p.Devices[j] } 0 <= j && j < pj ==> disk.MajorMinor != p.Devices[j].MajorMinor && disk.SysPath != p.Devices[j].SysPath && !strings.HasPrefix(disk.SysPath, p.Devices[j].SysPath+"/") && !strings.HasPrefix(p.Devices[j].SysPath, disk.SysPath+"/")
		// @ decreases index - pj
		for _, previous := range p.Devices[:index] /*@ with pj @*/ {
			// @ assert previous == p.Devices[pj]
			if disk.MajorMinor == previous.MajorMinor || disk.SysPath == previous.SysPath ||
				strings.HasPrefix(disk.SysPath, previous.SysPath+"/") ||
				strings.HasPrefix(previous.SysPath, disk.SysPath+"/") {
				return fmt.Errorf("overlapping devices %s and %s", previous.Path, disk.Path)
			}
		}
	}
	return nil
}

// @ requires forall i int :: { &output[i] } 0 <= i && i < len(output) ==> acc(&output[i], _)
// @ decreases
func listed(output []byte, name string) bool {
	lines := strings.Split(string(output), "\n")
	// @ invariant forall i int :: { &lines[i] } 0 <= i && i < len(lines) ==> acc(&lines[i])
	// @ decreases len(lines) - li
	for _, line := range lines /*@ with li @*/ {
		if line == name {
			return true
		}
	}
	return false
}

// applyPlan sequences the destructive commands; its run and verify callbacks
// are function values that Gobra cannot call.
//
// @ trusted
func applyPlan(p plan, cfg settings, password *secret.Payload, run runner, verify func([]device) error) (result, error) {
	var outcome result
	if err := p.validate(); err != nil {
		return outcome, err
	}
	pools, err := run(nil, "zpool", "list", "-H", "-o", "name")
	if err != nil {
		return outcome, err
	}
	create := len(p.Devices) != 0
	if listed(pools, cfg.Pool) == create {
		return outcome, errors.New("managed pool presence changed after validation")
	}
	if create {
		if p.WipeDevices {
			for _, disk := range p.Devices {
				if err := verify(p.Devices); err != nil {
					return outcome, err
				}
				if _, err := run(nil, "wipefs", "--all", "--", disk.Path); err != nil {
					return outcome, err
				}
			}
		}
		args := []string{"create", "-o", "ashift=" + strconv.Itoa(p.Ashift),
			"-O", "compression=zstd", "-O", "atime=off", "-O", "xattr=sa", "-O", "acltype=posixacl",
			"-O", "mountpoint=none", "-m", "none", cfg.Pool}
		if p.Topology != "single" && p.Topology != "stripe" {
			args = append(args, p.Topology)
		}
		for _, disk := range p.Devices {
			args = append(args, disk.Path)
		}
		if err := verify(p.Devices); err != nil {
			return outcome, err
		}
		if _, err := run(nil, "zpool", args...); err != nil {
			return outcome, err
		}
		if _, err := run(nil, "zpool", "set", "autotrim=on", cfg.Pool); err != nil {
			return outcome, err
		}
		outcome.CreatedPool = true
	}

	datasets, err := run(nil, "zfs", "list", "-H", "-o", "name", "-r", cfg.Pool)
	if err != nil {
		return outcome, err
	}
	if listed(datasets, cfg.Dataset) {
		encryption, err := run(nil, "zfs", "get", "-H", "-o", "value", "encryption", cfg.Dataset)
		if err != nil {
			return outcome, err
		}
		if (strings.TrimSpace(string(encryption)) != "off") != p.Encrypted {
			return outcome, errors.New("the existing managed ZFS dataset does not match the encryption choice reviewed in setup")
		}
	} else {
		if p.Encrypted {
			_, err = run(password, "nas-zfs-create-encrypted-dataset")
		} else {
			_, err = run(nil, "zfs", "create", "-o", "mountpoint="+cfg.Root, cfg.Dataset)
		}
		if err != nil {
			return outcome, err
		}
		outcome.CreatedDataset = true
	}
	if !p.Encrypted {
		_, _ = run(nil, "zfs", "mount", cfg.Dataset)
		if _, err := run(nil, "nas-zfs-mount-check"); err != nil {
			return outcome, err
		}
	}
	return outcome, nil
}

// @ requires reader != nil && reader.Mem()
// @ ensures reader.Mem()
// @ ensures err == nil ==> forall i int :: { &res.Devices[i] } 0 <= i && i < len(res.Devices) ==> acc(&res.Devices[i], _)
func readPlan(reader io.ByteReader) (res plan, err error) {
	var header []byte
	// @ invariant reader.Mem()
	// @ invariant forall i int :: { &header[i] } 0 <= i && i < len(header) ==> acc(&header[i])
	// @ invariant len(header) <= 128*1024
	for len(header) < 128*1024 {
		next, err := reader.ReadByte()
		if err != nil {
			return plan{}, errors.New("expected one bounded JSON storage plan")
		}
		if next == '\n' {
			break
		}
		header = append( /*@ perm(1/2), @*/ header, next)
	}
	if len(header) == 128*1024 || !bytes.HasPrefix(bytes.TrimSpace(header), []byte("{")) {
		return plan{}, errors.New("expected one bounded JSON storage plan")
	}

	decoder := json.NewDecoder(bytes.NewReader(header))
	decoder.DisallowUnknownFields()
	var p /*@@@*/ plan
	if err := decoder.Decode(&p); err != nil {
		return plan{}, errors.New("invalid storage plan")
	}
	// @ inhale forall i int :: { &p.Devices[i] } 0 <= i && i < len(p.Devices) ==> acc(&p.Devices[i], _)
	if err := decoder.Decode(new(any)); err != io.EOF {
		return plan{}, errors.New("unexpected data after storage plan")
	}
	return p, p.validate()
}

func execute(reader *lineio.Stdin, cfg settings) error {
	p, err := readPlan(reader)
	if err != nil {
		return err
	}
	var password /*@@@*/ secret.Payload
	if p.Encrypted {
		value, err := reader.Line()
		if err != nil {
			return err
		}
		defer value.Destroy()
		password = secret.Lines(value)
		defer password.Destroy()
	}
	if err := reader.ExpectEOF(); err != nil {
		return err
	}
	outcome, err := applyPlan(p, cfg, &password, run, verifyDevices)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(outcome)
}

// main validates argv and the effective uid, then disables dumps before any
// stdin read; os.Args is a global whose repeated reads Gobra cannot relate.
//
// @ trusted
func main() {
	const usage = "usage: nas-setup-storage POOL DATASET MOUNTPOINT (reads the validated setup plan on stdin)"
	if len(os.Args) == 2 && os.Args[1] == "--help" {
		fmt.Println(usage)
		return
	}
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "nas-setup-storage requires root")
		os.Exit(1)
	}
	cfg := settings{Pool: os.Args[1], Dataset: os.Args[2], Root: os.Args[3]}
	if strings.HasPrefix(cfg.Pool, "-") || strings.Contains(cfg.Pool, "/") || cfg.Pool == "" ||
		!strings.HasPrefix(cfg.Dataset, cfg.Pool+"/") || !filepath.IsAbs(cfg.Root) {
		fmt.Fprintln(os.Stderr, "invalid managed ZFS configuration")
		os.Exit(1)
	}
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := execute(lineio.NewStdin(os.Stdin), cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
