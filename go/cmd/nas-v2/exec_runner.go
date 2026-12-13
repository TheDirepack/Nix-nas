// +gobra

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type execDescriptor struct {
	Command          []string `json:"command"`
	WorkingDirectory *string  `json:"workingDirectory"`
}

// @ trusted
// @ decreases _
func readDescriptor(path string, descriptor any) error {
	file, err := os.Open(path) // #nosec G304 G703 -- the caller explicitly selects its descriptor or inventory path
	if err != nil {
		return err
	}
	defer file.Close()
	return decodeDescriptor(file, descriptor)
}

// @ trusted
// @ decreases _
func decodeDescriptor(input io.Reader, descriptor any) error {
	decoder := json.NewDecoder(input)
	if err := decoder.Decode(descriptor); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after descriptor")
	}
	return nil
}

// @ trusted
// @ ensures err == nil && res != nil ==> acc(res, 1/2) && forall j int :: { &res.Command[j] } 0 <= j && j < len(res.Command) ==> acc(&res.Command[j], _)
// @ ensures err == nil && res != nil && res.WorkingDirectory != nil ==> acc(res.WorkingDirectory, _)
// @ decreases _
func readExecDescriptor(path string) (res *execDescriptor, err error) {
	var descriptor *execDescriptor
	if err := readDescriptor(path, &descriptor); err != nil {
		return nil, err
	}
	return descriptor, nil
}

// @ preserves forall j int :: { &d.Command[j] } 0 <= j && j < len(d.Command) ==> acc(&d.Command[j], _)
// @ preserves d.WorkingDirectory != nil ==> acc(d.WorkingDirectory, _)
// @ ensures err == nil ==> len(d.Command) > 0 && d.Command[0] != "/" && syspath.CleanSpec(d.Command[0])
// @ ensures err == nil ==> forall j int :: { d.Command[j] } 0 <= j && j < len(d.Command) ==> d.Command[j] != ""
// @ ensures err == nil && d.WorkingDirectory != nil ==> syspath.CleanSpec(*d.WorkingDirectory)
// @ decreases _
func (d execDescriptor) validate() (err error) {
	if len(d.Command) == 0 {
		return errors.New("exec descriptor command must be a non-empty string array")
	}
	// @ invariant 0 <= i && i <= len(d.Command)
	// @ invariant forall j int :: { &d.Command[j] } 0 <= j && j < len(d.Command) ==> acc(&d.Command[j], _)
	// @ invariant forall j int :: { d.Command[j] } 0 <= j && j < i ==> d.Command[j] != ""
	for i := 0; i < len(d.Command); i++ {
		argument := d.Command[i]
		if argument == "" || strings.ContainsRune(argument, 0) {
			return errors.New("exec descriptor command contains an empty or NUL argument")
		}
	}
	binary, err := syspath.NewAbs(d.Command[0])
	if err != nil || binary.IsRoot() {
		return errors.New("exec descriptor executable must be an absolute safe path")
	}
	if d.WorkingDirectory != nil {
		if _, err := syspath.NewAbs(*d.WorkingDirectory); err != nil {
			return errors.New("workingDirectory must be an absolute safe path")
		}
	}
	return nil
}

func executeDescriptor(path string) error {
	descriptor, err := readExecDescriptor(path)
	if err != nil {
		return fmt.Errorf("unable to read exec descriptor: %w", err)
	}
	if descriptor == nil {
		return errors.New("exec descriptor must be an object")
	}
	if err := descriptor.validate(); err != nil {
		return err
	}
	// @ assert len(descriptor.Command) > 0 && descriptor.Command[0] != "/" && syspath.CleanSpec(descriptor.Command[0])
	if descriptor.WorkingDirectory != nil {
		// @ assert syspath.CleanSpec(*descriptor.WorkingDirectory)
		if err := os.Chdir(*descriptor.WorkingDirectory); err != nil {
			return err
		}
	}
	return syscall.Exec(descriptor.Command[0], descriptor.Command, os.Environ()) // #nosec G204 G702 -- validated argv, no shell
}

// @ requires forall j int :: { &args[j] } 0 <= j && j < len(args) ==> acc(&args[j], _)
// @ ensures res == 0 || res == 2
func runExecRunner(args []string, stdout, stderr io.Writer) (res int) {
	flags := flag.NewFlagSet("nas-v2 exec-runner", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated exec descriptor")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *path == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 exec-runner --config FILE")
		return 2
	}
	if err := executeDescriptor(*path); err != nil {
		fmt.Fprintf(stderr, "nas-v2 exec-runner: %v\n", err)
		return 2
	}
	return 0
}
