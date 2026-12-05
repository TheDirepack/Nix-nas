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

func readDescriptor(path string, descriptor any) error {
	file, err := os.Open(path) // #nosec G304 G703 -- the caller explicitly selects its descriptor or inventory path
	if err != nil {
		return err
	}
	defer file.Close()
	return decodeDescriptor(file, descriptor)
}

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

func (d execDescriptor) validate() error {
	if len(d.Command) == 0 {
		return errors.New("exec descriptor command must be a non-empty string array")
	}
	for _, argument := range d.Command {
		if argument == "" || strings.ContainsRune(argument, 0) {
			return errors.New("exec descriptor command contains an empty or NUL argument")
		}
	}
	binary, err := syspath.NewAbsNoDotDot(d.Command[0])
	if err != nil || binary.IsRoot() {
		return errors.New("exec descriptor executable must be an absolute safe path")
	}
	if d.WorkingDirectory != nil {
		if _, err := syspath.NewAbsNoDotDot(*d.WorkingDirectory); err != nil {
			return errors.New("workingDirectory must be an absolute safe path")
		}
	}
	return nil
}

func executeDescriptor(path string) error {
	var descriptor *execDescriptor
	if err := readDescriptor(path, &descriptor); err != nil {
		return fmt.Errorf("unable to read exec descriptor: %w", err)
	}
	if descriptor == nil {
		return errors.New("exec descriptor must be an object")
	}
	if err := descriptor.validate(); err != nil {
		return err
	}
	if descriptor.WorkingDirectory != nil {
		if err := os.Chdir(*descriptor.WorkingDirectory); err != nil {
			return err
		}
	}
	return syscall.Exec(descriptor.Command[0], descriptor.Command, os.Environ()) // #nosec G204 G702 -- validated argv, no shell
}

func runExecRunner(args []string, stdout, stderr io.Writer) int {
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
