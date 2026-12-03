package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/v2apply"
)

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "nas-v2-apply-worker" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		status := runApplyWorker(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
		stop()
		os.Exit(status)
	}
	os.Exit(m.Run())
}

func execute(ctx context.Context, input io.Reader) error {
	var request struct {
		Bundle  *v2apply.Request `json:"bundle"`
		Storage *[]string        `json:"storage"`
	}
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after apply worker request")
	}
	switch {
	case request.Bundle != nil && request.Storage == nil:
		return v2apply.Run(ctx, *request.Bundle)
	case request.Storage != nil && request.Bundle == nil:
		return v2apply.PrepareStorage(ctx, *request.Storage)
	}
	return errors.New("expected one apply worker operation")
}

func runApplyWorker(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	const usage = "usage: nas-v2-apply-worker < request.json"
	if len(args) > 0 {
		if len(args) == 1 && args[0] == "--help" {
			fmt.Fprintln(stdout, usage)
			return 0
		}
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err := execute(ctx, input); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
