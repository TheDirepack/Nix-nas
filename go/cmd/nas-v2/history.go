package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/documentrule"
	"github.com/TheDirepack/Nix-nas/go/internal/history"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
)

func runHistory(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var versions history.History
	var request history.Request
	flags := flag.NewFlagSet("history", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&versions.Authority, "authority", documentrule.DefaultAuthority, "desired-state authority")
	flags.StringVar(&versions.Repository, "repository", "/var/lib/nas-control/config-history.git", "bare Git history repository")
	flags.StringVar(&versions.Git, "git-bin", "git", "Git executable")
	flags.StringVar(&request.Commit, "commit", "", "revision to mark or acknowledge")
	flags.StringVar(&request.Failed, "failed-commit", "", "revision that failed reconciliation")
	flags.StringVar(&request.Attempted, "attempted", "", "digest of the files that failed reconciliation")
	flags.StringVar(&request.Message, "message", "", "commit message")
	flags.StringVar(&request.Pending, "pending", "", "reconciliation pending marker")
	flags.IntVar(&request.LockFD, "lock-fd", -1, "inherited authority lock descriptor")
	if flags.Parse(args) != nil || flags.NArg() == 0 {
		return 2
	}
	request.Action = flags.Arg(0)
	if flags.Parse(flags.Args()[1:]) != nil || flags.NArg() != 0 {
		return 2
	}
	for _, path := range []string{versions.Authority, versions.Repository} {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" || !nativerule.SafeDirectiveValue(path) {
			fmt.Fprintln(stderr, "invalid V2 history path")
			return 2
		}
	}
	if request.Action == "ack-pending" && (request.Commit == "" || !filepath.IsAbs(request.Pending) || !nativerule.SafeDirectiveValue(request.Pending)) {
		fmt.Fprintln(stderr, "ack-pending requires --commit and --pending")
		return 2
	}
	result, err := versions.Perform(ctx, request)
	if err == nil {
		err = json.NewEncoder(stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 history: %v\n", err)
		return 1
	}
	return 0
}
