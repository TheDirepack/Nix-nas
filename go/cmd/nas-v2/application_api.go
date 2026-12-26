package main

import (
	"context"
	"fmt"
	"io"

	"github.com/TheDirepack/Nix-nas/go/internal/control"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func runApplicationAPI(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) != 1 || !routerule.ValidID(args[0]) {
		fmt.Fprintln(stderr, "usage: nas-v2 application-api APPLICATION")
		return 2
	}
	listener, err := hardening.InheritedListener()
	if err == nil {
		err = control.Caller{Control: control.Installed(), ID: args[0]}.Serve(ctx, listener)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 application-api: %v\n", err)
		return 1
	}
	return 0
}
