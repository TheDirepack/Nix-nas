package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

	"github.com/TheDirepack/Nix-nas/go/internal/control"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// activatedListener takes the one socket that systemd passes.
func activatedListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("only the socket unit of an application starts this command")
	}
	file := os.NewFile(3, "applications.sock")
	defer file.Close()
	return net.FileListener(file)
}

func runApplicationAPI(ctx context.Context, args []string, stderr io.Writer) int {
	if len(args) != 1 || !routerule.ValidID(args[0]) {
		fmt.Fprintln(stderr, "usage: nas-v2 application-api APPLICATION")
		return 2
	}
	listener, err := activatedListener()
	if err == nil {
		err = control.Caller{Control: control.Installed(), ID: args[0]}.Serve(ctx, listener)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 application-api: %v\n", err)
		return 1
	}
	return 0
}
