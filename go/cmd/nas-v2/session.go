package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativerule"
	"github.com/TheDirepack/Nix-nas/go/internal/podman"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

func runSession(ctx context.Context, args []string, input io.Reader, stdout, stderr io.Writer) int {
	const usage = "usage: nas-managed-session {start|stop-instance|restart|stop|cleanup} [ARGS]"
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, usage)
		return 0
	}
	if len(args) == 0 || !slices.Contains([]string{"start", "stop-instance", "restart", "stop", "cleanup"}, args[0]) {
		fmt.Fprintln(stderr, "invalid managed session action")
		fmt.Fprintln(stderr, usage)
		return 2
	}
	action := args[0]
	instance := podman.SessionInstance{}
	flags := flag.NewFlagSet("nas-managed-session "+action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&instance.User, "user", "", "authenticated user identifier for scoped storage")
	projection := flags.String("projection-root", cmp.Or(os.Getenv("NAS_V2_PROJECTION_ROOT"), "/run/nas-control/systemd"), "systemd projection root")
	config := flags.String("config", "", "generated session descriptor")
	explicitInstance := flags.String("instance", "", "session instance identifier")
	operands := args[1:]
	positional := action != "stop" && action != "cleanup"
	if positional && len(operands) >= 2 && !strings.HasPrefix(operands[0], "-") && !strings.HasPrefix(operands[1], "-") {
		instance.Service, instance.Instance = operands[0], operands[1]
		operands = operands[2:]
	}
	if err := flags.Parse(operands); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if positional && instance.Service == "" && flags.NArg() == 2 {
		instance.Service, instance.Instance = flags.Arg(0), flags.Arg(1)
	} else if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected session arguments")
		return 2
	}
	var explicitUser bool
	flags.Visit(func(key *flag.Flag) { explicitUser = explicitUser || key.Name == "user" })
	if explicitUser && !inputrule.Word(instance.User, inputrule.Alnum, inputrule.UserBytes, 128) {
		fmt.Fprintln(stderr, "invalid session user identifier")
		return 2
	}
	if positional {
		if *config != "" || *explicitInstance != "" || !routerule.ValidID(instance.Service) {
			fmt.Fprintln(stderr, "invalid Managed Services V2 session service identifier")
			return 2
		}
		*config = filepath.Join(*projection, "descriptors", instance.Service+".session.json")
	} else {
		instance.Instance = *explicitInstance
	}
	if !nativerule.ValidSessionInstance(instance.Instance) {
		fmt.Fprintln(stderr, "session instance identifier must match [a-z0-9][a-z0-9-]{0,47}")
		return 2
	}
	descriptor, err := podman.ReadSessionDescriptor(*config)
	if err == nil && positional && descriptor.ServiceID != instance.Service {
		err = errors.New("session descriptor owner does not match the requested service")
	}
	if err == nil {
		instance.Service = descriptor.ServiceID
		if positional && *descriptor.RequiresUser && instance.User == "" {
			err = errors.New("this session requires --user because it uses user-scoped storage")
		}
	}
	code := 2
	if err == nil {
		code, err = (podman.SessionCommand{Input: input, Output: stdout, Errors: stderr}).Perform(ctx, action, descriptor, instance)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-managed-session: %v\n", err)
	}
	return code
}
