// Command nas-power lets idle disks sleep and turns the NAS off at night. Two
// units of the NAS start it.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/power"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

const usage = `usage: nas-power disks --after 30m
       nas-power off --until 07:00 [UNIT-PATTERN...]

disks  stops each hard disk that nobody used for this time
off    turns the NAS off until this time of day, after running work ends
`

func command(argv ...string) (storage.Result, error) {
	result, err := nascommon.RunCommand(argv, nascommon.RunOptions{HasInput: true, ShowErrors: true, Timeout: 2 * time.Minute})
	return storage.Result{Code: result.ReturnCode, Stdout: result.Stdout, Stderr: result.Stderr}, err
}

func run(ctx context.Context, args []string, stderr io.Writer, round time.Duration) int {
	flags := flag.NewFlagSet("nas-power", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	after := flags.Duration("after", 0, "")
	until := flags.String("until", "", "")
	if len(args) == 0 || flags.Parse(args[1:]) != nil {
		args = []string{""}
	}
	switch {
	case args[0] == "disks" && *after >= time.Minute && flags.NArg() == 0:
		sleeper := power.NewSleeper(*after, command)
		for {
			if err := sleeper.Round(time.Now()); err != nil {
				log.Print(err)
				return 1
			}
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(round):
			}
		}
	case args[0] == "off" && *until != "":
		if err := power.NewSwitch(flags.Args(), command).Off(*until); err != nil {
			log.Print(err)
			return 1
		}
		return 0
	}
	_, _ = fmt.Fprint(stderr, usage)
	return 64
}

func main() {
	log.SetFlags(0)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stderr, time.Minute))
}
