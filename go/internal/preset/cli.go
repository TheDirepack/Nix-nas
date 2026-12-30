package preset

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const usage = `usage: nas-preset list [--json]
       nas-preset review [--json] PRESET
       nas-preset install [--json] [--yes | --reviewed DIGEST] PRESET
       nas-preset diff APPLICATION
       nas-preset administrator [--json] APPLICATION

PRESET is a name in the catalogue, an https link, a file, or - for the input.

list     shows the presets of the catalogue
review   checks a preset and shows what it asks for
install  shows the same, asks, and installs the application
diff     shows how the present preset differs from an installed application
administrator  shows the account that the NAS created in an application
`

type cli struct {
	installer      Installer
	stdin          io.Reader
	stdout, stderr io.Writer
}

// Main is the command nas-preset.
func Main(ctx context.Context, arguments []string, environment func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	c := cli{Installer{
		Catalogue: NewCatalogue(environment("NAS_PRESET_CATALOGUE")),
		Root:      environment("NAS_PRESET_ROOT"), Dataset: environment("NAS_PRESET_DATASET"),
		PublicHost: environment("NAS_PRESET_PUBLIC_HOST"), Apps: environment("NAS_PRESET_APPS"),
		Run: func(input string, argv ...string) (nascommon.CommandResult, error) {
			return nascommon.RunCommand(argv, nascommon.RunOptions{HasInput: true, Input: input, ShowErrors: true, Timeout: 6 * time.Hour, MaxOutputBytes: 128 << 20})
		},
	}, stdin, stdout, stderr}
	err := c.run(ctx, arguments)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		_, _ = fmt.Fprint(stderr, usage)
		return 64
	}
	_, _ = fmt.Fprintf(stderr, "nas-preset: %v\n", err)
	if errors.Is(err, errUncertain) || errors.Is(err, errNotSetUp) {
		return exitUncertain
	}
	return 1
}

// exitUncertain says that the application may be installed, or is without its
// administrator. Every other
// failure left the applications as they were.
const exitUncertain = 3

var (
	errUsage     = errors.New("usage")
	errUncertain = errors.New("it is unknown whether the application is installed")
	errNotSetUp  = errors.New("the application is not ready")
)

func (c cli) run(ctx context.Context, arguments []string) error {
	if len(arguments) == 0 {
		return errUsage
	}
	flags := flag.NewFlagSet("nas-preset", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	asJSON := flags.Bool("json", false, "")
	yes := flags.Bool("yes", false, "")
	reviewed := flags.String("reviewed", "", "")
	if flags.Parse(arguments[1:]) != nil {
		return errUsage
	}
	verb := arguments[0]
	if verb == "list" && flags.NArg() == 0 {
		return c.list(ctx, *asJSON)
	}
	if flags.NArg() != 1 {
		return errUsage
	}
	switch verb {
	case "diff":
		difference, err := c.installer.Difference(ctx, flags.Arg(0))
		if err == nil {
			_, err = io.WriteString(c.stdout, difference)
		}
		return err
	case "administrator":
		account, err := c.installer.Administrator(flags.Arg(0))
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(c.stdout).Encode(account) // #nosec G117 -- this command shows the password to root.
		}
		return c.account(&account)
	case "review", "install":
	default:
		return errUsage
	}
	preset, source, err := c.open(ctx, flags.Arg(0))
	if err != nil {
		return err
	}
	digest := *reviewed
	if digest == "" {
		review, err := c.installer.Review(preset)
		if err != nil {
			return err
		}
		if verb == "review" && *asJSON {
			return json.NewEncoder(c.stdout).Encode(review)
		}
		c.show(review)
		if verb == "review" {
			return nil
		}
		if !*yes && !c.agreed() {
			return errors.New("nothing was installed")
		}
		digest = review.Digest
	}
	if !*asJSON {
		_, _ = fmt.Fprintf(c.stdout, "Starting %s. The first start downloads its images.\n", preset.Name)
	}
	done, err := c.installer.Install(ctx, preset, source, digest)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(c.stdout).Encode(done)
	}
	if _, err := fmt.Fprintf(c.stdout, "%s is installed: %s\n", done.Name, done.Address); err != nil {
		return err
	}
	if err := c.account(done.Administrator); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.stdout, "\n%s", done.After)
	return err
}

// account shows an account that the NAS created, if there is one.
func (c cli) account(account *Administrator) error {
	if account == nil {
		return nil
	}
	if !account.Ready {
		return errors.New("the application did not accept the administrator of the NAS")
	}
	_, err := fmt.Fprintf(c.stdout, "Administrator: %s\nPassword: %s\n", account.User, account.Password)
	return err
}

// open reads the preset, and tells where a newer one will be.
func (c cli) open(ctx context.Context, from string) (Preset, string, error) {
	input := c.stdin
	if from != "-" {
		if _, err := os.Stat(from); err != nil || !strings.ContainsAny(from, "/.") || strings.Contains(from, "://") {
			preset, err := c.installer.Catalogue.Fetch(ctx, from)
			return preset, from, err
		}
		file, err := os.Open(filepath.Clean(from))
		if err != nil {
			return Preset{}, "", err
		}
		defer func() { _ = file.Close() }()
		input = file
	}
	raw, err := io.ReadAll(io.LimitReader(input, maxSize+1))
	if err != nil {
		return Preset{}, "", err
	}
	preset, err := Parse(raw)
	return preset, "", err
}

func (c cli) agreed() bool {
	_, _ = fmt.Fprint(c.stdout, "Install it? [y/N] ")
	answer, _ := bufio.NewReader(c.stdin).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(answer), "y")
}

func (c cli) show(review Review) {
	_, _ = fmt.Fprintf(c.stdout, "%s (%s): %s\nAddress: %s\n", review.Name, review.ID, review.Description, review.Address)
	for _, part := range []struct {
		title string
		lines []string
	}{{"It asks for", review.Access}, {"It stores data in", review.Storage}, {"It downloads", review.Images}} {
		if len(part.lines) != 0 {
			_, _ = fmt.Fprintf(c.stdout, "%s:\n  %s\n", part.title, strings.Join(part.lines, "\n  "))
		}
	}
}

func (c cli) list(ctx context.Context, asJSON bool) error {
	entries, err := c.installer.Catalogue.List(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return json.NewEncoder(c.stdout).Encode(map[string]any{"presets": entries})
	}
	for _, entry := range entries {
		if _, err := fmt.Fprintf(c.stdout, "%-20s %s\n", entry.ID, entry.Description); err != nil {
			return err
		}
	}
	return nil
}
