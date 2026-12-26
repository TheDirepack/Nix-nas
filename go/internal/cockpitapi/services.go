package cockpitapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const servicesControl = "nas-managed-services-control"

const (
	// The control command bounds its own waits; this ends only a hang.
	servicesTimeout = 6 * time.Hour
	// The document holds every application file, parsed and as text.
	servicesMaxOutput = 128 << 20
)

// UncertainError reports a failure after the appliance may have changed.
type UncertainError struct{ Message string }

func (e *UncertainError) Error() string { return e.Message }

// ServicesRequest is one validated command for the V2 desired state.
type ServicesRequest struct {
	argv  []string
	input *string
}

// ServicesDocument reads the desired state and its revision.
func ServicesDocument() ServicesRequest {
	return ServicesRequest{argv: []string{servicesControl, "document"}}
}

// ServicesMode changes the mode of one application.
func ServicesMode(service, mode string) (ServicesRequest, error) {
	id, err := NewServiceID(service)
	if err != nil {
		return ServicesRequest{}, err
	}
	if mode != "off" && mode != "on-demand" && mode != "always" {
		return ServicesRequest{}, errors.New("Unsupported application mode")
	}
	return ServicesRequest{argv: []string{servicesControl, "set", id.String(), mode}}, nil
}

// ServicesUpdate installs newer images of one application. The mode major also
// accepts another major version.
func ServicesUpdate(service, mode string) (ServicesRequest, error) {
	id, err := NewServiceID(service)
	if err != nil {
		return ServicesRequest{}, err
	}
	argv := []string{servicesControl, "update-application", id.String()}
	switch mode {
	case "compatible":
	case "major":
		argv = append(argv, "--major")
	default:
		return ServicesRequest{}, errors.New("Unsupported update mode")
	}
	return ServicesRequest{argv: argv}, nil
}

// ServicesReplace replaces one application file, or everything when
// application is empty. The content travels over stdin only.
func ServicesReplace(revision, application, content string, isJSON bool) (ServicesRequest, error) {
	return withContent("replace", revision, application, content, isJSON)
}

// ServicesReview checks the same change without saving it, and asks for the
// access that it adds.
func ServicesReview(revision, application, content string, isJSON bool) (ServicesRequest, error) {
	return withContent("review", revision, application, content, isJSON)
}

func withContent(verb, revision, application, content string, isJSON bool) (ServicesRequest, error) {
	command := verb + "-document"
	if isJSON {
		command = verb + "-json-document"
	}
	request, err := revised(revision, application, command, "-", revision)
	request.input = &content
	return request, err
}

// ServicesRemove removes one application file.
func ServicesRemove(revision, application string) (ServicesRequest, error) {
	if application == "" {
		return ServicesRequest{}, errServiceID
	}
	return revised(revision, application, "remove-application", revision)
}

// ServicesSplit gives each application its own file.
func ServicesSplit(revision string) (ServicesRequest, error) {
	return revised(revision, "", "split", revision)
}

// revised builds a command that changes the state which revision names.
func revised(revision, application string, args ...string) (ServicesRequest, error) {
	if !inputrule.Exact(revision, inputrule.LowerHex, 64) {
		return ServicesRequest{}, errors.New("The revision must be a lowercase SHA-256 digest")
	}
	argv := append([]string{servicesControl}, args...)
	if application != "" {
		id, err := NewServiceID(application)
		if err != nil {
			return ServicesRequest{}, err
		}
		argv = append(argv, id.String())
	}
	return ServicesRequest{argv: argv}, nil
}

// Services runs request. The command takes the operation lock itself for a
// change, so this caller holds none. Its message goes to the administrator who
// sent the document and not to the journal, because it can quote the document.
func (a *App) Services(request ServicesRequest) (json.RawMessage, error) {
	if len(request.argv) == 0 {
		return nil, errors.New("Unsupported worker action")
	}
	opts := nascommon.RunOptions{Timeout: servicesTimeout, MaxOutputBytes: servicesMaxOutput, ShowErrors: true}
	if request.input != nil {
		opts.HasInput, opts.Input = true, *request.input
	}
	result, err := a.run(request.argv, opts)
	if err != nil {
		return nil, err
	}
	switch result.ReturnCode {
	case 0:
		if isJSONObject([]byte(result.Stdout)) {
			return json.RawMessage(strings.TrimSpace(result.Stdout)), nil
		}
		return nil, &UncertainError{"The V2 command ended without a readable result. Reload to see the current state."}
	case 1, 2:
		return nil, apiErrorf("%s", servicesMessage(result))
	}
	a.diagnostic(fmt.Sprintf("nas-cockpit-api %s %s rc=%d", request.argv[0], request.argv[1], result.ReturnCode))
	return nil, &UncertainError{servicesMessage(result)}
}

func servicesMessage(result nascommon.CommandResult) string {
	text := strings.TrimPrefix(strings.TrimSpace(result.Stderr), servicesControl+": ")
	if text == "" {
		return fmt.Sprintf("The V2 command ended with status %d", result.ReturnCode)
	}
	return truncateRunes(text, 8000)
}
