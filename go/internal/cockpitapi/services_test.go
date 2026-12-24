package cockpitapi

import (
	"errors"
	"log/syslog"
	"slices"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

var testRevision = strings.Repeat("a", 64)

func TestServicesSendsContentOverStdinOnly(t *testing.T) {
	for _, test := range []struct {
		build       func(revision, application, content string, isJSON bool) (ServicesRequest, error)
		application string
		json        bool
		want        []string
	}{
		{ServicesReplace, "", false, []string{servicesControl, "replace-document", "-", testRevision}},
		{ServicesReplace, "demo", true, []string{servicesControl, "replace-json-document", "-", testRevision, "demo"}},
		{ServicesReview, "demo", false, []string{servicesControl, "review-document", "-", testRevision, "demo"}},
		{ServicesReview, "demo", true, []string{servicesControl, "review-json-document", "-", testRevision, "demo"}},
	} {
		request, err := test.build(testRevision, test.application, "content", test.json)
		if err != nil {
			t.Fatal(err)
		}
		app := New(ConfigFromLookup(func(string) (string, bool) { return "", false }))
		app.Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
			if !slices.Equal(argv, test.want) || !opts.HasInput || opts.Input != "content" {
				t.Errorf("ran %q with %#v", argv, opts)
			}
			return nascommon.CommandResult{Stdout: "{\"n\":1.50}\n"}, nil
		}
		if got, err := app.Services(request); err != nil || string(got) != `{"n":1.50}` {
			t.Errorf("%s %v", got, err)
		}
	}
}

// Only a refusal may let the page keep a draft and save it again.
func TestServicesTellsARefusalFromAnUnknownOutcome(t *testing.T) {
	for _, test := range []struct {
		result    nascommon.CommandResult
		uncertain bool
	}{
		{nascommon.CommandResult{ReturnCode: 1, Stderr: servicesControl + ": secret-value is not a mode"}, false},
		{nascommon.CommandResult{ReturnCode: 2, Stderr: "secret-value"}, false},
		{nascommon.CommandResult{ReturnCode: 3, Stderr: "secret-value: reconcile failed"}, true},
		{nascommon.CommandResult{ReturnCode: 124}, true},
		{nascommon.CommandResult{Stdout: "secret-value"}, true},
	} {
		app := New(ConfigFromLookup(func(string) (string, bool) { return "", false }))
		var journal strings.Builder
		app.Syslog = func(_ syslog.Priority, line string) error { journal.WriteString(line); return nil }
		app.Runner = func([]string, nascommon.RunOptions) (nascommon.CommandResult, error) { return test.result, nil }
		_, err := app.Services(ServicesDocument())
		var uncertain *UncertainError
		if err == nil || errors.As(err, &uncertain) != test.uncertain || strings.HasPrefix(err.Error(), servicesControl) {
			t.Errorf("%+v: %v", test.result, err)
		}
		if strings.Contains(journal.String(), "secret") {
			t.Errorf("journal quotes the document: %s", &journal)
		}
	}
	if _, err := (&App{}).Services(ServicesRequest{}); err == nil {
		t.Error("an empty request ran")
	}
}
