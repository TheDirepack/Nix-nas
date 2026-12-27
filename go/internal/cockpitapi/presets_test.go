package cockpitapi

import (
	"errors"
	"slices"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

func TestPresetsAreNamesLinksOrTexts(t *testing.T) {
	for _, source := range []string{"", "-", "--yes", "/etc/shadow", "./a.yaml", "http://example.org/a"} {
		if _, err := NewPreset(source, ""); err == nil {
			t.Errorf("%q was accepted", source)
		}
	}
	if _, err := NewPreset("immich", "text"); err == nil {
		t.Error("a source and a text were accepted")
	}
	app := New(ConfigFromLookup(func(string) (string, bool) { return "", false }))
	for _, test := range []struct {
		source, text string
		want         []string
	}{
		{"immich", "", []string{"nas-preset", "install", "--json", "--reviewed", testRevision, "immich"}},
		{"https://example.org/a.yaml", "", []string{"nas-preset", "install", "--json", "--reviewed", testRevision, "https://example.org/a.yaml"}},
		{"", "format: 1", []string{"nas-preset", "install", "--json", "--reviewed", testRevision, "-"}},
	} {
		preset, err := NewPreset(test.source, test.text)
		if err != nil {
			t.Fatal(err)
		}
		app.Runner = func(argv []string, opts nascommon.RunOptions) (nascommon.CommandResult, error) {
			if !slices.Equal(argv, test.want) || opts.Input != test.text {
				t.Errorf("ran %q with %q", argv, opts.Input)
			}
			return nascommon.CommandResult{Stdout: "{}\n"}, nil
		}
		if got, err := app.InstallPreset(preset, testRevision); err != nil || string(got) != "{}" {
			t.Errorf("%s %v", got, err)
		}
	}
}

func TestPresetsTellARefusalFromAnUnknownOutcome(t *testing.T) {
	app := New(ConfigFromLookup(func(string) (string, bool) { return "", false }))
	for _, test := range []struct {
		result    nascommon.CommandResult
		uncertain bool
	}{
		{nascommon.CommandResult{ReturnCode: 1, Stderr: "nas-preset: refused"}, false},
		{nascommon.CommandResult{ReturnCode: 3, Stderr: "nas-preset: failed"}, true},
		{nascommon.CommandResult{ReturnCode: 137}, true},
		{nascommon.CommandResult{Stdout: "no JSON"}, true},
	} {
		app.Runner = func([]string, nascommon.RunOptions) (nascommon.CommandResult, error) { return test.result, nil }
		if _, err := app.Presets(); err == nil || errors.As(err, new(*UncertainError)) != test.uncertain {
			t.Errorf("%+v: %v", test.result, err)
		}
	}
}
