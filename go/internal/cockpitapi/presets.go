package cockpitapi

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

const (
	presetCommand = "nas-preset"
	// presetUncertain is its status when the application may be installed.
	presetUncertain = 3
)

// Preset is a preset in the catalogue, behind a link, or a text.
type Preset struct{ source, text string }

// NewPreset admits the name of a preset or an https link, never a file of the
// NAS. The text goes to the command over its input.
func NewPreset(source, text string) (Preset, error) {
	if (source == "") == (text == "") {
		return Preset{}, errors.New("Send either the source of a preset or its text")
	}
	if source != "" && !routerule.ValidID(source) && !strings.HasPrefix(source, "https://") {
		return Preset{}, errors.New("A preset has a name such as immich, or a link that starts with https://")
	}
	if source == "" {
		source = "-"
	}
	return Preset{source, text}, nil
}

// PresetTarget names the source of a preset for the audit log. The query of a
// link can hold a password.
func PresetTarget(source string) string {
	if source == "" {
		return "a file"
	}
	if link, err := url.Parse(source); err == nil && link.Scheme != "" {
		return link.Scheme + "://" + link.Host + link.Path
	}
	return source
}

// Presets lists the catalogue.
func (a *App) Presets() (json.RawMessage, error) {
	return a.preset("", "list", "--json")
}

// ReviewPreset checks a preset and tells what it asks for.
func (a *App) ReviewPreset(preset Preset) (json.RawMessage, error) {
	return a.preset(preset.text, "review", "--json", preset.source)
}

// InstallPreset installs the preset that was reviewed under this digest.
func (a *App) InstallPreset(preset Preset, reviewed string) (json.RawMessage, error) {
	if !inputrule.Exact(reviewed, inputrule.LowerHex, 64) {
		return nil, errors.New("The review must be named by a lowercase SHA-256 digest")
	}
	return a.preset(preset.text, "install", "--json", "--reviewed", reviewed, preset.source)
}

// preset runs the command, which bounds its own waits and tells whether a
// failure changed the applications.
func (a *App) preset(input string, arguments ...string) (json.RawMessage, error) {
	result, err := a.run(append([]string{presetCommand}, arguments...), nascommon.RunOptions{
		HasInput: true, Input: input, Timeout: servicesTimeout, ShowErrors: true,
	})
	if err != nil {
		return nil, err
	}
	message := truncateRunes(strings.TrimPrefix(strings.TrimSpace(result.Stderr), presetCommand+": "), 8000)
	switch {
	case result.ReturnCode == 0 && isJSONObject([]byte(result.Stdout)):
		return json.RawMessage(strings.TrimSpace(result.Stdout)), nil
	case result.ReturnCode == 1:
		return nil, apiErrorf("%s", message)
	case result.ReturnCode == presetUncertain:
		return nil, &UncertainError{message}
	}
	return nil, &UncertainError{"The command for presets ended without a readable result. Reload to see the present applications."}
}
