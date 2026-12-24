package authentik

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/generationrule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

const ConvergencePath = "/var/lib/nas-control/authentik-v2-convergence.json"

type Convergence struct {
	Generation string `json:"generation,omitempty"`
	Attempt    int    `json:"attempt"`
	Outcome    string `json:"outcome"`
	UpdatedAt  string `json:"updatedAt"`
	LastError  string `json:"lastError,omitempty"`
}

func readBlueprintConvergence(path string) (*Convergence, error) {
	var observation Convergence
	raw, err := statefile.Decode(path, false, &observation)
	if err != nil || raw == nil {
		return nil, err
	}
	if err := observation.validate(); err != nil {
		return nil, err
	}
	return &observation, nil
}

func (observation Convergence) validate() error {
	if observation.Attempt < 1 || observation.Attempt > 3 {
		return errors.New("invalid Authentik convergence attempt")
	}
	if _, _, ok := generationrule.ParseName(observation.Generation); !ok &&
		!(observation.Generation == "" && observation.Outcome == "failed") {
		return errors.New("invalid Authentik convergence generation")
	}
	switch observation.Outcome {
	case "applying", "retrying", "superseded", "converged", "exhausted", "failed":
		return nil
	default:
		return errors.New("invalid Authentik convergence outcome")
	}
}

func RecordConvergence(path string, observation Convergence, phase string, exitCode int) error {
	if err := observation.validate(); err != nil {
		return err
	}
	switch phase {
	case "":
		if observation.Outcome != "applying" && observation.Outcome != "converged" {
			return errors.New("failed Authentik convergence observation requires a phase")
		}
		// A successful retry is still useful alongside the previous error.
		if previous, err := readBlueprintConvergence(path); err == nil && previous != nil && previous.Generation == observation.Generation {
			observation.LastError = previous.LastError
		}
	case "generation-changed":
		observation.LastError = "a newer generation was selected during import"
	case "select-generation", "generate", "publish", "import", "commit", "compare-generation":
		// Keep provider output in the job journal. Status may be read through Cockpit.
		observation.LastError = fmt.Sprintf("%s (exit %d)", phase, exitCode)
	default:
		return errors.New("invalid Authentik convergence phase")
	}
	observation.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	return statefile.WritePrivate(path, raw)
}

func ConvergenceStatus(path, current string) map[string]any {
	observation, err := readBlueprintConvergence(path)
	if err != nil {
		return map[string]any{"outcome": "unavailable"}
	}
	if observation == nil {
		return map[string]any{"outcome": "unobserved"}
	}
	selected, _ := generation.Selected(current, false)
	matches := selected != "" && filepath.Base(selected) == observation.Generation
	outcome := observation.Outcome
	if !matches && observation.Generation != "" {
		outcome = "generation-not-observed"
	}
	return map[string]any{
		"observation": observation,
		"current":     matches,
		"outcome":     outcome,
	}
}
