package preset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// Entry is one preset in the list of the catalogue.
type Entry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	SHA256      string `json:"sha256"`
}

// Catalogue finds presets on the internet. The NAS downloads the list and the
// one preset that was chosen.
type Catalogue struct {
	// Address is where index.json and the directory presets are, or empty.
	Address string
	client  *http.Client
	// pause is the time before the second attempt. Each later one waits longer.
	pause time.Duration
}

// attempts is how often a busy server is asked.
const attempts = 4

// NewCatalogue returns the catalogue at the address.
func NewCatalogue(address string) Catalogue {
	return Catalogue{Address: strings.TrimSuffix(address, "/"), pause: time.Second, client: &http.Client{
		Timeout:   30 * time.Second,
		Transport: publicTransport(address),
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if request.URL.Scheme != "https" || len(via) >= 5 {
				return errors.New("the link leads away from https")
			}
			return nil
		},
	}}
}

func (c Catalogue) get(ctx context.Context, address string) ([]byte, error) {
	target, err := url.Parse(address)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.User != nil {
		return nil, errors.New("a link to a preset starts with https:// and holds no password")
	}
	// The page of a file on GitHub shows it inside a web page.
	if owner, path, found := strings.Cut(target.Path, "/blob/"); found && target.Host == "github.com" {
		target = &url.URL{Scheme: "https", Host: "raw.githubusercontent.com", Path: owner + "/" + path}
	}
	pause := c.pause
	for attempt := 1; ; attempt++ {
		raw, busy, err := c.ask(ctx, target)
		if !busy || attempt == attempts {
			return raw, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pause):
			pause *= 3
		}
	}
}

// ask makes one request. busy means that the server may answer it later.
func (c Catalogue) ask(ctx context.Context, target *url.URL) (raw []byte, busy bool, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, false, err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		busy = response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError
		return nil, busy, fmt.Errorf("%s answers %s", target.Host, response.Status)
	}
	raw, err = io.ReadAll(io.LimitReader(response.Body, maxSize+1))
	if err == nil && len(raw) > maxSize {
		err = errors.New("the answer is larger than 1 MiB")
	}
	return raw, false, err
}

// List returns the presets of the catalogue.
func (c Catalogue) List(ctx context.Context) ([]Entry, error) {
	if c.Address == "" {
		return []Entry{}, nil
	}
	raw, err := c.get(ctx, c.Address+"/index.json")
	if err != nil {
		return nil, fmt.Errorf("the list of presets cannot be read: %w", err)
	}
	var index struct {
		Format  int     `json:"format"`
		Presets []Entry `json:"presets"`
	}
	if err := json.Unmarshal(raw, &index); err != nil {
		return nil, fmt.Errorf("the list of presets cannot be read: %w", err)
	}
	if index.Format != format {
		return nil, fmt.Errorf("the list of presets has format %d; update the NAS to read it", index.Format)
	}
	for _, entry := range index.Presets {
		if !routerule.ValidID(entry.ID) {
			return nil, fmt.Errorf("the list of presets has the wrong name %q", entry.ID)
		}
	}
	return append([]Entry{}, index.Presets...), nil
}

// Fetch downloads the preset with this name in the catalogue, or behind this link.
func (c Catalogue) Fetch(ctx context.Context, source string) (Preset, error) {
	if !routerule.ValidID(source) {
		raw, err := c.get(ctx, source)
		if err != nil {
			return Preset{}, err
		}
		return Parse(raw)
	}
	entries, err := c.List(ctx)
	if err != nil {
		return Preset{}, err
	}
	for _, entry := range entries {
		if entry.ID != source {
			continue
		}
		raw, err := c.get(ctx, c.Address+"/presets/"+source+".yaml")
		if err != nil {
			return Preset{}, err
		}
		if digest(raw) != entry.SHA256 {
			return Preset{}, errors.New("the preset does not match the list of the catalogue; try again in a few minutes")
		}
		preset, err := Parse(raw)
		if err == nil && preset.ID != source {
			err = errors.New("the catalogue has another preset under this name")
		}
		return preset, err
	}
	return Preset{}, fmt.Errorf("the catalogue has no preset %q", source)
}
