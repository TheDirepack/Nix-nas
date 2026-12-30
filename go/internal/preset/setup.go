package preset

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// Setup creates the first administrator of an application, before somebody else
// in the network does. The requests go to the application itself and nowhere else.
type Setup struct {
	// Route is the route of the application that takes the requests. It may be
	// left out if there is only one.
	Route string `yaml:"route"`
	User  string `yaml:"user"`
	// Requests are sent in this order, and each must succeed. The last one should
	// sign in with the new account: that proves that it belongs to the NAS.
	Requests []SetupRequest `yaml:"requests"`
}

// SetupRequest is one request. The texts @USER@, @PASSWORD@ and @NAME@ for each
// kept NAME are replaced in the headers and in the values of JSON and Form.
type SetupRequest struct {
	Method  string            `yaml:"method"`
	Path    string            `yaml:"path"`
	Headers map[string]string `yaml:"headers"`
	JSON    map[string]any    `yaml:"json"`
	Form    map[string]string `yaml:"form"`
	// Keep names fields of the JSON answer that a later request needs.
	Keep map[string]string `yaml:"keep"`
}

// Administrator is the account that the NAS created in an application.
type Administrator struct {
	User     string `json:"user"`
	Password string `json:"password"`
	// Ready says that the application accepted the account.
	Ready bool `json:"ready"`
}

const (
	administratorFile = "administrator.json"
	maxRequests       = 20
)

type compiledRoute struct {
	Route  string `json:"route"`
	Target struct {
		Type string `json:"type"`
		Host string `json:"host"`
		Port int    `json:"port"`
	} `json:"target"`
}

// setupAddress finds where the NAS reaches the route of an application without
// the proxy.
func setupAddress(name string, routes []compiledRoute) (string, error) {
	for _, route := range routes {
		if route.Route != name && (name != "" || len(routes) != 1) {
			continue
		}
		address, err := netip.ParseAddr(route.Target.Host)
		if err != nil || !address.IsLoopback() || route.Target.Type != "http" {
			return "", errors.New("setup needs a route with http to the application itself")
		}
		return netip.AddrPortFrom(address, uint16(route.Target.Port)).String(), nil // #nosec G115 -- the compiler checked the port.
	}
	return "", errors.New("setup must name a route of the application")
}

func (s *Setup) validate() error {
	if s == nil {
		return nil
	}
	if s.User == "" || len(s.Requests) == 0 || len(s.Requests) > maxRequests {
		return fmt.Errorf("setup needs a user and 1 to %d requests", maxRequests)
	}
	for _, request := range s.Requests {
		target, err := url.ParseRequestURI(request.Path)
		switch {
		case err != nil || !strings.HasPrefix(request.Path, "/") || strings.HasPrefix(request.Path, "//") || target.Host != "":
			return fmt.Errorf("setup cannot send a request to %q; a path starts with one slash", request.Path)
		case !slices.Contains([]string{"", http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch}, request.Method):
			return fmt.Errorf("setup cannot send a request with the method %q", request.Method)
		case request.JSON != nil && request.Form != nil:
			return errors.New("a request of setup has json or form, not both")
		}
		for name := range request.Keep {
			if !routerule.ValidID(name) {
				return fmt.Errorf("setup cannot keep a value under the name %q", name)
			}
		}
	}
	return nil
}

// fill replaces the names in every text of a value. It works on the value and not
// on its encoding, so an answer of the application cannot add fields to a request.
func fill(value any, names *strings.Replacer) any {
	switch value := value.(type) {
	case string:
		return names.Replace(value)
	case []any:
		filled := make([]any, len(value))
		for i, item := range value {
			filled[i] = fill(item, names)
		}
		return filled
	case map[string]any:
		filled := make(map[string]any, len(value))
		for key, item := range value {
			filled[key] = fill(item, names)
		}
		return filled
	}
	return value
}

// setupClient speaks to one application and follows it nowhere else.
var setupClient = &http.Client{
	Timeout:       time.Minute,
	Transport:     &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// run sends the requests to the application at the address. An application that
// answers its health check may need a moment for the rest, so a request that it
// did not process is sent again until patience ends.
func (s *Setup) run(ctx context.Context, address string, account Administrator, patience, pause time.Duration) error {
	names := []string{"@USER@", account.User, "@PASSWORD@", account.Password}
	for _, request := range s.Requests {
		deadline := time.Now().Add(patience)
		for {
			answer, again, err := request.send(ctx, address, strings.NewReplacer(names...))
			if err == nil {
				for _, name := range slices.Sorted(maps.Keys(request.Keep)) {
					value, _ := answer[request.Keep[name]].(string)
					if value == "" {
						return fmt.Errorf("%s: the answer has no %q", request.Path, request.Keep[name])
					}
					names = append(names, "@"+name+"@", value)
				}
				break
			}
			if !again || time.Now().After(deadline) {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(pause):
			}
		}
	}
	return nil
}

func (r SetupRequest) send(ctx context.Context, address string, names *strings.Replacer) (answer map[string]any, again bool, err error) {
	var body io.Reader
	kind := ""
	switch {
	case r.JSON != nil:
		raw, err := json.Marshal(fill(r.JSON, names))
		if err != nil {
			return nil, false, err
		}
		body, kind = bytes.NewReader(raw), "application/json"
	case r.Form != nil:
		form := url.Values{}
		for key, value := range r.Form {
			form.Set(key, names.Replace(value))
		}
		body, kind = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	}
	request, err := http.NewRequestWithContext(ctx, r.Method, "http://"+address+r.Path, body)
	if err != nil {
		return nil, false, err
	}
	if kind != "" {
		request.Header.Set("Content-Type", kind)
	}
	for name, value := range r.Headers {
		request.Header.Set(name, names.Replace(value))
	}
	response, err := setupClient.Do(request)
	if err != nil {
		// Without a connection the application saw nothing.
		return nil, errors.Is(err, syscall.ECONNREFUSED), fmt.Errorf("%s: the application does not answer", r.Path)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxSize))
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", r.Path, err)
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		again = slices.Contains([]int{http.StatusNotFound, http.StatusBadGateway, http.StatusServiceUnavailable}, response.StatusCode)
		// The body can repeat the password.
		return nil, again, fmt.Errorf("%s: the application answers %s", r.Path, response.Status)
	}
	if len(r.Keep) != 0 {
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, false, fmt.Errorf("%s: the answer is no JSON object", r.Path)
		}
	}
	return answer, false, nil
}

// Administrator returns the account that the NAS created in the application.
func (i Installer) Administrator(id string) (Administrator, error) {
	var account Administrator
	if !routerule.ValidID(id) {
		return account, errors.New("this is not the name of an application")
	}
	raw, err := os.ReadFile(filepath.Join(i.Apps, id, administratorFile)) // #nosec G304 -- the name of the application was validated.
	if errors.Is(err, fs.ErrNotExist) {
		return account, fmt.Errorf("the NAS created no administrator for %s", id)
	}
	if err == nil {
		err = json.Unmarshal(raw, &account)
	}
	return account, err
}

func (i Installer) writeAdministrator(id string, account Administrator) error {
	return statefile.WriteJSON(filepath.Join(i.Apps, id, administratorFile), account, 0o600)
}

// earlierData reports whether every dataset of the preset has files already.
func (i Installer) earlierData(p plan) (bool, error) {
	root, err := os.OpenRoot(i.Root)
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Close() }()
	found := false
	for _, storage := range p.storage {
		if storage.Dataset == "" {
			continue
		}
		entries, err := fs.ReadDir(root.FS(), storage.directory)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		if len(entries) == 0 {
			return false, nil
		}
		found = true
	}
	return found, nil
}

// prepareAdministrator writes the account down before the application can know it.
// The account of an earlier installation still counts when its data is there.
func (i Installer) prepareAdministrator(p plan, earlier bool) (Administrator, error) {
	account, err := i.Administrator(p.ID)
	if err == nil && account.Ready && earlier {
		return account, nil
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return Administrator{}, err
	}
	account = Administrator{User: p.preset.Setup.User, Password: hex.EncodeToString(random)}
	return account, i.writeAdministrator(p.ID, account)
}

// setUp creates the administrator. When that fails, somebody else may own the
// application, so it is turned off.
func (i Installer) setUp(ctx context.Context, p *plan, account Administrator) error {
	if !account.Ready {
		if err := p.preset.Setup.run(ctx, p.address, account, 2*time.Minute, 2*time.Second); err != nil {
			err = fmt.Errorf("%w: the NAS could not create the administrator of %s. Someone else may have been faster, "+
				"so do not trust its accounts. Remove it, delete its storage and install it again. %w", errNotSetUp, p.Name, err)
			if _, off := i.command("", control, "set", p.ID, "off"); off != nil {
				return fmt.Errorf("%w. It is still on, because it could not be turned off: %w", err, off)
			}
			return fmt.Errorf("%w. It is turned off", err)
		}
		account.Ready = true
		if err := i.writeAdministrator(p.ID, account); err != nil {
			return fmt.Errorf("%w: %w", errNotSetUp, err)
		}
	}
	p.Administrator = &account
	return nil
}
