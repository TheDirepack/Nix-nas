package oldversions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// maxListing bounds the answer of CopyParty for one folder.
const maxListing = 64 << 20

// errHidden is for everything that the user may not see or that does not exist.
// The page does not tell which.
var errHidden = errors.New("this folder or file is not available")

// entry is a file or folder as CopyParty lists it now.
type entry struct {
	size, modified int64
}

// folder is what CopyParty shows a user of a folder at this moment. Its rules
// decide about the old versions too, whatever the rules were in the past.
type folder struct {
	disk    string // where the folder is, or was
	entries map[string]entry
	// listedOnly is for a folder that the user may only pass through. CopyParty
	// lists the folders in it that they may read.
	listedOnly bool
	// dots is whether the user sees names that start with a dot. CopyParty does
	// not say so for a folder that is gone.
	dots bool
}

// shows reports whether the user may know an entry of this folder. An entry
// that exists without being listed is hidden on purpose: it is a volume of its
// own with other rules, or the configuration leaves it out.
func (f folder) shows(name string) bool {
	if strings.HasPrefix(name, ".") && !f.dots {
		return false
	}
	if _, listed := f.entries[name]; listed {
		return true
	}
	_, err := os.Lstat(filepath.Join(f.disk, name))
	return !f.listedOnly && errors.Is(err, os.ErrNotExist)
}

// has reports whether a file is there now with this size and time.
func (f folder) has(name string, size int64, modified time.Time) bool {
	return f.entries[name] == entry{size: size, modified: modified.Unix()}
}

// cleanPath is the name of a file or folder below the share tree. The folder of
// the share links is no part of the tree.
func cleanPath(name string) (string, error) {
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	first, _, _ := strings.Cut(name, "/")
	if strings.ContainsAny(name, "\x00\\") || strings.EqualFold(first, "s") {
		return "", errHidden
	}
	return name, nil
}

func remoteUser(request *http.Request) (string, bool) {
	users := request.Header.Values("Remote-User")
	if len(users) != 1 || users[0] == "" || strings.Contains(users[0], ",") {
		return "", false
	}
	return users[0], true
}

// folder asks CopyParty as the user of the request. A folder that is gone counts
// as readable when CopyParty would let the user read it if it were there.
func (s *server) folder(request *http.Request, name string) (folder, error) {
	found := folder{disk: filepath.Join(s.shares, name), entries: map[string]entry{}}
	user, ok := remoteUser(request)
	if !ok {
		return found, errHidden
	}
	if info, err := os.Lstat(found.disk); err == nil && !info.IsDir() {
		return found, errHidden // CopyParty would send the content of a file.
	}
	target := url.URL{Scheme: "http", Host: "localhost", Path: path.Join("/shares", name) + "/", RawQuery: "ls"}
	question, err := http.NewRequestWithContext(request.Context(), http.MethodGet, target.String(), nil)
	if err != nil {
		return found, err
	}
	// The address of the client matters: CopyParty shuts out an address that asks
	// for too many forbidden folders.
	for _, header := range []string{"Remote-Groups", "X-Forwarded-For"} {
		question.Header[header] = request.Header[header]
	}
	question.Header.Set("Remote-User", user)
	question.Header.Set("User-Agent", "fetch nas-old-versions") // gets errors as plain text
	response, err := s.copyparty.Do(question)
	if err != nil {
		return found, fmt.Errorf("CopyParty does not answer: %w", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxListing+1))
	if err != nil {
		return found, fmt.Errorf("CopyParty does not answer: %w", err)
	}
	switch {
	case len(body) > maxListing:
		return found, errors.New("this folder has too many files")
	case response.StatusCode == http.StatusOK:
		return found, found.read(body)
	case response.StatusCode == http.StatusNotFound && string(body) == missing(user):
		return found, nil
	case response.StatusCode < http.StatusInternalServerError:
		return found, errHidden
	}
	return found, fmt.Errorf("CopyParty answered %s", response.Status)
}

// missing is the whole answer of CopyParty for a path that does not exist in a
// volume that the user may read. Without that permission it answers 403, or with
// --vague-403 a 404 with a longer text.
func missing(user string) string {
	return "# acct: " + user + "\n404 not found  ┐( ´ -`)┌\n"
}

func (f *folder) read(body []byte) error {
	type item struct {
		Href     string  `json:"href"`
		Size     int64   `json:"sz"`
		Modified float64 `json:"ts"`
	}
	var listing struct {
		Perms []string `json:"perms"`
		Dirs  []item   `json:"dirs"`
		Files []item   `json:"files"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		return fmt.Errorf("CopyParty gave an unexpected answer: %w", err)
	}
	f.listedOnly = !slices.Contains(listing.Perms, "read")
	if f.listedOnly && len(listing.Dirs) == 0 {
		return errHidden
	}
	f.dots = slices.Contains(listing.Perms, "dot")
	for _, item := range slices.Concat(listing.Dirs, listing.Files) {
		name, _, _ := strings.Cut(item.Href, "?")
		name, err := url.PathUnescape(strings.TrimSuffix(name, "/"))
		if err != nil {
			return fmt.Errorf("CopyParty gave an unexpected answer: %w", err)
		}
		f.entries[name] = entry{size: item.Size, modified: int64(item.Modified)}
	}
	return nil
}
