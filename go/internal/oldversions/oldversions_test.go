package oldversions

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// copyparty answers like CopyParty 1.20 with the configuration of the NAS:
// everybody reads the tree, except /admin and the folders of other users.
type copyparty struct{ shares string }

func (c copyparty) RoundTrip(r *http.Request) (*http.Response, error) {
	user := r.Header.Get("Remote-User")
	name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/shares"), "/")
	answer := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
	}
	first, rest, _ := strings.Cut(name, "/")
	own := first == "users" && (rest == user || strings.HasPrefix(rest, user+"/"))
	switch {
	case r.Header.Get("X-Forwarded-For") != "192.0.2.7":
		return answer(500, "the address of the client is missing")
	case name == "users":
		return answer(200, `{"perms":[],"files":[],"dirs":[{"href":"`+user+`/","sz":0,"ts":0,"perms":"r"}]}`)
	case first == "vague":
		return answer(404, "# acct: "+user+"\n404 not found  ┐( ´ -`)┌   (or maybe you don't have access -- try a password)\n")
	case first == "admin" || first == "users" && !own:
		return answer(403, "# acct: "+user+"\n403 forbiddena ~┻━┻   (you'll have to log in)\n")
	}
	entries, err := os.ReadDir(filepath.Join(c.shares, name))
	if err != nil {
		return answer(404, "# acct: "+user+"\n404 not found  ┐( ´ -`)┌\n")
	}
	type item map[string]any
	listing := map[string]any{"perms": []string{"read"}, "dirs": []item{}, "files": []item{}}
	if own {
		listing["perms"] = []string{"read", "write", "dot"}
	}
	for _, found := range entries {
		info, _ := found.Info()
		if name == "" && (found.Name() == "admin" || found.Name() == "users") || !own && strings.HasPrefix(found.Name(), ".") {
			continue
		}
		kind, suffix := "files", ""
		if found.IsDir() {
			kind, suffix = "dirs", "/"
		}
		listing[kind] = append(listing[kind].([]item), item{"href": url.PathEscape(found.Name()) + suffix, "sz": info.Size(), "ts": info.ModTime().Unix()})
	}
	body, _ := json.Marshal(listing)
	return answer(200, string(body))
}

type nas struct {
	t       *testing.T
	root    string
	handler http.Handler
}

// newNAS has the snapshots "old" and "new" of one volume.
func newNAS(t *testing.T) nas {
	root := t.TempDir()
	run := func(argv ...string) (storage.Result, error) {
		if argv[len(argv)-1] != "tank/nas" {
			t.Errorf("asked %q", argv)
		}
		return storage.Result{Stdout: "1700000300\ttank/nas@nas-v2-restic-1700000300-1\n1700000200\ttank/nas@new\n1700000200\ttank/nas@old\n"}, nil
	}
	s := &server{
		shares: filepath.Join(root, "shares"), copyparty: &http.Client{Transport: copyparty{filepath.Join(root, "shares")}},
		backend: storage.Open(storageplanrule.ZFS, run), log: log.New(t.Output(), "", 0),
		mounts: func() []backupstatus.Mount {
			return []backupstatus.Mount{{Point: root, Filesystem: "zfs", Source: "tank/nas"}}
		},
	}
	n := nas{t, root, s.handler()}
	for i, at := range []string{"old", "new", ""} {
		for name, content := range map[string]string{
			"docs/same.txt": "same", "docs/changed.txt": strings.Repeat("v", i+1), "docs/.hidden": "x",
			"admin/secret": "x", "users/bob/secret": "x", "users/alice/mine.txt": "mine", "users/alice/.config": "dot",
		} {
			n.write(at, name, content)
		}
	}
	n.write("old", "docs/gone.txt", "gone")
	n.write("old", "deleted/deep/a b&c.txt", "deep")
	n.write("old", "deleted/.dot", "x")
	n.write("old", "vague/file", "x")
	n.write("old", "s/key/file", "x")
	n.link("old", "docs/link.txt", "../admin/secret")
	n.link("old", "docs/linked", "../admin")
	return n
}

func (n nas) place(at, name string) string {
	if at != "" {
		return filepath.Join(n.root, ".zfs/snapshot", at, "shares", name)
	}
	return filepath.Join(n.root, "shares", name)
}

func (n nas) write(at, name, content string) {
	n.t.Helper()
	place := n.place(at, name)
	if err := os.MkdirAll(filepath.Dir(place), 0o755); err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(place, []byte(content), 0o600); err != nil {
		n.t.Fatal(err)
	}
	if err := os.Chtimes(place, time.Time{}, time.Unix(1600000000, 0)); err != nil {
		n.t.Fatal(err)
	}
}

func (n nas) link(at, name, to string) {
	if err := os.Symlink(to, n.place(at, name)); err != nil {
		n.t.Fatal(err)
	}
}

func (n nas) get(user, page, name, at string) (int, string) {
	request := httptest.NewRequest(http.MethodGet, link(page, target{path: name, snapshot: at}), nil)
	request.Header.Set("X-Forwarded-For", "192.0.2.7")
	if user != "" {
		request.Header.Set("Remote-User", user)
	}
	response := httptest.NewRecorder()
	n.handler.ServeHTTP(response, request)
	return response.Code, response.Body.String()
}

func (n nas) contains(body string, wanted, unwanted []string) {
	n.t.Helper()
	for _, text := range wanted {
		if !strings.Contains(body, text) {
			n.t.Errorf("%q is missing in %s", text, body)
		}
	}
	for _, text := range unwanted {
		if strings.Contains(body, text) {
			n.t.Errorf("%q is shown in %s", text, body)
		}
	}
}

func TestPagesShowOnlyWhatTheUserMayReadNow(t *testing.T) {
	n := newNAS(t)
	_, body := n.get("alice", "", "", "")
	n.contains(body, []string{"at=new", "at=old", " · new</a>", " · old</a>"}, []string{"restic"})
	_, body = n.get("alice", "", "", "old")
	n.contains(body, []string{">docs/<", ">deleted/<", ">users/<"}, []string{"admin", "ZIP"})
	_, body = n.get("alice", "", "users", "old")
	n.contains(body, []string{">alice/<"}, []string{"bob"})
	_, body = n.get("alice", "", "docs", "old")
	n.contains(body, []string{"gone.txt", ">deleted<", "same.txt", ">changed<", "ZIP"}, []string{".hidden", "link.txt", "linked"})
	_, body = n.get("alice", "", "users/alice", "old")
	n.contains(body, []string{"mine.txt", ".config"}, nil)
	_, body = n.get("alice", "", "deleted", "old")
	n.contains(body, []string{">deep/<"}, []string{".dot"})
	_, body = n.get("alice", "file", "docs/changed.txt", "")
	n.contains(body, []string{"at=new", "at=old", " · new</a>", " · old</a>"}, nil)
	_, body = n.get("alice", "file", "docs/same.txt", "")
	n.contains(body, []string{"at=new", ">same<"}, []string{"at=old"})
}

func TestRefusals(t *testing.T) {
	n := newNAS(t)
	if status, _ := n.get("", "", "", ""); status != http.StatusForbidden {
		t.Errorf("without a user: %d", status)
	}
	for _, request := range [][3]string{
		{"", "admin", "old"},
		{"", "users/bob", "old"},
		{"", "vague", "old"},
		{"", "s/key", "old"},
		{"", "docs", "nas-v2-restic-1700000300-1"},
		{"", "docs", "../../shares"},
		{"", "docs", "never"},
		{"", "docs/linked", "old"},
		{"file", "admin/secret", ""},
		{"file", "docs/.hidden", ""},
		{"file", "docs/never", ""},
		{"file", "docs/link.txt", ""},
		{"download", "admin/secret", "old"},
		{"download", "docs/../admin/secret", "old"},
		{"download", "users/bob/secret", "old"},
		{"download", "docs/.hidden", "old"},
		{"download", "docs/link.txt", "old"},
		{"download", "docs/linked/secret", "old"},
		{"download", "docs", "old"},
		{"download", "docs/gone.txt", ""},
		{"zip", "", "old"},
		{"zip", "users", "old"},
		{"zip", "users/bob", "old"},
		{"zip", "docs/gone.txt", "old"},
	} {
		if status, body := n.get("alice", request[0], request[1], request[2]); status != http.StatusNotFound || strings.Contains(body, "secret") {
			t.Errorf("%q: %d %s", request, status, body)
		}
	}
}

func TestDownloads(t *testing.T) {
	n := newNAS(t)
	for name, content := range map[string]string{"docs/gone.txt": "gone", "deleted/deep/a b&c.txt": "deep", "docs/changed.txt": "v"} {
		if status, body := n.get("alice", "download", name, "old"); status != http.StatusOK || body != content {
			t.Errorf("%s: %d %q", name, status, body)
		}
	}
	for folder, want := range map[string][]string{
		"docs":        {"docs/changed.txt=v", "docs/gone.txt=gone", "docs/same.txt=same"},
		"deleted":     {"deleted/deep/a b&c.txt=deep"},
		"users/alice": {"alice/.config=dot", "alice/mine.txt=mine"},
	} {
		_, body := n.get("alice", "zip", folder, "old")
		archive, err := zip.NewReader(bytes.NewReader([]byte(body)), int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, file := range archive.File {
			content, err := file.Open()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(content)
			if err != nil {
				t.Fatal(err)
			}
			found = append(found, fmt.Sprintf("%s=%s", file.Name, raw))
		}
		slices.Sort(found)
		if !slices.Equal(found, want) {
			t.Errorf("%s: %q", folder, found)
		}
	}
}

func TestBtrfsOldVersionsReadsSnapshotsDirectly(t *testing.T) {
	root := t.TempDir()
	shares := filepath.Join(root, "shares")
	for _, p := range []struct{ dir, file, body string }{
		{filepath.Join(shares, "docs"), "note.txt", "current"},
		{filepath.Join(root, ".snapshots", "autosnap_2026-06-15_12:00:00_hourly", "shares", "docs"), "note.txt", "older"},
		{filepath.Join(root, ".snapshots", "nas-v2-restic-1700000300-1", "shares", "docs"), "note.txt", "backup-temp"},
	} {
		if err := os.MkdirAll(p.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p.dir, p.file), []byte(p.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &server{
		shares:    shares,
		copyparty: &http.Client{Transport: copyparty{shares}},
		backend: storage.Open(storageplanrule.Btrfs, func(argv ...string) (storage.Result, error) {
			t.Fatalf("unprivileged Btrfs oldversions must not invoke subprocess %q", argv)
			return storage.Result{}, nil
		}),
		log: log.New(t.Output(), "", 0),
		mounts: func() []backupstatus.Mount {
			return []backupstatus.Mount{{Root: "/nas", Point: root, Filesystem: "btrfs", Source: "/dev/mapper/nas-tank-1111"}}
		},
	}
	n := nas{t: t, root: root, handler: s.handler()}
	status, body := n.get("alice", "download", "docs/note.txt", "autosnap_2026-06-15_12:00:00_hourly")
	if status != http.StatusOK || body != "older" {
		t.Fatalf("btrfs download: %d %q", status, body)
	}
	if status, _ := n.get("alice", "download", "docs/note.txt", "nas-v2-restic-1700000300-1"); status != http.StatusNotFound {
		t.Fatalf("backup snapshot leaked on Btrfs: status %d", status)
	}
}

func TestVersionsRequiresOneRemoteUser(t *testing.T) {
	n := newNAS(t)
	request := httptest.NewRequest("GET", "/versions/", nil)
	request.Header.Add("Remote-User", "alice")
	request.Header.Add("Remote-User", "bob")
	reply := httptest.NewRecorder()
	n.handler.ServeHTTP(reply, request)
	if reply.Code != http.StatusForbidden {
		t.Fatalf("got %d", reply.Code)
	}
}

func TestZipBoundsTheSnapshotWalk(t *testing.T) {
	n := newNAS(t)
	past := history{backend: storage.Open(storageplanrule.ZFS, nil), mount: n.root, place: "shares/docs"}
	now := folder{disk: n.place("", "docs"), entries: map[string]entry{"same.txt": {}}}
	request := httptest.NewRequest("GET", "/versions/zip", nil)
	var s server
	for _, test := range []struct {
		depth     int
		remaining zipBudget
		want      string
	}{
		{maxZipDepth + 1, zipBudget{100, 100}, "levels of folders"},
		{0, zipBudget{0, 100}, "too many entries"},
		{0, zipBudget{100, 0}, "too many bytes"},
	} {
		archive := zip.NewWriter(io.Discard)
		err := s.pack(request, archive, past, target{path: "docs", snapshot: "old"}, "", now, test.depth, &test.remaining)
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("pack: %v, want %q", err, test.want)
		}
	}
}

type blockingListing struct {
	started chan<- struct{}
	release <-chan struct{}
}

func (listing blockingListing) RoundTrip(r *http.Request) (*http.Response, error) {
	listing.started <- struct{}{}
	<-listing.release
	return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

func TestTransfersShareSlotsWithoutBlockingBrowsing(t *testing.T) {
	started, release := make(chan struct{}, maxTransfers+1), make(chan struct{})
	s := server{shares: t.TempDir(), copyparty: &http.Client{Transport: blockingListing{started, release}}}
	handler := s.handler()
	var transfers sync.WaitGroup
	defer func() {
		close(release)
		transfers.Wait()
	}()
	request := func(path, user string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if user != "" {
			r.Header.Set("Remote-User", user)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	start := func(user string) {
		transfers.Go(func() { request("/versions/zip?path=docs", user) })
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("the archive request did not reach CopyParty")
		}
	}
	for range maxTransfersPerUser {
		start("alice")
	}
	if code := request("/versions/download?path=docs/file", "alice"); code != http.StatusServiceUnavailable {
		t.Errorf("download at user capacity: %d", code)
	}
	for i := range maxTransfers - maxTransfersPerUser {
		start(strconv.Itoa(i))
	}
	if code := request("/versions/download?path=docs/file", "someone-else"); code != http.StatusServiceUnavailable {
		t.Errorf("download at capacity: %d", code)
	}
	if code := request("/versions/", ""); code != http.StatusForbidden {
		t.Errorf("browse at capacity: %d", code)
	}
	if code := request("/versions/style.css", ""); code != http.StatusOK {
		t.Errorf("stylesheet at capacity: %d", code)
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func TestTransferWriteDeadlineAdvancesWithProgress(t *testing.T) {
	clock := time.Unix(100, 0)
	recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	writer := transferWriter{recorder, http.NewResponseController(recorder), func() time.Time { return clock }}
	for _, part := range []string{"one", "two"} {
		if _, err := writer.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
		if got := recorder.deadlines[len(recorder.deadlines)-1]; got != clock.Add(transferWriteIdle) {
			t.Errorf("deadline = %v", got)
		}
		clock = clock.Add(transferWriteIdle / 2)
	}
	if got := recorder.Body.String(); got != "onetwo" {
		t.Errorf("sent %q", got)
	}
}
