// Package oldversions is a page on which a user finds older versions of their
// files in the snapshots, and downloads them. It changes nothing.
//
// CopyParty decides who sees what: before the page shows a folder of a
// snapshot, it asks CopyParty whether this user may read that folder now.
package oldversions

import (
	"archive/zip"
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const base = "/versions/"

//go:embed page.html style.css
var assets embed.FS

var page = template.Must(template.New("").Funcs(template.FuncMap{"date": date, "size": size}).ParseFS(assets, "page.html"))

type server struct {
	shares    string // the share tree
	copyparty *http.Client
	backend   storage.Backend
	mounts    func() []backupstatus.Mount
	log       *log.Logger
}

// Main serves the page on a Unix socket until the process gets a signal.
func Main(arguments []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-old-versions", flag.ContinueOnError)
	flags.SetOutput(stderr)
	socket := flags.String("socket", "", "Unix socket of this page")
	copyparty := flags.String("copyparty", "", "Unix socket of CopyParty")
	shares := flags.String("shares", "", "share tree")
	if err := flags.Parse(arguments); err != nil {
		return 2
	}
	if *socket == "" || *copyparty == "" || *shares == "" || flags.NArg() != 0 {
		flags.Usage()
		return 2
	}
	listener, err := net.Listen("unix", *socket)
	if err != nil {
		fmt.Fprintf(stderr, "nas-old-versions: %v\n", err)
		return 1
	}
	s := &server{
		shares:    *shares,
		copyparty: copypartyClient(*copyparty),
		backend:   storage.Open(storageplanrule.ZFS, runTool),
		mounts:    func() []backupstatus.Mount { return backupstatus.ReadMountinfo(backupstatus.DefaultMountinfoPath) },
		log:       log.New(stderr, "nas-old-versions: ", 0),
	}
	// A download may take as long as it needs.
	web := &http.Server{Handler: s.handler(), ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute, ErrorLog: s.log}
	fmt.Fprintf(stderr, "nas-old-versions: %v\n", web.Serve(listener))
	return 1
}

func copypartyClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", socket)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func runTool(argv ...string) (storage.Result, error) {
	result, err := nascommon.RunCommand(argv, nascommon.RunOptions{HasInput: true, ShowErrors: true, Timeout: 30 * time.Second, MaxOutputBytes: 16 << 20})
	return storage.Result{Code: result.ReturnCode, Stdout: result.Stdout, Stderr: result.Stderr}, err
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"{$}", s.answer(s.browse))
	mux.HandleFunc("GET "+base+"file", s.answer(s.fileHistory))
	mux.HandleFunc("GET "+base+"download", s.answer(s.download))
	mux.HandleFunc("GET "+base+"zip", s.answer(s.zip))
	mux.HandleFunc("GET "+base+"style.css", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFileFS(w, r, assets, "style.css")
	})
	mux.Handle("GET "+strings.TrimSuffix(base, "/"), http.RedirectHandler(base, http.StatusPermanentRedirect))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Cache-Control", "no-store")
		header.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		header.Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// target is what the address of a page names.
type target struct {
	path     string // below the share tree
	snapshot string // empty while the user has not chosen a time
}

type view struct {
	Kind       string // error, times, folder or file
	Title      string
	Error      string
	Parents    []crumb
	Times      []crumb
	Taken      string
	Rows       []row
	OtherTimes string
	Zip        string // empty for a folder that cannot be downloaded as a whole
}

type crumb struct{ Name, Link string }

type row struct {
	Name, Link, Versions, State string
	Folder                      bool
	Size                        int64
	Modified                    time.Time
}

func (s *server) answer(handle func(http.ResponseWriter, *http.Request, target) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Remote-User") == "" {
			http.Error(w, "sign in first", http.StatusForbidden)
			return
		}
		name, err := cleanPath(r.URL.Query().Get("path"))
		if err == nil {
			err = handle(w, r, target{path: name, snapshot: r.URL.Query().Get("at")})
		}
		if err == nil {
			return
		}
		status, text := http.StatusNotFound, "This folder or file does not exist at this time, or you may not see it."
		if !errors.Is(err, errHidden) {
			s.log.Print(err)
			status, text = http.StatusBadGateway, "The older versions are not available now. Try again later, or ask the administrator."
		}
		s.show(w, status, view{Kind: "error", Title: "Previous versions", Error: text, Parents: parents(target{})})
	}
}

func (s *server) show(w http.ResponseWriter, status int, v view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := page.ExecuteTemplate(w, "page.html", v); err != nil {
		s.log.Print(err)
	}
}

// browse lists the times for a folder, or the folder at one of them.
func (s *server) browse(w http.ResponseWriter, r *http.Request, t target) error {
	now, err := s.folder(r, t.path)
	if err != nil {
		return err
	}
	past, err := s.history(t.path)
	if err != nil {
		return err
	}
	v := view{Title: "Previous versions", Parents: parents(t)}
	if t.snapshot == "" {
		v.Kind = "times"
		for _, snapshot := range past.snapshots {
			v.Times = append(v.Times, crumb{snapshotLabel(snapshot), link("", target{path: t.path, snapshot: snapshot.Name})})
		}
		s.show(w, http.StatusOK, v)
		return nil
	}
	snapshot, err := past.find(t.snapshot)
	if err != nil {
		return err
	}
	if t.path == "" {
		// The root does not list this folder, because it holds the folders of all
		// users. It contains the one of this user.
		if _, err := s.folder(r, "users"); err == nil {
			now.entries["users"] = entry{}
		}
	}
	rows, err := past.list(t, now)
	if err != nil {
		return err
	}
	v.Kind, v.Taken, v.Rows, v.OtherTimes = "folder", snapshotLabel(snapshot), rows, link("", target{path: t.path})
	if t.path != "" && !now.listedOnly {
		v.Zip = link("zip", t)
	}
	s.show(w, http.StatusOK, v)
	return nil
}

// list compares a folder in a snapshot with the folder as it is now.
func (h history) list(t target, now folder) ([]row, error) {
	disk, info, err := h.open(t.snapshot, "")
	if err != nil || !info.IsDir() {
		return nil, errHidden
	}
	entries, err := os.ReadDir(disk)
	if err != nil {
		return nil, err
	}
	var folders, files []row
	for _, found := range entries {
		info, err := found.Info()
		if err != nil {
			return nil, err
		}
		if !now.shows(found.Name()) || !info.IsDir() && !info.Mode().IsRegular() {
			continue
		}
		child := target{path: path.Join(t.path, found.Name()), snapshot: t.snapshot}
		line := row{Name: found.Name(), Folder: info.IsDir(), Size: info.Size(), Modified: info.ModTime()}
		if _, exists := now.entries[found.Name()]; !exists {
			line.State = "deleted"
		}
		if info.IsDir() {
			line.Link = link("", child)
			folders = append(folders, line)
			continue
		}
		if line.State == "" && !now.has(line.Name, line.Size, line.Modified) {
			line.State = "changed"
		}
		line.Link, line.Versions = link("download", child), link("file", target{path: child.path})
		files = append(files, line)
	}
	return append(folders, files...), nil
}

// file checks the right to a file through its folder.
func (s *server) file(r *http.Request, t target) (folder, history, error) {
	now, err := s.folder(r, parent(t.path))
	if err != nil {
		return now, history{}, err
	}
	if t.path == "" || !now.shows(path.Base(t.path)) {
		return now, history{}, errHidden
	}
	past, err := s.history(t.path)
	return now, past, err
}

func (s *server) fileHistory(w http.ResponseWriter, r *http.Request, t target) error {
	now, past, err := s.file(r, t)
	if err != nil {
		return err
	}
	name := path.Base(t.path)
	v := view{Kind: "file", Title: name, Parents: parents(target{path: parent(t.path)})}
	for _, version := range past.versions() {
		line := row{
			Name: snapshotLabel(version.snapshot),
			Link: link("download", target{path: t.path, snapshot: version.snapshot.Name}),
			Size: version.size, Modified: version.modified,
		}
		if now.has(name, line.Size, line.Modified) {
			line.State = "same"
		}
		v.Rows = append(v.Rows, line)
	}
	if len(v.Rows) == 0 {
		return errHidden
	}
	s.show(w, http.StatusOK, v)
	return nil
}

func (s *server) download(w http.ResponseWriter, r *http.Request, t target) error {
	_, past, err := s.file(r, t)
	if err != nil {
		return err
	}
	if _, err := past.find(t.snapshot); err != nil {
		return err
	}
	disk, info, err := past.open(t.snapshot, "")
	if err != nil || info.IsDir() {
		return errHidden
	}
	content, err := os.Open(disk) // #nosec G304 G703 -- a checked path in a snapshot
	if err != nil {
		return err
	}
	defer content.Close()
	attach(w, path.Base(t.path), "application/octet-stream")
	http.ServeContent(w, r, "", info.ModTime(), content)
	return nil
}

func attach(w http.ResponseWriter, name, kind string) {
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
}

// zip sends a folder as it was. It asks CopyParty about each folder in it.
func (s *server) zip(w http.ResponseWriter, r *http.Request, t target) error {
	now, err := s.folder(r, t.path)
	if err != nil {
		return err
	}
	past, err := s.history(t.path)
	if err != nil {
		return err
	}
	if _, err := past.find(t.snapshot); err != nil {
		return err
	}
	if _, info, err := past.open(t.snapshot, ""); err != nil || !info.IsDir() || t.path == "" || now.listedOnly {
		return errHidden
	}
	attach(w, path.Base(t.path)+".zip", "application/zip")
	archive := zip.NewWriter(w)
	if err := errors.Join(s.pack(r, archive, past, t, ""), archive.Close()); err != nil {
		s.log.Print(err)
		// The client must not take a part for the whole.
		panic(http.ErrAbortHandler)
	}
	return nil
}

func (s *server) pack(r *http.Request, archive *zip.Writer, past history, t target, below string) error {
	now, err := s.folder(r, path.Join(t.path, below))
	if errors.Is(err, errHidden) {
		return nil
	}
	if err != nil {
		return err
	}
	disk, _, err := past.open(t.snapshot, below)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(disk)
	if err != nil {
		return err
	}
	for _, found := range entries {
		info, err := found.Info()
		if err != nil {
			return err
		}
		if !now.shows(found.Name()) {
			continue
		}
		name := path.Join(below, found.Name())
		if info.IsDir() {
			if err := s.pack(r, archive, past, t, name); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := add(archive, filepath.Join(disk, found.Name()), path.Join(path.Base(t.path), name), info.ModTime()); err != nil {
			return err
		}
	}
	return nil
}

func add(archive *zip.Writer, disk, name string, modified time.Time) error {
	content, err := os.Open(disk) // #nosec G304 G703 -- a checked path in a snapshot
	if err != nil {
		return err
	}
	defer content.Close()
	// Most large files are compressed already.
	output, err := archive.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store, Modified: modified})
	if err != nil {
		return err
	}
	_, err = io.Copy(output, content)
	return err
}

func parent(name string) string {
	return strings.TrimPrefix(path.Dir("/"+name), "/")
}

func parents(t target) []crumb {
	found := []crumb{{"Shares", link("", target{snapshot: t.snapshot})}}
	for i, part := range strings.Split(t.path, "/") {
		if part != "" {
			above := strings.Join(strings.Split(t.path, "/")[:i+1], "/")
			found = append(found, crumb{part, link("", target{path: above, snapshot: t.snapshot})})
		}
	}
	return found
}

func link(page string, t target) string {
	query := url.Values{}
	if t.path != "" {
		query.Set("path", t.path)
	}
	if t.snapshot != "" {
		query.Set("at", t.snapshot)
	}
	address := url.URL{Path: base + page, RawQuery: query.Encode()}
	return address.String()
}

func snapshotLabel(snapshot storage.Snapshot) string {
	return date(snapshot.Created) + " · " + snapshot.Name
}

func date(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

func size(bytes int64) string {
	value, unit := float64(bytes), 0
	for value >= 1024 && unit < 5 {
		value, unit = value/1024, unit+1
	}
	if unit == 0 {
		return fmt.Sprintf("%d B", bytes)
	}
	return fmt.Sprintf("%.1f %ciB", value, "KMGTP"[unit-1])
}
