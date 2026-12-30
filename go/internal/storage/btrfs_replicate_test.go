package storage

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// replication is a pool with two child subvolumes whose streams go nowhere.
type replication struct {
	*progs
	mnt  string
	now  time.Time
	pipe func(send, receive []string) error
	// targetMount is the filesystem and the source of every local target.
	targetMount string
	btrfs
}

func newReplication(t *testing.T) *replication {
	t.Helper()
	r := &replication{mnt: t.TempDir(), targetMount: "btrfs /dev/sdx1", now: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)}
	if err := os.MkdirAll(filepath.Join(r.mnt, "apps/photos/db/pg"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.progs = newProgs(r.mnt, listFromNas)
	delete(r.answers, "btrfs subvolume show "+r.mnt)
	r.do = func(argv []string) (Result, error) {
		last := argv[len(argv)-1]
		switch strings.Join(argv[:min(3, len(argv))], " ") {
		case "btrfs subvolume create", "btrfs subvolume snapshot":
			if _, err := os.Stat(last); err == nil {
				return Result{Code: 1, Stderr: "ERROR: target path already exists: " + last}, nil
			}
			return Result{}, os.MkdirAll(last, 0o755)
		case "btrfs subvolume delete":
			return Result{}, os.RemoveAll(last)
		case "btrfs subvolume show":
			// A snapshot has its name as UUID, and a copy the one that it came from.
			received := "-"
			if strings.HasPrefix(last, r.mnt+"/") {
				return Result{Stdout: "\tUUID: \t\t\t" + filepath.Base(last) + "\n\tReceived UUID: \t\t-\n"}, nil
			}
			if raw, err := os.ReadFile(filepath.Join(last, "received")); err == nil {
				received = string(raw)
			} else if _, err := os.Stat(last); err != nil {
				return Result{Code: 1, Stderr: "ERROR: cannot find real path for '" + last + "'"}, nil
			}
			return Result{Stdout: "\tUUID: \t\t\tde037f7b\n\tReceived UUID: \t\t" + received + "\n"}, nil
		}
		if strings.HasPrefix(strings.Join(argv, " "), "findmnt -n -r -o FSTYPE,SOURCE --target") {
			return Result{Stdout: r.targetMount + "\n"}, nil
		}
		return Result{}, nil
	}
	r.btrfs = r.open(Programs{
		Now:        func() time.Time { return r.now },
		StreamPipe: func(send, receive []string) error { return r.pipe(send, receive) },
	})
	return r
}

// receive puts what is sent into the local directory, like btrfs receive.
func receive(send, receive []string) error {
	name := filepath.Base(send[len(send)-1])
	place := filepath.Join(receive[len(receive)-1], name)
	return errors.Join(os.Mkdir(place, 0o755), os.WriteFile(filepath.Join(place, "received"), []byte(name), 0o600))
}

// interrupted leaves what btrfs receive leaves without the end of the stream.
func interrupted(send, receive []string) error {
	place := filepath.Join(receive[len(receive)-1], filepath.Base(send[len(send)-1]))
	return errors.Join(os.Mkdir(place, 0o755), errors.New("unexpected EOF in stream"))
}

func names(t *testing.T, directory, prefix string) []string {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	found := []string{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), prefix) {
			found = append(found, entry.Name())
		}
	}
	return found
}

func TestReplicateCopiesEverySubvolume(t *testing.T) {
	r, first, second := newReplication(t), t.TempDir(), t.TempDir()
	parents := []string{}
	r.pipe = func(send, to []string) error {
		if at := slices.Index(send, "-p"); at >= 0 {
			parents = append(parents, filepath.Base(send[at+1]))
		}
		return receive(send, to)
	}
	places := map[string]string{"": "", "apps/photos": "children/apps/photos", "apps/photos/db/pg": "children/apps/photos/db/pg"}
	check := func(target string, copies int) {
		t.Helper()
		for source, place := range places {
			if got := names(t, filepath.Join(target, place), "sync-"); len(got) != copies {
				t.Fatalf("%s has %q of %q", target, got, source)
			}
		}
	}
	if err := r.Replicate("tank/nas", first); err != nil {
		t.Fatal(err)
	}
	check(first, 1)
	base := names(t, filepath.Join(r.mnt, ".snapshots"), "sync-")
	if len(parents) != 0 || len(base) != 1 {
		t.Fatalf("the first copy used %q and left %q", parents, base)
	}

	// Another target starts anew, also in the same second, and does not take
	// the base of the first one away.
	r.now = r.now.Add(time.Nanosecond)
	if err := r.Replicate("tank/nas", second); err != nil {
		t.Fatal(err)
	}
	check(second, 1)
	if got := names(t, filepath.Join(r.mnt, ".snapshots"), "sync-"); len(parents) != 0 || len(got) != 2 || !slices.Contains(got, base[0]) {
		t.Fatalf("the second target used %q and left %q", parents, got)
	}

	r.now = r.now.Add(time.Nanosecond)
	if err := r.Replicate("tank/nas", first); err != nil {
		t.Fatal(err)
	}
	check(first, 2)
	if len(parents) != len(places) || !slices.Contains(parents, base[0]) {
		t.Fatalf("the next copy to the first target used %q, not %q", parents, base)
	}
	for source := range places {
		if got := names(t, filepath.Join(r.mnt, source, ".snapshots"), "sync-"); len(got) != 2 || slices.Contains(got, base[0]) {
			t.Fatalf("%q keeps %q", source, got)
		}
	}
}

func TestReplicateFailsWhenASubvolumeIsMissing(t *testing.T) {
	r, target := newReplication(t), t.TempDir()
	r.pipe = func(send, to []string) error {
		if strings.HasSuffix(to[len(to)-1], "children/apps/photos") {
			return errors.New("btrfs receive failed")
		}
		return receive(send, to)
	}
	err := r.Replicate("tank/nas", target)
	if err == nil || !strings.Contains(err.Error(), "tank/nas/apps/photos was not copied") {
		t.Fatalf("Replicate = %v", err)
	}
	// The failed one is no base for the next copy; the others are.
	if left := names(t, filepath.Join(r.mnt, "apps/photos/.snapshots"), "sync-"); len(left) != 0 {
		t.Errorf("the failed copy left %q", left)
	}
	if got := names(t, filepath.Join(target, "children/apps/photos/db/pg"), "sync-"); len(got) != 1 {
		t.Errorf("the copy after the failed one is %q", got)
	}

	r = newReplication(t)
	r.answers["btrfs subvolume list"] = Result{Code: 1, Stderr: "ERROR: can't perform the search"}
	r.pipe = receive
	if err := r.Replicate("tank/nas", t.TempDir()); err == nil {
		t.Error("a copy without the list of subvolumes succeeded")
	}

	r = newReplication(t)
	r.pipe = func(_, _ []string) error { return errors.New("no route to host") }
	if err := r.Replicate("tank/nas", t.TempDir()); err == nil {
		t.Error("a copy without a connection succeeded")
	}
	for _, source := range []string{"", "apps/photos", "apps/photos/db/pg"} {
		if left := names(t, filepath.Join(r.mnt, source, ".snapshots"), "sync-"); len(left) != 0 {
			t.Errorf("%q keeps %q", source, left)
		}
	}
}

func TestReplicateQuotesForTheRemoteShell(t *testing.T) {
	r := newReplication(t)
	r.answers["btrfs subvolume list"] = Result{Stdout: "ID 256 gen 10 top level 5 path nas\nID 258 gen 11 top level 256 path it's; reboot\n"}
	if err := os.Mkdir(filepath.Join(r.mnt, "it's; reboot"), 0o755); err != nil {
		t.Fatal(err)
	}
	var received []string
	r.pipe = func(_, to []string) error {
		received = append(received, strings.Join(to, " "))
		return nil
	}
	if err := r.Replicate("tank/nas", "backup@host:/srv/replicas"); err != nil {
		t.Fatal(err)
	}
	child := `'/srv/replicas/children/it'\''s; reboot'`
	if want := []string{"ssh -- backup@host btrfs receive -- '/srv/replicas'", "ssh -- backup@host btrfs receive -- " + child}; !slices.Equal(received, want) {
		t.Errorf("received by %q", received)
	}
	for _, want := range []string{"ssh -- backup@host ls -1 -- '/srv/replicas'", "ssh -- backup@host mkdir -p -- " + child + " && ls -1 -- " + child} {
		if !slices.Contains(r.calls, want) {
			t.Errorf("missing %q in %q", want, r.calls)
		}
	}
	r.now = r.now.Add(time.Nanosecond)
	r.answers["ssh"] = Result{Code: 255, Stderr: "Connection refused"}
	if err := r.Replicate("tank/nas", "backup@host:/srv/replicas"); err == nil || !strings.Contains(err.Error(), "Connection refused") {
		t.Errorf("without a connection: %v", err)
	}
}

func TestReplicateRefusesATargetThatIsNoPlace(t *testing.T) {
	r := newReplication(t)
	r.pipe = receive
	for _, bad := range []string{
		"", "-flag", "tank/replicas", r.mnt, filepath.Join(r.mnt, "sub"), "relative/path", "-host:/dir", "host:rel", ":/dir",
		"host:/a b", "host:/a;reboot", "host:/$(reboot)", "host:/`reboot`", "host:/a'b", "host:/a|b", "host:/a&b", "host:/a>b", "host:/a\nb",
		"host:/srv/../etc", "ho;st:/dir", "$(reboot):/dir", "a b:/dir", "/srv/../tank", "/srv/*",
	} {
		if err := r.Replicate("tank/nas", bad); err == nil {
			t.Errorf("Replicate accepted %q", bad)
		}
	}
	if slices.ContainsFunc(r.calls, func(call string) bool { return strings.HasPrefix(call, "ssh") || strings.Contains(call, "snapshot") }) {
		t.Errorf("a refused target was used: %q", r.calls)
	}
}

func TestAnIncompleteCopyIsNoBase(t *testing.T) {
	r, target := newReplication(t), t.TempDir()
	r.answers["btrfs subvolume list"] = Result{Stdout: "ID 256 gen 10 top level 5 path nas\n"}
	base := []string{}
	r.pipe = func(send, to []string) error {
		base = append(base, "")
		if at := slices.Index(send, "-p"); at >= 0 {
			base[len(base)-1] = filepath.Base(send[at+1])
		}
		return receive(send, to)
	}
	run := func() string {
		t.Helper()
		r.now = r.now.Add(time.Second)
		if err := r.Replicate("tank/nas", target); err != nil {
			t.Fatal(err)
		}
		found := names(t, target, "sync-")
		return found[len(found)-1]
	}
	first := run()

	// The NAS lost its power during a copy: both sides keep the new name.
	broken := strings.Replace(first, "20260615T120001", "20260615T120002", 1)
	for _, place := range []string{filepath.Join(r.mnt, ".snapshots", broken), filepath.Join(target, broken)} {
		if err := os.Mkdir(place, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.now = r.now.Add(time.Second)
	third := run()
	if base[1] != first {
		t.Fatalf("the copy after a power loss used %q, not %q", base[1], first)
	}
	if left := names(t, filepath.Join(r.mnt, ".snapshots"), "sync-"); !slices.Equal(left, []string{third}) {
		t.Fatalf("the NAS keeps %q", left)
	}

	// Without any complete base the copy holds all data.
	if err := os.WriteFile(filepath.Join(target, third, "received"), []byte("-"), 0o600); err != nil {
		t.Fatal(err)
	}
	run()
	if base[2] != "" {
		t.Fatalf("an incomplete copy was the base %q", base[2])
	}

	// A copy of another snapshot with this name is no base either.
	last := names(t, filepath.Join(r.mnt, ".snapshots"), "sync-")[0]
	if err := os.WriteFile(filepath.Join(target, last, "received"), []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	run()
	if base[3] != "" {
		t.Fatalf("a foreign copy was the base %q", base[3])
	}

	// A run that fails removes what it left on the target.
	before := names(t, target, "sync-")
	r.pipe, r.now = interrupted, r.now.Add(time.Second)
	if err := r.Replicate("tank/nas", target); err == nil {
		t.Fatal("an interrupted copy succeeded")
	}
	if after := names(t, target, "sync-"); !slices.Equal(after, before) {
		t.Fatalf("the target holds %q, before %q", after, before)
	}
}

func TestReplicateFindsThePoolBehindAnotherPath(t *testing.T) {
	r := newReplication(t)
	r.pipe = receive
	elsewhere, link := t.TempDir(), filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Join(r.mnt, "apps"), link); err != nil {
		t.Fatal(err)
	}
	// Another mount can show the other disk of the same pool.
	for _, source := range []string{"btrfs /dev/vda[/replicas]", "btrfs /dev/vdb"} {
		r.targetMount = source
		for name, target := range map[string]string{"link": link, "other mount": elsewhere} {
			if err := r.Replicate("tank/nas", target); err == nil || !strings.Contains(err.Error(), "in the pool tank") {
				t.Errorf("%s on %s: %v", name, source, err)
			}
		}
	}
	// A link into the storage of the NAS is refused also when another disk is there.
	r.targetMount = "btrfs /dev/sdx1"
	if err := r.Replicate("tank/nas", link); err == nil || !strings.Contains(err.Error(), "inside the pool mount") {
		t.Errorf("a link into the storage: %v", err)
	}
	r.targetMount = "ext4 /dev/sda2"
	if err := r.Replicate("tank/nas", elsewhere); err == nil || !strings.Contains(err.Error(), "ext4") {
		t.Errorf("a disk that is not mounted: %v", err)
	}
	if err := r.Replicate("tank/nas", filepath.Join(elsewhere, "missing")); err == nil || !strings.Contains(err.Error(), "must exist") {
		t.Errorf("a missing directory: %v", err)
	}
	if slices.ContainsFunc(r.calls, func(call string) bool { return strings.Contains(call, "subvolume snapshot") }) {
		t.Errorf("a refused target got a snapshot: %q", r.calls)
	}
	r.targetMount = "btrfs /dev/sdx1"
	good := filepath.Join(t.TempDir(), "good")
	if err := os.Symlink(elsewhere, good); err != nil {
		t.Fatal(err)
	}
	if err := r.Replicate("tank/nas", good); err != nil || len(names(t, elsewhere, "sync-")) != 1 {
		t.Errorf("a link to another disk: %v", err)
	}
}
