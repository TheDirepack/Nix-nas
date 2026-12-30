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
	btrfs
}

func newReplication(t *testing.T) *replication {
	t.Helper()
	r := &replication{mnt: t.TempDir(), now: time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)}
	if err := os.MkdirAll(filepath.Join(r.mnt, "apps/photos/db/pg"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.progs = newProgs(r.mnt, listFromNas)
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
	return os.Mkdir(filepath.Join(receive[len(receive)-1], filepath.Base(send[len(send)-1])), 0o755)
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
